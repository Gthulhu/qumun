// SPDX-License-Identifier: Apache-2.0

package core_test

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	core "github.com/Gthulhu/qumun/goland_core"
	"github.com/Gthulhu/qumun/util"
	"golang.org/x/sys/unix"
)

// TestPriorityKernelMode checks how kernel mode treats preemptive priority tasks when no CPU is idle. It attaches the
// scheduler, so it runs only where QUMUN_KERNEL_TEST_OBJ names the BPF object: "make test-priority" runs it in a
// virtme-ng guest.
func TestPriorityKernelMode(t *testing.T) {
	obj := os.Getenv("QUMUN_KERNEL_TEST_OBJ")
	if obj == "" {
		t.Skip("QUMUN_KERNEL_TEST_OBJ is not set")
	}
	cpus := runtime.NumCPU()
	if cpus < 3 {
		t.Skipf("needs 3 CPUs, have %d", cpus)
	}
	runtime.GOMAXPROCS(4 * cpus) // each spinner below holds an OS thread

	s := attachKernelMode(t, obj)
	defer s.Close()

	var stop atomic.Bool
	var wg sync.WaitGroup
	defer func() { stop.Store(true); wg.Wait() }()
	for i := 0; i < 2*cpus; i++ { // batch: no CPU is ever idle
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			for !stop.Load() {
			}
		}()
	}
	time.Sleep(time.Second)

	attached := func(t *testing.T) { checkAttached(t, s) }

	t.Run("reports its counters", func(t *testing.T) {
		defer attached(t)
		before, err := s.GetBssData()
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
		after, err := s.GetBssData()
		if err != nil {
			t.Fatal(err)
		}
		// The timestamps and the global vruntime in .bss are far larger than any of these.
		if after.Nr_online_cpus != uint64(cpus) || after.Nr_running > uint64(cpus) || after.Nr_queued != 0 ||
			after.Nr_kernel_dispatches <= before.Nr_kernel_dispatches || after.Nr_kernel_dispatches > 1e7 {
			t.Errorf("wrong counters with %d CPUs: %+v, then %+v", cpus, before, after)
		}
	})

	const slice = uint64(5 * time.Millisecond)
	// threadWith runs body on its own thread of priority level 1, first bound to cpu if cpu >= 0. The thread exits after.
	threadWith := func(cpu int, slice uint64, body func()) <-chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			runtime.LockOSThread()
			tid := uint32(unix.Gettid())
			if cpu >= 0 {
				setAffinity(t, cpu)
			}
			if err := s.UpdatePriorityTaskWithPrio(tid, slice, 1); err != nil {
				t.Error(err)
			}
			defer s.RemovePriorityTask(tid)
			body()
		}()
		return done
	}
	thread := func(cpu int, body func()) <-chan struct{} { return threadWith(cpu, slice, body) }

	t.Run("outlives its slice", func(t *testing.T) {
		defer attached(t)
		var before, after unix.Rusage
		const bursts = 20
		<-thread(-1, func() {
			time.Sleep(50 * time.Millisecond)
			unix.Getrusage(unix.RUSAGE_THREAD, &before)
			for i := 0; i < bursts; i++ {
				spinCPU(6 * time.Duration(slice)) // under priorityRunLimitNs
				sleepThread(10 * time.Millisecond)
			}
			unix.Getrusage(unix.RUSAGE_THREAD, &after)
		})
		// Kernel threads may preempt a burst now and then; giving way at each slice would be 5 per burst.
		if n := after.Nivcsw - before.Nivcsw; n > 2*bursts {
			t.Errorf("a priority task lost the CPU %d times in %d bursts of 6 slices", n, bursts)
		} else {
			t.Logf("%d involuntary switches in %d bursts", n, bursts)
		}
	})

	t.Run("leaves a CPU shared with its peer", func(t *testing.T) {
		defer attached(t)
		const rounds = 100
		var seen [2][rounds]int
		var ready sync.WaitGroup
		ready.Add(2)
		var start atomic.Int64
		body := func(id int) func() {
			return func() {
				sleepThread(10 * time.Millisecond) // wake on CPU 0
				ready.Done()
				ready.Wait()
				setAffinity(t, -1)
				start.CompareAndSwap(0, monotonic()+int64(50*time.Millisecond))
				for r := 0; r < rounds; r++ { // both wake at the same time
					due := start.Load() + int64(r)*int64(20*time.Millisecond)
					sleepThread(time.Duration(due - monotonic()))
					spinCPU(2 * time.Millisecond)
					seen[id][r] = currentCPU()
				}
			}
		}
		a, b := thread(0, body(0)), thread(0, body(1))
		<-a
		<-b
		shared := 0
		for r := 0; r < rounds; r++ {
			if seen[0][r] == seen[1][r] {
				shared++
			}
		}
		if shared > rounds/2 {
			t.Errorf("two priority tasks shared a CPU in %d of %d rounds while others ran batch", shared, rounds)
		} else {
			t.Logf("shared a CPU in %d of %d rounds", shared, rounds)
		}
	})

	// spinProcs returns n processes that always want the CPU, bound to cpu, and which the Go runtime does not interrupt. One
	// shell forks them all, and they wait for the end of its input: otherwise the first ones delay the start of the others.
	spinProcs := func(t *testing.T, cpu, n int) (pids []int) {
		sh := exec.Command("sh", "-c", `exec 3<&0; for i in $(seq "$0"); do { read x <&3; while :; do :; done; } & echo $!; done; wait`, fmt.Sprint(n))
		sh.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		in, _ := sh.StdinPipe()
		out, err := sh.StdoutPipe()
		if err == nil {
			err = sh.Start()
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Kill(-sh.Process.Pid, syscall.SIGKILL); sh.Wait() })
		var set unix.CPUSet
		set.Set(cpu)
		for range n {
			var pid int
			if _, err = fmt.Fscan(out, &pid); err == nil {
				err = unix.SchedSetaffinity(pid, &set)
			}
			if err != nil {
				t.Fatal(err)
			}
			pids = append(pids, pid)
		}
		in.Close()
		return pids
	}

	t.Run("keeps the CPU for at most the limit", func(t *testing.T) {
		defer attached(t)
		hog := spinProcs(t, 0, 2)[0]
		if err := s.UpdatePriorityTaskWithPrio(uint32(hog), uint64(80*time.Millisecond), 1); err != nil {
			t.Fatal(err)
		}
		defer s.RemovePriorityTask(uint32(hog))
		var longest, turns int64
		<-thread(-1, func() {
			var from, turn int64
			for end := monotonic() + int64(8*time.Second); monotonic() < end; sleepThread(2 * time.Millisecond) {
				ran, n := schedstat(t, hog)
				if n != turn {
					from, turn = ran, n
					turns++
				}
				longest = max(longest, ran-from) // too little if it started its turn long before, but never too much
			}
		})
		t.Logf("a priority task with slices of 80 ms ran for %v at most in %d turns", time.Duration(longest), turns)
		if longest > int64(130*time.Millisecond) { // two slices are 160 ms
			t.Error("the limit is 100 ms")
		}
		if longest < int64(70*time.Millisecond) {
			t.Error("it never got a whole slice")
		}
	})

	// With full slices of 20 ms, a turn of all would take 6 s, and the kernel ejects the scheduler after 5 s.
	t.Run("gives every task of a long queue its turn", func(t *testing.T) {
		defer attached(t)
		workers := spinProcs(t, 1, 300)
		ran := func() []int64 {
			var times []int64
			for _, pid := range workers {
				ns, _ := schedstat(t, pid)
				times = append(times, ns)
			}
			return times
		}
		var done atomic.Bool
		priority := thread(0, func() { // on another CPU
			for !done.Load() {
				spinCPU(time.Millisecond)
				sleepThread(50 * time.Millisecond)
			}
		})
		defer func() { done.Store(true); <-priority }()
		for start := time.Now(); time.Since(start) < 40*time.Second; time.Sleep(100 * time.Millisecond) {
			if slices.Min(ran()) > int64(25*time.Millisecond) {
				break // each has used a whole slice, and gets full ones from now on
			}
		}
		before := ran()
		time.Sleep(4 * time.Second)
		waiting := 0
		for i, after := range ran() {
			if after == before[i] {
				waiting++
			}
		}
		t.Logf("%d of %d tasks bound to a CPU did not run for 4 s", waiting, len(workers))
		if waiting != 0 {
			t.Error("too long")
		}
	})

	t.Run("does not starve a pinned task", func(t *testing.T) {
		defer attached(t)
		var laps atomic.Int64
		var hogDone atomic.Bool
		pinned := make(chan struct{})
		go func() {
			defer close(pinned)
			runtime.LockOSThread()
			setAffinity(t, 0)
			for !hogDone.Load() {
				spinCPU(time.Millisecond)
				laps.Add(1)
			}
		}()
		var during int64
		<-thread(0, func() { // the hog never sleeps, for longer than the 5 s watchdog
			sleepThread(10 * time.Millisecond)
			from := laps.Load()
			spinWall(7 * time.Second)
			during = laps.Load() - from
		})
		hogDone.Store(true)
		<-pinned
		if during < 20 {
			t.Errorf("a task pinned beside a priority task ran for only %d ms in 7 s", during)
		} else {
			t.Logf("the pinned task ran for %d ms in 7 s", during)
		}
	})
}

// attachKernelMode starts the scheduler of the BPF object obj in kernel mode.
func attachKernelMode(t *testing.T, obj string) *core.Sched {
	s := core.LoadSched(obj)
	if err := util.ImportScxEnums(); err != nil {
		t.Fatal(err)
	}
	s.EnableKernelMode()
	s.SetDefaultSlice(uint64(20 * time.Millisecond))
	if err := s.AssignUserSchedPid(os.Getpid()); err != nil {
		t.Fatal(err)
	}
	s.Start()
	if err := s.Attach(); err != nil {
		t.Fatal(err)
	}
	return s
}

// checkAttached fails t if the kernel ejected the scheduler: the default scheduler would then run the tasks.
func checkAttached(t *testing.T, s *core.Sched) {
	if s.Stopped() {
		uei, err := s.GetUeiData()
		t.Fatalf("the kernel ejected the scheduler: %s: %s (%v)", uei.GetReason(), uei.GetMessage(), err)
	}
}

// schedstat returns the CPU time that pid has used, in nanoseconds, and how often it got a CPU.
func schedstat(t *testing.T, pid int) (ran, turns int64) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/schedstat", pid))
	if err == nil {
		var waited int64
		_, err = fmt.Sscan(string(b), &ran, &waited, &turns)
	}
	if err != nil {
		t.Error(err)
	}
	return
}

func monotonic() int64 { return clockNs(unix.CLOCK_MONOTONIC) }

func clockNs(clock int32) int64 {
	var ts unix.Timespec
	unix.ClockGettime(clock, &ts)
	return ts.Nano()
}

// spinCPU uses d of CPU time.
func spinCPU(d time.Duration) {
	for end := clockNs(unix.CLOCK_THREAD_CPUTIME_ID) + int64(d); clockNs(unix.CLOCK_THREAD_CPUTIME_ID) < end; {
	}
}

func spinWall(d time.Duration) {
	for end := monotonic() + int64(d); monotonic() < end; {
	}
}

// sleepThread sleeps in the kernel on this thread; time.Sleep would park the goroutine and wake it through another.
func sleepThread(d time.Duration) {
	if d > 0 {
		ts := unix.NsecToTimespec(int64(d))
		unix.Nanosleep(&ts, nil)
	}
}

func currentCPU() int {
	var cpu uint32
	unix.Syscall(unix.SYS_GETCPU, uintptr(unsafe.Pointer(&cpu)), 0, 0)
	return int(cpu)
}

// setAffinity binds the calling thread to cpu, or to all CPUs if cpu is negative.
func setAffinity(t *testing.T, cpu int) {
	var set unix.CPUSet
	if cpu >= 0 {
		set.Set(cpu)
	} else {
		for i := 0; i < runtime.NumCPU(); i++ {
			set.Set(i)
		}
	}
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Error(err)
	}
}
