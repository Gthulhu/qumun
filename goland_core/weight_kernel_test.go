// SPDX-License-Identifier: Apache-2.0

package core_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Gthulhu/plugin/plugin/gthulhu"
	core "github.com/Gthulhu/qumun/goland_core"
	"github.com/Gthulhu/qumun/util"
	"golang.org/x/sys/unix"
)

const (
	cgroupRoot = "/sys/fs/cgroup"
	periodEnv  = "QUMUN_KERNEL_TEST_PERIODS"
)

func init() {
	if os.Getenv(periodEnv) != "" {
		runtime.LockOSThread() // to the main thread, whose ID is the process ID that a policy is set for
	}
}

// TestMain runs a periodic task instead of the tests in the processes that startPeriodic starts.
func TestMain(m *testing.M) {
	var n int
	var every, work time.Duration
	if _, err := fmt.Sscan(os.Getenv(periodEnv), &n, &every, &work); err == nil {
		runPeriodic(n, every, work)
		return
	}
	os.Exit(m.Run())
}

// TestCgroupWeightKernelMode checks that kernel mode divides the CPUs by cgroup v2 cpu.weight when all are busy. As
// TestPriorityKernelMode, it attaches the scheduler and needs QUMUN_KERNEL_TEST_OBJ: "make test-weight" runs it in a
// virtme-ng guest.
func TestCgroupWeightKernelMode(t *testing.T) {
	testCgroupWeight(t, func(t *testing.T, obj string) *core.Sched {
		s := attachKernelMode(t, obj)
		t.Cleanup(s.Close)
		return s
	})
}

// TestCgroupWeightUserMode checks the same in user mode with the gthulhu plugin.
func TestCgroupWeightUserMode(t *testing.T) { testCgroupWeight(t, attachUserMode) }

// pauseLoop makes the loop of attachUserMode dispatch nothing.
var pauseLoop atomic.Bool

// TestUserModeStall checks that the scheduler keeps running tasks while its userspace part cannot. The kernel would eject it
// after 5 seconds.
func TestUserModeStall(t *testing.T) {
	obj := os.Getenv("QUMUN_KERNEL_TEST_OBJ")
	if obj == "" {
		t.Skip("QUMUN_KERNEL_TEST_OBJ is not set")
	}
	enableCPU(t, cgroupRoot)

	t.Run("the loop stops", func(t *testing.T) {
		tasks := newCgroup(t, cgroupRoot, "tasks", 100)
		tasks.spin(2 * runtime.NumCPU())
		s := attachUserMode(t, obj)
		time.Sleep(time.Second)
		pauseLoop.Store(true)
		defer pauseLoop.Store(false)
		time.Sleep(time.Second)
		before := make([]int64, len(tasks.procs))
		for i, p := range tasks.procs {
			before[i], _ = schedstat(t, p.Pid)
		}
		time.Sleep(6 * time.Second)
		checkAttached(t, s)
		for i, p := range tasks.procs {
			after, _ := schedstat(t, p.Pid)
			ran := time.Duration(after - before[i])
			t.Logf("task %d ran for %v of 6 s without the loop", i, ran)
			if ran < time.Second {
				t.Error("too little")
			}
		}
		dispatched := func() uint64 {
			bss, err := s.GetBssData()
			if err != nil {
				t.Fatal(err)
			}
			return bss.Nr_user_dispatches
		}
		n := dispatched()
		pauseLoop.Store(false)
		time.Sleep(time.Second)
		if more := dispatched() - n; more == 0 {
			t.Error("the loop dispatches nothing after it goes on")
		} else {
			t.Logf("the loop dispatched %d tasks in the second after it went on", more)
		}

		pauseLoop.Store(true)
		for start := time.Now(); !s.Stopped(); time.Sleep(200 * time.Millisecond) {
			if time.Since(start) > 15*time.Second {
				t.Fatal("the scheduler does not end although the loop has not run for 15 s")
			}
		}
		uei, err := s.GetUeiData()
		if got := uei.GetMessage(); err != nil || !strings.Contains(got, "stalled") {
			t.Errorf("the scheduler ended with %q (%v), want a message about the stall", got, err)
		}
	})

	// To create a thread, the Go runtime has to wait for the lock that a move between cgroups holds. What moves can wait for
	// the loop, which may need that thread.
	t.Run("processes change their cgroup", func(t *testing.T) {
		b := newCgroup(t, cgroupRoot, "b", 100)
		a := newCgroup(t, cgroupRoot, "a", 100)
		a.spin(runtime.NumCPU())
		// Each move is by a new process, which also takes the lock when it starts.
		const moves = `while [ -e "$2" ]; do (for g in "$0" "$1" ` + cgroupRoot + `; do echo $BASHPID > $g/cgroup.procs; done); done`
		goOn := filepath.Join(t.TempDir(), "go-on")
		if err := os.WriteFile(goOn, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			c := exec.Command("bash", "-c", moves, a.path, b.path, goOn)
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer c.Wait()
		}
		defer os.Remove(goOn)

		for range 3 { // most ejections come soon after attaching
			t.Run("", func(t *testing.T) {
				s := attachUserMode(t, obj)
				for end := time.Now().Add(9 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
					// The thread of a goroutine that ends while locked to it exits, so the runtime has to create others.
					go func() { runtime.LockOSThread(); time.Sleep(time.Millisecond) }()
				}
				checkAttached(t, s)
			})
		}
	})
}

// attachUserMode starts the scheduler of the BPF object obj in user mode with the gthulhu plugin, and a loop like that of
// Gthulhu that dispatches its tasks. Both end with the test.
func attachUserMode(t *testing.T, obj string) *core.Sched {
	// This process also starts others. If the Go runtime stops the world meanwhile, for a garbage collection or to adapt
	// GOMAXPROCS, it waits until the new process calls exec, which waits for the stopped loop to schedule it.
	gcPercent := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(gcPercent) })
	runtime.GOMAXPROCS(runtime.NumCPU())
	s := core.LoadSched(obj)
	if err := util.ImportScxEnums(); err != nil {
		t.Fatal(err)
	}
	const slice, minSlice = uint64(20 * time.Millisecond), uint64(time.Millisecond)
	s.SetPlugin(gthulhu.NewGthulhuPlugin(slice, minSlice))
	s.EnableAdaptiveWakeup()
	s.SetDefaultSlice(minSlice)
	s.SetBuiltinIdle(true)
	if err := s.AssignUserSchedPid(os.Getpid()); err != nil {
		t.Fatal(err)
	}
	s.Start()
	if err := s.Attach(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		for ctx.Err() == nil {
			if pauseLoop.Load() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if err := dispatchOne(ctx, s, minSlice); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	t.Cleanup(func() { cancel(); <-done; s.Close() })
	return s
}

// dispatchOne takes the tasks from the queue, and dispatches one or waits.
func dispatchOne(ctx context.Context, s *core.Sched, minSlice uint64) error {
	if n := s.DrainQueuedTask(); n > 0 {
		s.DecNrQueued(n)
	}
	task := s.SelectQueuedTask()
	if task == nil {
		s.BlockTilReadyForDequeue(ctx)
		return s.QueuedError()
	}
	d := core.NewDispatchedTask(task)
	d.Vtime, d.SliceNs = task.Vtime, minSlice*task.Weight/100
	var err error
	if err, d.Cpu = s.SelectCPU(task); err != nil {
		return err
	}
	if err := s.DispatchTask(d); err != nil {
		return err
	}
	if s.GetPoolCount() == 0 {
		core.NotifyComplete(0)
		return s.YieldScheduler()
	}
	return nil
}

func testCgroupWeight(t *testing.T, attach func(*testing.T, string) *core.Sched) {
	obj := os.Getenv("QUMUN_KERNEL_TEST_OBJ")
	if obj == "" {
		t.Skip("QUMUN_KERNEL_TEST_OBJ is not set")
	}
	cpus := runtime.NumCPU()
	if cpus < 2 {
		t.Skipf("needs 2 CPUs, have %d", cpus)
	}
	enableCPU(t, cgroupRoot)
	early := newCgroup(t, cgroupRoot, "early", 300) // before the scheduler starts, which must learn of it too
	early.spin(cpus)

	s := attach(t, obj)

	const window = 4 * time.Second
	run := func(name string, body func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			body(t)
			checkAttached(t, s)
		})
	}

	run("default weights are equal", func(t *testing.T) {
		early.setWeight(100)
		other := newCgroup(t, cgroupRoot, "other", 0)
		other.spin(cpus)
		wantRatio(t, usage(window, early, other), 1, 1)
	})

	run("proportional to weight", func(t *testing.T) {
		early.setWeight(300)
		light := newCgroup(t, cgroupRoot, "light", 100)
		light.spin(cpus)
		wantRatio(t, usage(window, early, light), 3, 1)
	})

	run("independent of the number of tasks", func(t *testing.T) {
		early.setWeight(200)
		many := newCgroup(t, cgroupRoot, "many", 100)
		many.spin(6 * cpus)
		wantRatio(t, usage(window, early, many), 2, 1)
	})
	early.kill()

	run("hierarchical", func(t *testing.T) {
		pod := newCgroup(t, cgroupRoot, "pod", 200)
		enableCPU(t, pod.path)
		heavy, light := newCgroup(t, pod.path, "heavy", 300), newCgroup(t, pod.path, "light", 100)
		peer := newCgroup(t, cgroupRoot, "peer", 200)
		for _, c := range []*cgroup{heavy, light, peer} {
			c.spin(cpus)
		}
		wantRatio(t, usage(window, heavy, light, peer), 3, 1, 4)
	})

	run("follows changes", func(t *testing.T) {
		a, b := newCgroup(t, cgroupRoot, "a", 100), newCgroup(t, cgroupRoot, "b", 300)
		a.spin(cpus)
		b.spin(cpus)
		time.Sleep(time.Second)
		a.setWeight(900)
		wantRatio(t, usage(window, a, b), 3, 1)

		// Tasks that move take the weight of where they are: b is left empty.
		c := newCgroup(t, cgroupRoot, "c", 450)
		c.takeProcs(b)
		wantRatio(t, usage(window, a, c), 2, 1)
	})

	run("a task that needs less than its share gets it", func(t *testing.T) {
		batch, server := newCgroup(t, cgroupRoot, "batch", 100), newCgroup(t, cgroupRoot, "server", 1000)
		batch.spin(4 * cpus)
		late := startPeriodic(server, 300, 10*time.Millisecond, 3*time.Millisecond).wait()
		t.Logf("%d of 300 periods of 10 ms with 3 ms of work ended after more than 20 ms", late)
		if late > 15 {
			t.Error("too many")
		}
	})

	run("the lightest tasks do not starve", func(t *testing.T) {
		light, heavy := newCgroup(t, cgroupRoot, "light", 1), newCgroup(t, cgroupRoot, "heavy", 100)
		light.spin(48)
		var pinned unix.CPUSet
		pinned.Set(0)
		for _, p := range light.procs[:4] {
			if err := unix.SchedSetaffinity(p.Pid, &pinned); err != nil {
				t.Fatal(err)
			}
		}
		heavy.spin(2 * cpus)
		time.Sleep(time.Second) // the light ones queue up while they are not that light yet
		heavy.setWeight(10000)  // only now, as this test then has little weight too
		time.Sleep(time.Second)
		before := light.taskTimes()
		time.Sleep(7 * time.Second) // more than the 5 s after which the kernel ejects a scheduler that starves a task
		idle := 0
		for i, after := range light.taskTimes() {
			if after == before[i] {
				idle++
			}
		}
		if idle != 0 {
			t.Errorf("%d of 48 tasks of weight 1 did not run for 7 s", idle)
		}
	})

	// The tasks that may not run on CPU 0 are so heavy that one of them is always first in the shared queue. It must not end the
	// slices of the tasks on CPU 0, which would then take turns whatever their weights. They get more than their share of the
	// machine and so reach the limit of maxWeightWaitNs, which is why their shares are not exact.
	run("tasks for other CPUs do not end a slice", func(t *testing.T) {
		if cpus < 3 {
			t.Skipf("needs 3 CPUs, have %d", cpus)
		}
		var first, others unix.CPUSet
		first.Set(0)
		others.Set(1)
		others.Set(2)
		heavy, light := newCgroup(t, cgroupRoot, "heavy", 400), newCgroup(t, cgroupRoot, "light", 100)
		elsewhere := newCgroup(t, cgroupRoot, "elsewhere", 10000)
		elsewhere.spin(6)
		elsewhere.bind(&others)
		heavy.spin(1)
		heavy.bind(&first)
		light.spin(1)
		light.bind(&first)
		time.Sleep(time.Second)
		used := usage(window, heavy, light)
		ratio := float64(used[0]) / float64(used[1])
		t.Logf("weight 400 got %.2f times the CPU time of weight 100", ratio)
		if !(ratio > 1.2) { // about 1 if the slices end
			t.Error("too little")
		}
	})

	// While only one CPU is busy, the global vruntime advances slowly.
	run("light tasks bound to a CPU wait for about a second", func(t *testing.T) {
		light, heavy := newCgroup(t, cgroupRoot, "light", 1), newCgroup(t, cgroupRoot, "heavy", 10000)
		var pinned unix.CPUSet
		pinned.Set(0)
		light.spin(3)
		light.bind(&pinned)
		heavy.spin(1)
		heavy.bind(&pinned)
		time.Sleep(3 * time.Second)
		turns := func() (n [3]int64) { // not the CPU time: some kernels do not show that of a very short turn
			for i, p := range light.procs {
				_, n[i] = schedstat(t, p.Pid)
			}
			return n
		}
		last, since := turns(), make([]time.Time, 3)
		for i := range since {
			since[i] = time.Now()
		}
		var longest time.Duration
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			now := time.Now()
			for i, n := range turns() {
				if n != last[i] {
					last[i], since[i] = n, time.Now()
				} else { // still waiting, however late this thread looks
					longest = max(longest, now.Sub(since[i]))
				}
			}
		}
		t.Logf("a light task waited for at least %v", longest)
		if longest > 1500*time.Millisecond {
			t.Error("too long")
		}
	})

	run("policy comes before weight", func(t *testing.T) {
		light, heavy := newCgroup(t, cgroupRoot, "light", 10), newCgroup(t, cgroupRoot, "heavy", 1000)
		light.spin(1)
		heavy.spin(2 * cpus)
		pid := uint32(light.procs[0].Pid)
		without := usage(window, light)[0]
		if err := s.UpdatePriorityTaskWithPrio(pid, uint64(5*time.Millisecond), 1); err != nil {
			t.Fatal(err)
		}
		defer s.RemovePriorityTask(pid)
		with := usage(window, light)[0]
		t.Logf("%v without a policy, %v with level 1, in %v", without, with, window)
		if with < window/4 || with < 3*without {
			t.Error("a task with priority level 1 in a light cgroup got too little")
		}
	})

	// A heavy task that a priority task preempts looks for a CPU with a light one, which another priority task may be taking
	// over at that moment. That one must not lose the CPU to the heavy task for a whole slice. With as many priority tasks
	// as CPUs, there is often nowhere else to go.
	run("weight does not take a CPU from a policy", func(t *testing.T) {
		const periods = 1500
		light, heavy := newCgroup(t, cgroupRoot, "light", 1), newCgroup(t, cgroupRoot, "heavy", 1000)
		light.spin(2 * cpus)
		heavy.spin(cpus / 2)
		var critical []*periodic
		for range cpus {
			c := startPeriodic(heavy, periods, 10*time.Millisecond, 2*time.Millisecond)
			pid := uint32(c.cmd.Process.Pid)
			if err := s.UpdatePriorityTaskWithPrio(pid, uint64(5*time.Millisecond), 1); err != nil {
				t.Fatal(err)
			}
			defer s.RemovePriorityTask(pid)
			critical = append(critical, c)
		}
		late := 0
		for _, c := range critical {
			late += c.wait()
		}
		t.Logf("%d of %d periods ended after more than 20 ms", late, periods*cpus)
		if late > periods*cpus/400 {
			t.Error("too many")
		}
	})
}

// cgroup is a cgroup with processes that the test removes at its end.
type cgroup struct {
	t     *testing.T
	path  string
	procs []*os.Process
}

// bind binds the processes of c to CPUs.
func (c *cgroup) bind(set *unix.CPUSet) {
	c.t.Helper()
	for _, p := range c.procs {
		if err := unix.SchedSetaffinity(p.Pid, set); err != nil {
			c.t.Fatal(err)
		}
	}
}

// newCgroup makes a cgroup, with the default weight if weight is 0.
func newCgroup(t *testing.T, parent, name string, weight int) *cgroup {
	t.Helper()
	c := &cgroup{t: t, path: filepath.Join(parent, "qumun-"+name)}
	if err := os.Mkdir(c.path, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.kill()
		if err := unix.Rmdir(c.path); err != nil {
			t.Errorf("remove %s: %v", c.path, err)
		}
	})
	if weight != 0 {
		c.setWeight(weight)
	}
	return c
}

func enableCPU(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(path, "cgroup.subtree_control"), []byte("+cpu"), 0); err != nil {
		t.Skipf("no cpu controller of cgroup v2: %v", err)
	}
}

func (c *cgroup) setWeight(weight int) {
	c.t.Helper()
	if err := os.WriteFile(filepath.Join(c.path, "cpu.weight"), []byte(strconv.Itoa(weight)), 0); err != nil {
		c.t.Fatal(err)
	}
}

// takeProcs moves the processes of from to c.
func (c *cgroup) takeProcs(from *cgroup) {
	c.t.Helper()
	for _, p := range from.procs {
		if err := os.WriteFile(filepath.Join(c.path, "cgroup.procs"), []byte(strconv.Itoa(p.Pid)), 0); err != nil {
			c.t.Fatal(err)
		}
	}
	c.procs, from.procs = append(c.procs, from.procs...), nil
}

// start starts cmd in c.
func (c *cgroup) start(cmd *exec.Cmd) error {
	dir, err := os.Open(c.path)
	if err != nil {
		return err
	}
	defer dir.Close()
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd()), Pdeathsig: syscall.SIGKILL}
	return cmd.Start()
}

// spin starts n processes in c that always want a CPU.
func (c *cgroup) spin(n int) {
	c.t.Helper()
	for i := 0; i < n; i++ {
		cmd := exec.Command("sh", "-c", "while :; do :; done")
		if err := c.start(cmd); err != nil {
			c.t.Fatal(err)
		}
		c.procs = append(c.procs, cmd.Process)
	}
}

func (c *cgroup) kill() {
	for _, p := range c.procs {
		p.Kill()
	}
	for _, p := range c.procs {
		p.Wait()
	}
	c.procs = nil
}

// cpuTime returns the CPU time c has used.
func (c *cgroup) cpuTime() time.Duration {
	c.t.Helper()
	b, err := os.ReadFile(filepath.Join(c.path, "cpu.stat"))
	if err != nil {
		c.t.Fatal(err)
	}
	var us int64
	if _, err := fmt.Sscanf(string(b), "usage_usec %d", &us); err != nil {
		c.t.Fatal(err)
	}
	return time.Duration(us) * time.Microsecond
}

// taskTimes returns the CPU time of each process of c in ns, as /proc/PID/schedstat has it.
func (c *cgroup) taskTimes() []string {
	c.t.Helper()
	var times []string
	for _, p := range c.procs {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/schedstat", p.Pid))
		if err != nil {
			c.t.Fatal(err)
		}
		times = append(times, strings.Fields(string(b))[0])
	}
	return times
}

// usage returns the CPU time that each cgroup uses in d, after a second to settle.
func usage(d time.Duration, groups ...*cgroup) []time.Duration {
	time.Sleep(time.Second)
	used := make([]time.Duration, len(groups))
	for i, c := range groups {
		used[i] = -c.cpuTime()
	}
	time.Sleep(d)
	for i, c := range groups {
		used[i] += c.cpuTime()
	}
	return used
}

// wantRatio checks that used is divided as want, to within a fifth of each part.
func wantRatio(t *testing.T, used []time.Duration, want ...float64) {
	t.Helper()
	var all, parts float64
	for i := range used {
		all += float64(used[i])
		parts += want[i]
	}
	if all <= 0 { // the shares would be NaN, which passes any comparison below
		t.Fatal("the cgroups used no CPU time")
	}
	for i := range used {
		got, share := float64(used[i])/all, want[i]/parts
		t.Logf("cgroup %d: %5.1f%% of the CPU time, want %5.1f%%", i, 100*got, 100*share)
		if got < 0.8*share || got > 1.2*share {
			t.Errorf("cgroup %d has the wrong share", i)
		}
	}
}

// periodic is a process of runPeriodic.
type periodic struct {
	t   *testing.T
	cmd *exec.Cmd
	out strings.Builder
}

// startPeriodic starts runPeriodic with n periods in c.
func startPeriodic(c *cgroup, n int, every, work time.Duration) *periodic {
	c.t.Helper()
	p := &periodic{t: c.t, cmd: exec.Command(os.Args[0])}
	p.cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d %d %d", periodEnv, n, every, work))
	p.cmd.Stdout, p.cmd.Stderr = &p.out, os.Stderr
	if err := c.start(p.cmd); err != nil {
		c.t.Fatal(err)
	}
	c.procs = append(c.procs, p.cmd.Process)
	return p
}

// wait returns how many periods ended late, after the last one.
func (p *periodic) wait() (late int) {
	p.t.Helper()
	if err := p.cmd.Wait(); err != nil {
		p.t.Fatal(err)
	}
	if _, err := fmt.Sscan(p.out.String(), &late); err != nil {
		p.t.Fatal(err)
	}
	return late
}

// runPeriodic uses the CPU for the time work in every period, n times, and prints how often the work ended more than 20 ms
// after it was due. All its processes wake at the same time.
func runPeriodic(n int, every, work time.Duration) {
	late := 0
	due := monotonic()
	for range n {
		due += int64(every) - due%int64(every)
		sleepThread(time.Duration(due - monotonic()))
		spinCPU(work)
		if now := monotonic(); now-due > int64(20*time.Millisecond) {
			late++
			due = now // do not let one late period make the next ones late
		}
	}
	fmt.Println(late)
}
