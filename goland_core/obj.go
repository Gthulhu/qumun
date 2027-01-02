// SPDX-FileCopyrightText: 2025 Gthulhu Team
//
// SPDX-License-Identifier: Apache-2.0
// Author: Ian Chen <ychen.desl@gmail.com>

package core

import (
	"fmt"
	"log"
	"log/slog"
	"syscall"
	"unsafe"

	"github.com/Gthulhu/plugin/models"
	"github.com/Gthulhu/plugin/plugin"
	"github.com/Gthulhu/plugin/plugin/gthulhu"
	bpf "github.com/aquasecurity/libbpfgo"
	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	RL_CPU_ANY = 1 << 20
)

type Sched struct {
	mod           *bpf.Module
	plugin        plugin.CustomScheduler
	bss           *BssMap
	uei           *UeiMap
	rodata        *RodataMap
	structOps     *bpf.BPFMap
	link          *bpf.BPFLink // while the scheduler is attached
	dispatchRing  unsafe.Pointer
	queue         chan []byte // The map containing tasks that are queued to user space from the kernel.
	directQueue   bool
	kernelMode    bool
	queuedRing    unsafe.Pointer
	queuedErr     error
	queuedNext    models.QueuedTask
	queuedReady   bool
	preemptCpu    *ebpf.Program
	siblingCpu    *ebpf.Program
	selectCpuPrg  *ebpf.Program // Cilium eBPF program for syscall-based invocation
	selectLatency *latencyHistogram
}

func init() {
	unix.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE)
}

func LoadSched(objPath string) *Sched {
	obj := LoadSkel()
	bpfModule, err := bpf.NewModuleFromFileArgs(bpf.NewModuleArgs{
		BPFObjPath:     "",
		KernelLogLevel: 0,
	})
	if err != nil {
		panic(err)
	}
	if err := bpfModule.BPFReplaceExistedObject(obj); err != nil {
		panic(err)
	}

	s := &Sched{
		mod: bpfModule,
	}

	return s
}

// SetPlugin sets the scheduler's policy. In user mode, tasks are also ordered by cpu.weight if it is the gthulhu plugin;
// for others, the order is theirs to decide. Call it before Start.
func (s *Sched) SetPlugin(p plugin.CustomScheduler) {
	s.plugin = p
	if _, ok := p.(*gthulhu.GthulhuPlugin); ok {
		s.EnableCgroupWeight()
	}
}

func (s *Sched) Start() {
	var err error
	bpfModule := s.mod
	bpfModule.BPFLoadObject()
	initCounterPointers()
	iters := bpfModule.Iterator()
	for {
		prog := iters.NextProgram()
		if prog == nil {
			break
		}
		if prog.Name() == "kprobe_handle_mm_fault" {
			log.Println("attach kprobe_handle_mm_fault")
			_, err := prog.AttachGeneric()
			if err != nil {
				log.Panicf("attach kprobe_handle_mm_fault failed: %v", err)
			}
			continue
		}
		if prog.Name() == "kretprobe_handle_mm_fault" {
			log.Println("attach kretprobe_handle_mm_fault")
			_, err := prog.AttachGeneric()
			if err != nil {
				log.Panicf("attach kretprobe_handle_mm_fault failed: %v", err)
			}
			continue
		}
	}
	iters = bpfModule.Iterator()
	for {
		m := iters.NextMap()
		if m == nil {
			break
		}
		fmt.Printf("map: %s, type: %s, fd: %d\n", m.Name(), m.Type().String(), m.FileDescriptor())
		if m.Name() == "main_bpf.bss" {
			s.bss = &BssMap{m}
		} else if m.Name() == "main_bpf.data" {
			s.uei = &UeiMap{m}
		} else if m.Name() == "main_bpf.rodata" {
			s.rodata = &RodataMap{m}
		} else if m.Name() == "queued" {
			if s.kernelMode {
				// The BPF side never queues a task, so do not start the thread that polls for them.
				continue
			}
			if s.directQueue {
				s.queuedRing, err = openQueuedRing(m.FileDescriptor())
				if err != nil {
					panic(err)
				}
			} else {
				s.queue = make(chan []byte, 128)
				rb, err := s.mod.InitRingBuf("queued", s.queue)
				if err != nil {
					panic(err)
				}
				rb.Poll(10)
			}
		} else if m.Name() == "dispatched" {
			s.dispatchRing, err = openDispatchRing(m.FileDescriptor())
			if err != nil {
				panic(err)
			}
		}
		if m.Type().String() == "BPF_MAP_TYPE_STRUCT_OPS" {
			s.structOps = m
		}
	}

	iters = bpfModule.Iterator()
	for {
		prog := iters.NextProgram()
		if prog == nil {
			break
		}

		if prog.Name() == "rs_select_cpu" {
			if ciliumProg, err := ebpf.NewProgramFromFD(prog.FileDescriptor()); err == nil {
				s.selectCpuPrg = ciliumProg
			}
		}

		if prog.Name() == "enable_sibling_cpu" {
			if ciliumProg, err := ebpf.NewProgramFromFD(prog.FileDescriptor()); err == nil {
				s.siblingCpu = ciliumProg
			}
		}

		if prog.Name() == "do_preempt" {
			if ciliumProg, err := ebpf.NewProgramFromFD(prog.FileDescriptor()); err == nil {
				s.preemptCpu = ciliumProg
			}
		}
	}
}

var selectFailed error = fmt.Errorf("prog (selectCpu) not found")

func (s *Sched) DefaultSelectCPU(t *models.QueuedTask) (error, int32) {
	return s.selectCPU(t)
}

func (s *Sched) selectCPU(t *models.QueuedTask) (error, int32) {
	if s.selectCpuPrg == nil {
		return selectFailed, 0
	}

	return runSelectCPU(s.selectCpuPrg, t)
}

type preempt_arg struct {
	cpuId int32
}

type domain_arg struct {
	lvlId        int32
	cpuId        int32
	siblingCpuId int32
}

func (s *Sched) PreemptCpu(cpuId int32) error {
	if s.preemptCpu == nil {
		return fmt.Errorf("prog (preemptCpu) not found")
	}

	arg := preempt_arg{
		cpuId: cpuId,
	}
	data := (*[4]byte)(unsafe.Pointer(&arg))[:]

	ret, err := s.preemptCpu.Run(&ebpf.RunOptions{
		Context: data[:],
	})
	if err != nil {
		return err
	}
	if ret != 0 {
		return fmt.Errorf("retVal: %v", ret)
	}
	return nil
}

func (s *Sched) EnableSiblingCpu(lvlId, cpuId, siblingCpuId int32) error {
	if s.siblingCpu == nil {
		return fmt.Errorf("prog (siblingCpu) not found")
	}

	arg := domain_arg{
		lvlId:        lvlId,
		cpuId:        cpuId,
		siblingCpuId: siblingCpuId,
	}
	data := (*[12]byte)(unsafe.Pointer(&arg))[:]

	ret, err := s.siblingCpu.Run(&ebpf.RunOptions{
		Context: data[:],
	})
	if err != nil {
		return err
	}
	if ret != 0 {
		return fmt.Errorf("retVal: %v", ret)
	}
	return nil
}

func (s *Sched) Attach() error {
	var err error
	s.link, err = s.structOps.AttachStructOps()
	return err
}

// Close detaches the scheduler first: until then it still schedules every task, but nothing dispatches them in user mode.
func (s *Sched) Close() {
	if s.link != nil {
		if err := s.link.Destroy(); err != nil {
			slog.Warn("detach the scheduler", "error", err)
		}
		s.link = nil
	}
	if s.queuedRing != nil {
		closeQueuedRing(s.queuedRing)
		s.queuedRing = nil
	}
	if s.selectCpuPrg != nil {
		s.selectCpuPrg.Close()
	}
	if s.siblingCpu != nil {
		s.siblingCpu.Close()
	}
	if s.preemptCpu != nil {
		s.preemptCpu.Close()
	}
	if s.dispatchRing != nil {
		closeDispatchRing(s.dispatchRing)
		s.dispatchRing = nil
	}
	s.mod.Close()
}
