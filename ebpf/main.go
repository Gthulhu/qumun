// Compiled by TinyGo; see main_stub.go for the standard-Go IDE placeholder.
//
// qumun's BPF scheduler, written in Go and built with tinybpf (github.com/kyleseneker/tinybpf); it replaces the C
// version, ebpf/main.bpf.c, which was based on scx_rustland_core. It is the BPF half of a sched_ext scheduler whose policy runs in a Go program in userspace. The BPF half sends each task
// that becomes ready to run to userspace through the queued ring buffer, and dispatches the tasks userspace sends
// back through the dispatched user ring buffer, each to a CPU or a shared queue with a deadline. In kernel mode, a
// variable the loader sets, it schedules every task by deadline in BPF, as scx_bpfland does.
//
// The object's maps, programs, struct_ops map, and variables have the C object's names and layouts, so qumun's
// loader, its libbpf skeleton, and wrapper.c and hotpath.c work with it as they did with the C one.
//
// Copyright (c) Ian Chen <ychen.desl@gmail.com>; based on scx_rustland_core, copyright (c) Andrea Righi
// <andrea.righi@linux.dev>. This software may be used and distributed according to the terms of the GNU General
// Public License version 2.

//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// Limits and identifiers, from intf.h and main.bpf.c.
const (
	maxCPUs              = 1024
	sharedDSQ            = maxCPUs     // a DSQ shared by all CPUs
	schedDSQ             = maxCPUs + 1 // the userspace scheduler's DSQ
	maxUserschedDispatch = 64
	rlCPUAny             = 1 << 20 // dispatch to the shared DSQ
	maxEnqueuedTasks     = 4096
	maxDispatchSlot      = maxEnqueuedTasks / 8

	nsecPerSec           = 1000000000
	nsecPerMsec          = 1000000
	clockBoottime        = 7
	userschedTimerNs     = nsecPerSec / 10
	userschedPreemptNs   = nsecPerMsec
	maxWakeupFreq        = 64
	starvationMs         = 5000
	runtimeThresholdNs   = 500000000 // THRESHOLD
	priorityRunLimitNs   = 100 * nsecPerMsec
	starvationThreshNs   = starvationMs * nsecPerMsec / 10
	taskCommLen          = 16
	errENOMEM            = -12
	errEINVAL            = -22
	errENOENT            = -2
	errESRCH             = -3
	errEBUSY             = -16
	defaultPriorityLevel = 21 // no priority
)

// Task flags, from include/linux/sched.h as scx/common.bpf.h defines them.
const (
	pfExiting   = 0x00000004
	pfWqWorker  = 0x00000020
	pfKcompactd = 0x00010000
	pfKswapd    = 0x00020000
	pfKthread   = 0x00200000
)

// Wake and enqueue flags the kernel defines as enumerators, which the C program reads from vmlinux.h.
const (
	scxWakeTTWU       = 0x8  // SCX_WAKE_TTWU, WF_TTWU
	scxWakeSync       = 0x10 // SCX_WAKE_SYNC, WF_SYNC
	scxEnqCPUSelected = 1 << 10
	scxOpsKeepBuiltin = 1 << 0 // SCX_OPS_KEEP_BUILTIN_IDLE
	scxOpsEnqLast     = 1 << 1 // SCX_OPS_ENQ_LAST
)

// sched_ext's enumerators, which the loader reads from the kernel's BTF and sets before loading, as scx's
// enums.autogen.bpf.h declares them for C schedulers.
//
//go:section .rodata
var __SCX_OPS_NAME_LEN uint64

//go:section .rodata
var __SCX_SLICE_DFL uint64

//go:section .rodata
var __SCX_SLICE_INF uint64

//go:section .rodata
var __SCX_RQ_ONLINE uint64

//go:section .rodata
var __SCX_RQ_CAN_STOP_TICK uint64

//go:section .rodata
var __SCX_RQ_BAL_PENDING uint64

//go:section .rodata
var __SCX_RQ_BAL_KEEP uint64

//go:section .rodata
var __SCX_RQ_BYPASSING uint64

//go:section .rodata
var __SCX_RQ_CLK_VALID uint64

//go:section .rodata
var __SCX_RQ_IN_WAKEUP uint64

//go:section .rodata
var __SCX_RQ_IN_BALANCE uint64

//go:section .rodata
var __SCX_DSQ_FLAG_BUILTIN uint64

//go:section .rodata
var __SCX_DSQ_FLAG_LOCAL_ON uint64

//go:section .rodata
var __SCX_DSQ_INVALID uint64

//go:section .rodata
var __SCX_DSQ_GLOBAL uint64

//go:section .rodata
var __SCX_DSQ_LOCAL uint64

//go:section .rodata
var __SCX_DSQ_LOCAL_ON uint64

//go:section .rodata
var __SCX_DSQ_LOCAL_CPU_MASK uint64

//go:section .rodata
var __SCX_TASK_QUEUED uint64

//go:section .rodata
var __SCX_TASK_RESET_RUNNABLE_AT uint64

//go:section .rodata
var __SCX_TASK_DEQD_FOR_SLEEP uint64

//go:section .rodata
var __SCX_TASK_STATE_SHIFT uint64

//go:section .rodata
var __SCX_TASK_STATE_BITS uint64

//go:section .rodata
var __SCX_TASK_STATE_MASK uint64

//go:section .rodata
var __SCX_TASK_CURSOR uint64

//go:section .rodata
var __SCX_TASK_NONE uint64

//go:section .rodata
var __SCX_TASK_INIT uint64

//go:section .rodata
var __SCX_TASK_READY uint64

//go:section .rodata
var __SCX_TASK_ENABLED uint64

//go:section .rodata
var __SCX_TASK_NR_STATES uint64

//go:section .rodata
var __SCX_TASK_DSQ_ON_PRIQ uint64

//go:section .rodata
var __SCX_TASK_IMMED uint64

//go:section .rodata
var __SCX_TASK_SUB_INIT uint64

//go:section .rodata
var __SCX_KICK_IDLE uint64

//go:section .rodata
var __SCX_KICK_PREEMPT uint64

//go:section .rodata
var __SCX_KICK_WAIT uint64

//go:section .rodata
var __SCX_ENQ_WAKEUP uint64

//go:section .rodata
var __SCX_ENQ_HEAD uint64

//go:section .rodata
var __SCX_ENQ_PREEMPT uint64

//go:section .rodata
var __SCX_ENQ_IMMED uint64

//go:section .rodata
var __SCX_ENQ_REENQ uint64

//go:section .rodata
var __SCX_ENQ_LAST uint64

//go:section .rodata
var __SCX_ENQ_CLEAR_OPSS uint64

//go:section .rodata
var __SCX_ENQ_DSQ_PRIQ uint64

//go:section .rodata
var __SCX_DEQ_SCHED_CHANGE uint64

// Scheduler options, which the loader sets before loading, as the C program's const volatile variables.
//
//go:section .rodata
var usersched_pid uint32 // the userspace scheduler's pid

//go:section .rodata
var khugepaged_pid uint32

//go:section .rodata
var debug bool

//go:section .rodata
var measure_latency bool

//go:section .rodata
var early_processing bool

//go:section .rodata
var default_slice uint64 = 20000000

//go:section .rodata
var builtin_idle bool // use the kernel's idle CPU selection

//go:section .rodata
var smt_enabled bool = true

//go:section .rodata
var kernel_mode bool // schedule every task in BPF

//go:section .rodata
var adaptive_wakeup bool

//go:section .rodata
var slice_lag uint64 = 40 * nsecPerMsec // maximum vruntime credit in kernel mode

//go:section .rodata
var max_time_watchdog bool = true

//go:section .rodata
var uei_dump_len uint32

// Scheduler state and statistics, which userspace reads and, for nr_scheduled and nr_queued, writes. qumun's
// userspace decodes .bss from its start as the C object lays it out, so the variables are declared in that order,
// which TinyGo keeps, and nr_failed_dispatches, which no program uses, is kept by main.
var (
	nr_running            uint64
	nr_queued             uint64 // tasks sent to userspace and not yet consumed
	nr_scheduled          uint64 // tasks userspace has yet to dispatch
	nr_online_cpus        uint64
	usersched_last_run_at uint64
	nr_user_dispatches    uint64
	nr_kernel_dispatches  uint64
	nr_cancel_dispatches  uint64
	nr_bounce_dispatches  uint64
	nr_failed_dispatches  uint64
	nr_sched_congested    uint64
	usersched_loop_tid    uint32 // set only for the loop wakeup preemption experiment

	adaptive_requests    uint64
	adaptive_preempts    uint64
	adaptive_no_running  uint64
	adaptive_not_earlier uint64
	adaptive_protected   uint64

	vtime_now                 uint64 // the global vruntime, in kernel mode
	usersched_last_preempt_at uint64
	usersched_needed          uint32 // whether the userspace scheduler should run
	nr_cpu_ids                uint64
)

// userExitInfo is struct user_exit_info, which the exit operation fills in for userspace.
type userExitInfo struct {
	Kind     int32
	ExitCode int64
	Reason   [128]byte
	Msg      [1024]byte
}

//go:section .data
var uei userExitInfo

// uei_dump holds the kernel's debug dump on exit; userspace resizes it to uei_dump_len before loading.
//
//go:section .data.uei_dump
var uei_dump [1]byte

// queuedTaskCtx is struct queued_task_ctx, a task sent to the userspace scheduler.
type queuedTaskCtx struct {
	Pid           int32
	CPU           int32 // where the task is running
	NrCPUsAllowed uint64
	Flags         uint64 // enqueue flags
	StartTs       uint64
	StopTs        uint64
	ExecRuntime   uint64 // CPU time since the last sleep
	Weight        uint64
	Vtime         uint64
	Tgid          int32
}

// dispatchedTaskCtx is struct dispatched_task_ctx, a task the userspace scheduler dispatches.
type dispatchedTaskCtx struct {
	Pid     int32
	CPU     int32 // where to dispatch it, or rlCPUAny
	Flags   uint64
	SliceNs uint64
	Vtime   uint64
	EnqCnt  uint64
}

// Arguments of the syscall programs userspace runs.
type taskCPUArg struct {
	Pid   int32
	CPU   int32
	Flags uint64
}

type preemptCPUArg struct {
	CPUID int32
}

type domainArg struct {
	LvlID        int32
	CPUID        int32
	SiblingCPUID int32
}

// Kernel structs the scheduler reads and writes, with the members it uses; the loader relocates each access.
type bpfCoreSchedExtEntity struct {
	Flags    uint32
	Weight   uint32
	Slice    uint64
	DsqVtime uint64
}

type bpfCoreTaskStruct struct {
	Pid               int32
	Tgid              int32
	Flags             uint32
	Comm              [taskCommLen]byte
	NrCpusAllowed     int32
	CpusPtr           unsafe.Pointer // const struct cpumask *
	MigrationDisabled uint16
	Scx               bpfCoreSchedExtEntity
	// RcuReadLockNesting exists only in a kernel built with CONFIG_PREEMPT_RCU; isMigrationDisabled checks for it.
	RcuReadLockNesting int32
}

// bpfCoreScxExitKind is enum scx_exit_kind.
type bpfCoreScxExitKind int32

type bpfCoreScxExitInfo struct {
	Kind     bpfCoreScxExitKind
	ExitCode int64
	Reason   unsafe.Pointer
	Msg      unsafe.Pointer
	Dump     unsafe.Pointer
}

// selectCPUAndArgs and dsqInsertVtimeArgs are struct scx_bpf_select_cpu_and_args and struct
// scx_bpf_dsq_insert_vtime_args, which pack the scalar arguments of the kfuncs Linux 6.19 added for
// scx_bpf_select_cpu_and and scx_bpf_dsq_insert_vtime. The bpfCore types name them for the checks that the kernel
// has them.
type selectCPUAndArgs struct {
	PrevCPU   int32
	WakeFlags uint64
	Flags     uint64
}

type dsqInsertVtimeArgs struct {
	DsqID    uint64
	Slice    uint64
	Vtime    uint64
	EnqFlags uint64
}

type bpfCoreScxBpfSelectCpuAndArgs struct{ selectCPUAndArgs }

type bpfCoreScxBpfDsqInsertVtimeArgs struct{ dsqInsertVtimeArgs }

// Variables of the bpfCore types, whose addresses the type checks take.
var (
	selectCPUAndArgsType   bpfCoreScxBpfSelectCpuAndArgs
	dsqInsertVtimeArgsType bpfCoreScxBpfDsqInsertVtimeArgs
)

// The scheduler's maps.
var (
	dispatch_latency = bpf.MapOf[uint32, uint64]{Type: bpf.MapTypeArray, MaxEntries: 64}

	// queued carries tasks to the userspace scheduler.
	queued = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: maxEnqueuedTasks * uint32(unsafe.Sizeof(queuedTaskCtx{}))}

	// dispatched carries the tasks the userspace scheduler dispatches.
	dispatched = bpf.MapDef{Type: bpf.MapTypeUserRingbuf, MaxEntries: maxEnqueuedTasks * uint32(unsafe.Sizeof(dispatchedTaskCtx{}))}

	// priority_tasks holds the time slice of each priority task by pid, and priority_tasks_prio its level, 0-20:
	// 0-9 preempt tasks of lower priority, 10-20 get a vruntime reduction.
	priority_tasks      = bpf.MapOf[uint32, uint64]{Type: bpf.MapTypeHash, MaxEntries: maxEnqueuedTasks}
	priority_tasks_prio = bpf.MapOf[uint32, uint32]{Type: bpf.MapTypeHash, MaxEntries: maxEnqueuedTasks}

	// running_task holds the pid running on each CPU.
	running_task = bpf.MapOf[int32, uint32]{Type: bpf.MapTypeHash, MaxEntries: maxCPUs}

	cpu_ctx_stor    = bpf.MapOf[uint32, cpuCtx]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}
	task_ctx_stor   = bpf.MapOf[int32, taskCtx]{Type: bpf.MapTypeTaskStorage, MapFlags: bpf.FNoPrealloc}
	usersched_timer = bpf.MapOf[uint32, userschedTimer]{Type: bpf.MapTypeArray, MaxEntries: 1}
)

// bpfKptrBpfCpumask is struct bpf_cpumask, held as a referenced kernel pointer.
type bpfKptrBpfCpumask struct{}

// bpfCoreBpfTimer is struct bpf_timer.
type bpfCoreBpfTimer struct {
	Opaque [2]uint64
}

// cpuCtx is struct cpu_ctx, the per-CPU context.
type cpuCtx struct {
	L2Cpumask *bpfKptrBpfCpumask
	L3Cpumask *bpfKptrBpfCpumask
}

// taskCtx is struct task_ctx, the per-task context.
type taskCtx struct {
	L2Cpumask            *bpfKptrBpfCpumask
	L3Cpumask            *bpfKptrBpfCpumask
	StartTs              uint64 // when the task last started running
	StopTs               uint64 // when the task last stopped running
	ExecRuntime          uint64 // CPU time since the last sleep
	PreviousBurstRuntime uint64
	AwakeVtime           uint64 // vruntime since the last sleep, in kernel mode
	LastWokeAt           uint64
	WakeupFreq           uint64
	UserspaceEnqueuedAt  uint64
}

// userschedTimer is struct usersched_timer, the heartbeat that wakes the userspace scheduler.
type userschedTimer struct {
	Timer bpfCoreBpfTimer
}

// bpfIterNum is struct bpf_iter_num, the state of an open-coded loop over integers, C's bpf_for.
type bpfIterNum struct {
	Opaque [1]uint64
}

// The kernel version and per-CPU variables, which scx's common.bpf.h and percpu.bpf.h declare. libbpf sets
// LINUX_KERNEL_VERSION itself; a __kconfig variable such as CONFIG_PREEMPT_RCU would make it read the kernel's
// Kconfig, which kernels without /proc/config.gz or /boot/config-* (virtme-ng's, for one) fail to load the object
// over, so isMigrationDisabled tests CONFIG_PREEMPT_RCU through a task_struct field instead.
//
//go:extern LINUX_KERNEL_VERSION
var LINUX_KERNEL_VERSION uint32

//go:extern sd_llc_id
var sd_llc_id int32

//go:extern sched_core_priority
var sched_core_priority int32

// kfuncs.
func bpfKfuncScxBpfCreateDsq(dsqID uint64, node int32) int32
func bpfKfuncScxBpfDsqNrQueued(dsqID uint64) int32
func bpfKfuncScxBpfKickCpu(cpu int32, flags uint64)
func bpfKfuncScxBpfPickIdleCpu(cpusAllowed unsafe.Pointer, flags uint64) int32
func bpfKfuncScxBpfTestAndClearCpuIdle(cpu int32) bool
func bpfKfuncScxBpfGetIdleSmtmask() unsafe.Pointer
func bpfKfuncScxBpfGetOnlineCpumask() unsafe.Pointer
func bpfKfuncScxBpfPutCpumask(mask unsafe.Pointer)
func bpfKfuncScxBpfSelectCpuDfl(p unsafe.Pointer, prevCPU int32, wakeFlags uint64, isIdle unsafe.Pointer) int32
func bpfKfuncScxBpfTaskCpu(p unsafe.Pointer) int32
func bpfKfuncScxBpfTaskRunning(p unsafe.Pointer) bool
func bpfKfuncScxBpfDispatchNrSlots() uint32
func bpfKfuncScxBpfDispatchCancel()
func bpfKfuncScxBpfNrCpuIds() uint32
func bpfKfuncScxBpfErrorBstr(fmt unsafe.Pointer, data unsafe.Pointer, size uint32)
func bpfKfuncScxBpfNow() uint64
func bpfKfuncBpfTaskFromPid(pid int32) unsafe.Pointer
func bpfKfuncBpfTaskRelease(p unsafe.Pointer)
func bpfKfuncBpfRcuReadLock()
func bpfKfuncBpfRcuReadUnlock()
func bpfKfuncBpfCpumaskCreate() unsafe.Pointer
func bpfKfuncBpfCpumaskRelease(mask unsafe.Pointer)
func bpfKfuncBpfCpumaskSetCpu(cpu uint32, mask unsafe.Pointer)
func bpfKfuncBpfCpumaskTestCpu(cpu uint32, mask unsafe.Pointer) bool
func bpfKfuncBpfCpumaskFirst(mask unsafe.Pointer) uint32
func bpfKfuncBpfIterNumNew(it unsafe.Pointer, start, end int32) int32
func bpfKfuncBpfIterNumNext(it unsafe.Pointer) unsafe.Pointer
func bpfKfuncBpfIterNumDestroy(it unsafe.Pointer)

// Versions of kfuncs that differ between kernels, as scx's compat.bpf.h declares them, each checked with
// bpf.KsymExists before it is called.
func bpfKfuncScxBpfDsqInsert___v2___compat(p unsafe.Pointer, dsqID, slice, enqFlags uint64) bool
func bpfKfuncScxBpfDsqInsert___v1(p unsafe.Pointer, dsqID, slice, enqFlags uint64)
func bpfKfuncScxBpfDispatch___compat(p unsafe.Pointer, dsqID, slice, enqFlags uint64)
func bpfKfunc__scxBpfDsqInsertVtime(p unsafe.Pointer, args unsafe.Pointer) bool
func bpfKfuncScxBpfDsqInsertVtime___compat(p unsafe.Pointer, dsqID, slice, vtime, enqFlags uint64)
func bpfKfuncScxBpfDispatchVtime___compat(p unsafe.Pointer, dsqID, slice, vtime, enqFlags uint64)
func bpfKfuncScxBpfDsqMoveToLocal___v2(dsqID, enqFlags uint64) bool
func bpfKfuncScxBpfDsqMoveToLocal___v1(dsqID uint64) bool
func bpfKfuncScxBpfConsume___old(dsqID uint64) bool
func bpfKfunc__scxBpfSelectCpuAnd(p unsafe.Pointer, cpusAllowed unsafe.Pointer, args unsafe.Pointer) int32
func bpfKfuncScxBpfSelectCpuAnd___compat(p unsafe.Pointer, prevCPU int32, wakeFlags uint64, cpusAllowed unsafe.Pointer, flags uint64) int32

// CO-RE existence checks.
func bpfCoreFieldExists(field unsafe.Pointer) int32
func bpfCoreTypeExists(typ unsafe.Pointer) int32

// --- scx library ---

// newScxFmt returns a NUL-terminated scx_bpf_error format string. scx_bpf_error_bstr takes a non-const char *fmt,
// which the verifier rejects for read-only memory such as a string literal, so each format lives in a writable
// variable, as scx's scx_bpf_error macro does with static char ___fmt[]. They are in .data.fmt, a map of their own,
// rather than .data, where TinyGo would put them before uei, which qumun's userspace reads at .data's start.
func newScxFmt(s string) (f [64]byte) {
	copy(f[:len(f)-1], s)
	return
}

//go:section .data.fmt
var fmtInvalidCPU = newScxFmt("Invalid cpu: %d")

//go:section .data.fmt
var fmtStatsTimerArm = newScxFmt("Failed to arm stats timer")

//go:section .data.fmt
var fmtSchedTimerLookup = newScxFmt("Failed to lookup scheduler timer")

//go:section .data.fmt
var fmtSchedTimerArm = newScxFmt("Failed to arm scheduler timer")

//go:section .data.fmt
var fmtCreatePcpuDSQ = newScxFmt("failed to create pcpu DSQ %d: %d")

//go:section .data.fmt
var fmtCreateSharedDSQ = newScxFmt("failed to create shared DSQ: %d")

//go:section .data.fmt
var fmtCreateSchedulerDSQ = newScxFmt("failed to create scheduler DSQ: %d")

// scxBpfError reports a fatal error and makes the kernel disable the scheduler, as scx's scx_bpf_error does.
func scxBpfError(f *[64]byte, args ...uint64) {
	var data [2]uint64
	for i := 0; i < len(args) && i < len(data); i++ {
		data[i] = args[i]
	}
	bpfKfuncScxBpfErrorBstr(unsafe.Pointer(f), unsafe.Pointer(&data), uint32(unsafe.Sizeof(data)))
}

// scxBpfDsqInsert inserts p into a DSQ, through the kfunc the kernel has.
func scxBpfDsqInsert(p *bpfCoreTaskStruct, dsqID, slice, enqFlags uint64) bool {
	if bpf.KsymExists(bpfKfuncScxBpfDsqInsert___v2___compat) {
		return bpfKfuncScxBpfDsqInsert___v2___compat(unsafe.Pointer(p), dsqID, slice, enqFlags)
	}
	if bpf.KsymExists(bpfKfuncScxBpfDsqInsert___v1) {
		bpfKfuncScxBpfDsqInsert___v1(unsafe.Pointer(p), dsqID, slice, enqFlags)
		return true
	}
	bpfKfuncScxBpfDispatch___compat(unsafe.Pointer(p), dsqID, slice, enqFlags)
	return true
}

// scxBpfDsqInsertVtime inserts p into a DSQ ordered by vtime, through the kfunc the kernel has.
func scxBpfDsqInsertVtime(p *bpfCoreTaskStruct, dsqID, slice, vtime, enqFlags uint64) bool {
	// The kfunc is weak, as compat.bpf.h declares it: the check for it, which the type check implies, makes it so.
	if bpfCoreTypeExists(unsafe.Pointer(&dsqInsertVtimeArgsType)) != 0 && bpf.KsymExists(bpfKfunc__scxBpfDsqInsertVtime) {
		args := dsqInsertVtimeArgs{DsqID: dsqID, Slice: slice, Vtime: vtime, EnqFlags: enqFlags}
		return bpfKfunc__scxBpfDsqInsertVtime(unsafe.Pointer(p), unsafe.Pointer(&args))
	}
	if bpf.KsymExists(bpfKfuncScxBpfDsqInsertVtime___compat) {
		bpfKfuncScxBpfDsqInsertVtime___compat(unsafe.Pointer(p), dsqID, slice, vtime, enqFlags)
		return true
	}
	bpfKfuncScxBpfDispatchVtime___compat(unsafe.Pointer(p), dsqID, slice, vtime, enqFlags)
	return true
}

// scxBpfDsqMoveToLocal moves the first task of a DSQ to the current CPU's local DSQ.
func scxBpfDsqMoveToLocal(dsqID, enqFlags uint64) bool {
	if bpf.KsymExists(bpfKfuncScxBpfDsqMoveToLocal___v2) {
		return bpfKfuncScxBpfDsqMoveToLocal___v2(dsqID, enqFlags)
	}
	if bpf.KsymExists(bpfKfuncScxBpfDsqMoveToLocal___v1) {
		return bpfKfuncScxBpfDsqMoveToLocal___v1(dsqID)
	}
	return bpfKfuncScxBpfConsume___old(dsqID)
}

// hasSelectCPUAnd reports whether the kernel has scx_bpf_select_cpu_and, __COMPAT_HAS_scx_bpf_select_cpu_and.
func hasSelectCPUAnd() bool {
	return bpfCoreTypeExists(unsafe.Pointer(&selectCPUAndArgsType)) != 0 ||
		bpf.KsymExists(bpfKfuncScxBpfSelectCpuAnd___compat)
}

// scxBpfSelectCPUAnd picks an idle CPU of cpusAllowed for p.
func scxBpfSelectCPUAnd(p *bpfCoreTaskStruct, prevCPU int32, wakeFlags uint64, cpusAllowed unsafe.Pointer, flags uint64) int32 {
	if bpfCoreTypeExists(unsafe.Pointer(&selectCPUAndArgsType)) != 0 && bpf.KsymExists(bpfKfunc__scxBpfSelectCpuAnd) {
		args := selectCPUAndArgs{PrevCPU: prevCPU, WakeFlags: wakeFlags, Flags: flags}
		return bpfKfunc__scxBpfSelectCpuAnd(unsafe.Pointer(p), cpusAllowed, unsafe.Pointer(&args))
	}
	return bpfKfuncScxBpfSelectCpuAnd___compat(unsafe.Pointer(p), prevCPU, wakeFlags, cpusAllowed, flags)
}

// scxBpfNow returns the current time, from the scheduler clock where the kernel has it.
func scxBpfNow() uint64 {
	if bpf.KsymExists(bpfKfuncScxBpfNow) {
		return bpfKfuncScxBpfNow()
	}
	return bpf.KtimeGetNs()
}

// isEnqCPUSelected reports whether ops.select_cpu ran for an enqueue, __COMPAT_is_enq_cpu_selected.
func isEnqCPUSelected(enqFlags uint64) bool {
	return enqFlags&scxEnqCPUSelected != 0
}

// isMigrationDisabled reports whether p cannot migrate to another CPU, as scx's is_migration_disabled.
func isMigrationDisabled(p *bpfCoreTaskStruct) bool {
	if bpfCoreFieldExists(unsafe.Pointer(&p.MigrationDisabled)) == 0 {
		return false
	}
	if p.MigrationDisabled == 1 {
		// CONFIG_PREEMPT_RCU, which adds task_struct's rcu_read_lock_nesting.
		if bpfCoreFieldExists(unsafe.Pointer(&p.RcuReadLockNesting)) != 0 {
			return uintptr(bpf.GetCurrentTaskBtf()) != uintptr(unsafe.Pointer(p))
		}
		if LINUX_KERNEL_VERSION >= 6<<16|18<<8 {
			return true
		}
		return uintptr(bpf.GetCurrentTaskBtf()) != uintptr(unsafe.Pointer(p))
	}
	return p.MigrationDisabled != 0
}

// cpuLLCID and cpuPriority return a CPU's last-level cache ID and core priority, from per-CPU kernel variables, as
// percpu.bpf.h's DEFINE_PER_CPU_VAL_FUNC functions.
func cpuLLCID(cpu int32) int32 {
	if !bpf.KsymExists(&sd_llc_id) {
		return errENOENT
	}
	p := bpf.PerCPUPtr(unsafe.Pointer(&sd_llc_id), uint32(cpu))
	if p == nil {
		return errEINVAL
	}
	return *(*int32)(p)
}

func cpuPriority(cpu int32) int32 {
	if !bpf.KsymExists(&sched_core_priority) {
		return errENOENT
	}
	p := bpf.PerCPUPtr(unsafe.Pointer(&sched_core_priority), uint32(cpu))
	if p == nil {
		return errEINVAL
	}
	return *(*int32)(p)
}

func scaleByTaskWeight(p *bpfCoreTaskStruct, value uint64) uint64 {
	return value * uint64(p.Scx.Weight) / 100
}

func scaleByTaskWeightInverse(p *bpfCoreTaskStruct, value uint64) uint64 {
	return value * 100 / uint64(p.Scx.Weight)
}

func timeBefore(a, b uint64) bool { return int64(a-b) < 0 }

func timeDelta(after, before uint64) int64 {
	if d := int64(after - before); d > 0 {
		return d
	}
	return 0
}

func atomicDec(p *uint64) { atomic.AddUint64(p, ^uint64(0)) }

// --- scheduler ---

// dbgMsg prints to the trace pipe when debug is set; msg ends in a NUL.
func dbgMsg(msg string, arg uint64) {
	if debug {
		bpf.Printk(msg, arg, 0, 0)
	}
}

// dbgTask prints a message about p, its pid and command, and arg, when debug is set; msg ends in a NUL.
func dbgTask(msg string, p *bpfCoreTaskStruct, arg uint64) {
	if debug {
		bpf.Printk(msg, uint64(p.Pid), uint64(uintptr(unsafe.Pointer(&p.Comm))), arg)
	}
}

func tryLookupCPUCtx(cpu int32) *cpuCtx {
	idx := uint32(0)
	return (*cpuCtx)(bpf.MapLookupPerCPUElem(unsafe.Pointer(&cpu_ctx_stor), unsafe.Pointer(&idx), uint32(cpu)))
}

func tryLookupTaskCtx(p *bpfCoreTaskStruct) *taskCtx {
	tctx := (*taskCtx)(bpf.TaskStorageGet(unsafe.Pointer(&task_ctx_stor), unsafe.Pointer(p), nil, 0))
	if tctx == nil {
		dbgTask("warning: failed to get task context for pid=%d (%s)\x00", p, 0)
	}
	return tctx
}

func isBelongUserschedTask(p *bpfCoreTaskStruct) bool { return uint32(p.Tgid) == usersched_pid }
func isKthread(p *bpfCoreTaskStruct) bool             { return p.Flags&pfKthread != 0 }
func isKswapd(p *bpfCoreTaskStruct) bool              { return p.Flags&(pfKswapd|pfKcompactd) != 0 }
func isKhugepaged(p *bpfCoreTaskStruct) bool {
	return khugepaged_pid != 0 && uint32(p.Pid) == khugepaged_pid
}
func isQueued(p *bpfCoreTaskStruct) bool { return p.Scx.Flags&uint32(__SCX_TASK_QUEUED) != 0 }

func setUserschedNeeded() { atomic.OrUint32(&usersched_needed, 1) }

func testAndClearUserschedNeeded() bool { return atomic.AndUint32(&usersched_needed, 0) == 1 }

// userschedHasPendingTasks reports whether the userspace scheduler has work to do.
func userschedHasPendingTasks() bool {
	if usersched_needed != 0 || nr_queued != 0 || nr_scheduled != 0 {
		return true
	}
	return bpf.RingbufQuery(unsafe.Pointer(&queued), 0) > 0 // BPF_RB_AVAIL_DATA
}

// cpuToDSQ returns a CPU's DSQ, or the shared DSQ for an invalid CPU.
func cpuToDSQ(cpu int32) uint64 {
	if cpu < 0 || cpu >= maxCPUs {
		scxBpfError(&fmtInvalidCPU, uint64(cpu))
		return sharedDSQ
	}
	return uint64(cpu)
}

// calcVtimeReduction returns the vruntime reduction of priority levels 10-20: 50% at 10 to 5% at 20.
func calcVtimeReduction(prio uint32, baseVtime uint64) uint64 {
	if prio < 10 || prio > 20 {
		return 0
	}
	reductionPct := uint64(190-prio*9) / 2
	return baseVtime * reductionPct / 100
}

// handlePriorityTask dispatches a priority task and reports whether it did. Levels 0-9 preempt tasks of lower
// priority; levels 10-20 get a vruntime reduction.
func handlePriorityTask(p *bpfCoreTaskStruct, prevCPU int32, enqFlags uint64, dispatchCounter *uint64) bool {
	pid := uint32(p.Pid)
	prioElem := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&priority_tasks), unsafe.Pointer(&pid)))
	if prioElem == nil {
		return false
	}
	taskPrio := uint32(0) // in priority_tasks without a level: the highest
	if tp := (*uint32)(bpf.MapLookupElem(unsafe.Pointer(&priority_tasks_prio), unsafe.Pointer(&pid))); tp != nil {
		taskPrio = *tp
	}
	prioSlice := *prioElem

	if taskPrio >= 10 && taskPrio <= 20 {
		reduction := calcVtimeReduction(taskPrio, p.Scx.DsqVtime)
		adjusted := uint64(0)
		if p.Scx.DsqVtime > reduction {
			adjusted = p.Scx.DsqVtime - reduction
		}
		cpu := bpfKfuncScxBpfPickIdleCpu(p.CpusPtr, 0)
		if cpu >= 0 {
			scxBpfDsqInsertVtime(p, cpuToDSQ(cpu), prioSlice, adjusted, enqFlags)
			atomic.AddUint64(dispatchCounter, 1)
			bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
			return true
		}
		scxBpfDsqInsertVtime(p, sharedDSQ, prioSlice, adjusted, enqFlags)
		atomic.AddUint64(dispatchCounter, 1)
		bpfKfuncScxBpfKickCpu(prevCPU, __SCX_KICK_IDLE)
		return true
	}

	cpu := bpfKfuncScxBpfPickIdleCpu(p.CpusPtr, 0)
	if cpu == errEBUSY {
		cpu = preemptibleCPU(p, prevCPU, taskPrio)
	}
	if cpu < 0 {
		return false
	}
	flags := __SCX_ENQ_PREEMPT
	if taskPrio >= runningPriority(cpu) {
		// Preempt only a task of strictly lower priority.
		flags = __SCX_ENQ_HEAD
	} else {
		// p takes the CPU over. Record it now rather than when p starts, so that a priority task that wakes in
		// between looks for another CPU instead of preempting p's.
		bpf.MapUpdateElem(unsafe.Pointer(&running_task), unsafe.Pointer(&cpu), unsafe.Pointer(&pid), bpf.Any)
	}
	scxBpfDsqInsert(p, __SCX_DSQ_LOCAL_ON|uint64(uint32(cpu)), prioSlice, flags)
	atomic.AddUint64(dispatchCounter, 1)
	bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
	return true
}

// priorityLevel returns pid's priority level, or defaultPriorityLevel for a task without one.
func priorityLevel(pid uint32) uint32 {
	if level := (*uint32)(bpf.MapLookupElem(unsafe.Pointer(&priority_tasks_prio), unsafe.Pointer(&pid))); level != nil {
		return *level
	}
	if bpf.MapLookupElem(unsafe.Pointer(&priority_tasks), unsafe.Pointer(&pid)) != nil {
		return 0
	}
	return defaultPriorityLevel
}

// runningPriority returns the priority level of the task running on cpu.
func runningPriority(cpu int32) uint32 {
	pid := (*uint32)(bpf.MapLookupElem(unsafe.Pointer(&running_task), unsafe.Pointer(&cpu)))
	if pid == nil {
		return defaultPriorityLevel
	}
	return priorityLevel(*pid)
}

// preemptibleCPU returns the CPU where a task of level taskPrio should run when no CPU is idle: prevCPU if it runs a
// task of lower priority, else the allowed CPU that runs the task of lowest priority. A local DSQ is not balanced
// between CPUs, so waiting on prevCPU for a task of the same level would leave p there while other CPUs run tasks it
// can preempt. If no CPU runs a task of lower priority, it returns prevCPU.
func preemptibleCPU(p *bpfCoreTaskStruct, prevCPU int32, taskPrio uint32) int32 {
	if p.NrCpusAllowed == 1 || runningPriority(prevCPU) > taskPrio {
		return prevCPU
	}
	best, bestPrio := prevCPU, taskPrio
	var it bpfIterNum
	bpfKfuncBpfIterNumNew(unsafe.Pointer(&it), 0, int32(nr_cpu_ids))
	for {
		i := (*int32)(bpfKfuncBpfIterNumNext(unsafe.Pointer(&it)))
		if i == nil {
			break
		}
		cpu := *i
		if !bpfKfuncBpfCpumaskTestCpu(uint32(cpu), p.CpusPtr) {
			continue
		}
		if prio := runningPriority(cpu); prio > bestPrio {
			best, bestPrio = cpu, prio
			if prio == defaultPriorityLevel {
				break
			}
		}
	}
	bpfKfuncBpfIterNumDestroy(unsafe.Pointer(&it))
	return best
}

// extendPriorityTask gives prev another slice if it is a preemptive priority task that wants to keep running, and
// reports whether it did. Without it, a level 0-9 task that outlives its slice waits for a whole slice of whichever
// task the DSQs hold, even one it could preempt: the kernel picks that task before it enqueues prev again. The kernel
// calls ops.dispatch only while the local DSQ is empty, so tasks of the same level on this CPU still take turns. After
// priorityRunLimitNs without a break the DSQs get their turn, so a priority task that never sleeps cannot starve them.
func extendPriorityTask(prev *bpfCoreTaskStruct) bool {
	pid := uint32(prev.Pid)
	slice := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&priority_tasks), unsafe.Pointer(&pid)))
	if slice == nil || priorityLevel(pid) >= 10 {
		return false
	}
	tctx := tryLookupTaskCtx(prev)
	if tctx == nil || scxBpfNow()-tctx.StartTs >= priorityRunLimitNs {
		return false
	}
	prev.Scx.Slice = *slice
	return true
}

func cpusShareCache(thisCPU, thatCPU int32) bool {
	if thisCPU == thatCPU {
		return true
	}
	return cpuLLCID(thisCPU) == cpuLLCID(thatCPU)
}

func isCPUFaster(thisCPU, thatCPU int32) bool {
	if thisCPU == thatCPU {
		return false
	}
	return cpuPriority(thisCPU) > cpuPriority(thatCPU)
}

func isSMTIdle(cpu int32) bool {
	if !smt_enabled {
		return true
	}
	mask := bpfKfuncScxBpfGetIdleSmtmask()
	idle := bpfKfuncBpfCpumaskTestCpu(uint32(cpu), mask)
	bpfKfuncScxBpfPutCpumask(mask)
	return idle
}

func isWakeup(wakeFlags uint64) bool { return wakeFlags&scxWakeTTWU != 0 }

// pickIdleCPU finds an idle CPU for p, accepting races that pick a CPU that is no longer idle.
func pickIdleCPU(p *bpfCoreTaskStruct, prevCPU int32, wakeFlags uint64) int32 {
	thisCPU := int32(bpf.GetSmpProcessorID())
	thisAllowed := bpfKfuncBpfCpumaskTestCpu(uint32(thisCPU), p.CpusPtr)

	if p.NrCpusAllowed == 1 {
		if bpfKfuncScxBpfTestAndClearCpuIdle(prevCPU) {
			return prevCPU
		}
		return errEBUSY
	}

	// On a wakeup from a faster CPU, move the wakee closer to the waker, unless both share a cache and the wakee's
	// CPU is a fully idle core.
	if isWakeup(wakeFlags) && isCPUFaster(thisCPU, prevCPU) && thisAllowed {
		if cpusShareCache(thisCPU, prevCPU) && isSMTIdle(prevCPU) && bpfKfuncScxBpfTestAndClearCpuIdle(prevCPU) {
			return prevCPU
		}
		prevCPU = thisCPU
	}

	// Kernels before 6.17 lack scx_bpf_select_cpu_and.
	if !hasSelectCPUAnd() {
		if wakeFlags == 0 {
			return errEBUSY
		}
		var isIdle bool
		cpu := bpfKfuncScxBpfSelectCpuDfl(unsafe.Pointer(p), prevCPU, wakeFlags, unsafe.Pointer(&isIdle))
		if isIdle {
			return cpu
		}
		return errEBUSY
	}
	return scxBpfSelectCPUAnd(p, prevCPU, wakeFlags, p.CpusPtr, 0)
}

// kickTaskCPU wakes cpu for p, or another CPU p can use if it cannot use cpu.
func kickTaskCPU(p *bpfCoreTaskStruct, cpu int32) {
	if !bpfKfuncBpfCpumaskTestCpu(uint32(cpu), p.CpusPtr) {
		// Kick it anyway: it may be locked and need to go back to idle.
		bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
		cpu = bpfKfuncScxBpfPickIdleCpu(p.CpusPtr, 0)
		if cpu < 0 {
			return
		}
	}
	bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
}

// preemptLaterDeadline preempts the task running on task's CPU if task has an earlier deadline.
func preemptLaterDeadline(task *dispatchedTaskCtx) {
	cpu := task.CPU
	atomic.AddUint64(&adaptive_requests, 1)
	pid := (*uint32)(bpf.MapLookupElem(unsafe.Pointer(&running_task), unsafe.Pointer(&cpu)))
	if pid == nil || int32(*pid) == task.Pid {
		return
	}
	running := (*bpfCoreTaskStruct)(bpfKfuncBpfTaskFromPid(int32(*pid)))
	if running == nil {
		return
	}
	tctx := tryLookupTaskCtx(running)
	switch {
	case !bpfKfuncScxBpfTaskRunning(unsafe.Pointer(running)) || bpfKfuncScxBpfTaskCpu(unsafe.Pointer(running)) != cpu:
		atomic.AddUint64(&adaptive_no_running, 1)
	case !timeBefore(task.Vtime, running.Scx.DsqVtime):
		atomic.AddUint64(&adaptive_not_earlier, 1)
	case isBelongUserschedTask(running) || tctx == nil:
		atomic.AddUint64(&adaptive_protected, 1)
	default:
		atomic.AddUint64(&adaptive_preempts, 1)
		bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_PREEMPT)
	}
	bpfKfuncBpfTaskRelease(unsafe.Pointer(running))
}

// recordDispatchLatency counts the time p waited in userspace in a power-of-two bucket.
func recordDispatchLatency(p *bpfCoreTaskStruct) {
	if !measure_latency {
		return
	}
	tctx := tryLookupTaskCtx(p)
	if tctx == nil || tctx.UserspaceEnqueuedAt == 0 {
		return
	}
	elapsed := bpf.KtimeGetNs() - tctx.UserspaceEnqueuedAt
	tctx.UserspaceEnqueuedAt = 0
	bucket := uint32(0)
	for i := 0; i < 63; i++ {
		if elapsed <= 1 {
			break
		}
		elapsed >>= 1
		bucket++
	}
	if count := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&dispatch_latency), unsafe.Pointer(&bucket))); count != nil {
		atomic.AddUint64(count, 1)
	}
}

// dispatchTask dispatches a task the userspace scheduler sent.
func dispatchTask(task *dispatchedTaskCtx) {
	enqFlags := task.Flags
	if adaptive_wakeup {
		enqFlags &^= __SCX_ENQ_PREEMPT
	}
	p := (*bpfCoreTaskStruct)(bpfKfuncBpfTaskFromPid(task.Pid))
	if p == nil {
		return // the task exited
	}
	recordDispatchLatency(p)
	prevCPU := bpfKfuncScxBpfTaskCpu(unsafe.Pointer(p))

	switch {
	case task.CPU == rlCPUAny:
		scxBpfDsqInsertVtime(p, sharedDSQ, task.SliceNs, task.Vtime, enqFlags)
		kickTaskCPU(p, prevCPU)
	case !bpfKfuncBpfCpumaskTestCpu(uint32(task.CPU), p.CpusPtr):
		// The CPU userspace picked cannot run the task.
		scxBpfDsqInsertVtime(p, sharedDSQ, task.SliceNs, task.Vtime, enqFlags)
		atomic.AddUint64(&nr_bounce_dispatches, 1)
		kickTaskCPU(p, prevCPU)
	default:
		if task.Vtime != 0 {
			scxBpfDsqInsertVtime(p, cpuToDSQ(task.CPU), task.SliceNs, task.Vtime, enqFlags)
			atomic.AddUint64(&nr_user_dispatches, 1)
		} else {
			curPid := task.Pid
			if bpf.MapLookupElem(unsafe.Pointer(&priority_tasks), unsafe.Pointer(&curPid)) == nil {
				scxBpfDsqInsertVtime(p, cpuToDSQ(task.CPU), task.SliceNs, task.Vtime, enqFlags)
				atomic.AddUint64(&nr_user_dispatches, 1)
			}
		}
		// The task's affinity may have changed: cancel the dispatch, and the kernel enqueues it again.
		if !bpfKfuncBpfCpumaskTestCpu(uint32(task.CPU), p.CpusPtr) {
			bpfKfuncScxBpfDispatchCancel()
			atomic.AddUint64(&nr_cancel_dispatches, 1)
			break
		}
		if adaptive_wakeup && task.Flags&__SCX_ENQ_PREEMPT != 0 {
			preemptLaterDeadline(task)
		}
		bpfKfuncScxBpfKickCpu(task.CPU, __SCX_KICK_IDLE)
	}
	bpfKfuncBpfTaskRelease(unsafe.Pointer(p))
}

// canDirectDispatch reports whether a task can go straight to cpu's DSQ.
func canDirectDispatch(cpu int32) bool {
	return bpfKfuncScxBpfDsqNrQueued(sharedDSQ) == 0 && bpfKfuncScxBpfDsqNrQueued(cpuToDSQ(cpu)) == 0
}

// calcAvg returns the exponentially weighted moving average old*.75 + new*.25.
func calcAvg(oldVal, newVal uint64) uint64 { return oldVal - oldVal>>2 + newVal>>2 }

// updateFreq folds the frequency of an interval into freq.
func updateFreq(freq, interval uint64) uint64 { return calcAvg(freq, 100*nsecPerMsec/interval) }

// taskDeadline returns p's deadline in kernel mode: its vruntime plus its vruntime since it last slept, which
// favors tasks that run in short bursts.
func taskDeadline(p *bpfCoreTaskStruct, cpu int32, tctx *taskCtx) uint64 {
	qThresh := uint64(1)
	if t := starvationThreshNs / default_slice; t > 1 {
		qThresh = t
	}
	nrQueue := uint64(bpfKfuncScxBpfDsqNrQueued(cpuToDSQ(cpu))) + uint64(bpfKfuncScxBpfDsqNrQueued(sharedDSQ))
	lagScale := tctx.WakeupFreq
	if lagScale < 1 {
		lagScale = 1
	}
	awakeMax := scaleByTaskWeightInverse(p, slice_lag)

	// Scale the credit by the queue pressure, and give none when the queued work spans the starvation window.
	if nrQueue*default_slice >= starvationThreshNs {
		lagScale = 1
	} else if lagScale = lagScale * qThresh / (qThresh + nrQueue); lagScale < 1 {
		lagScale = 1
	}

	vtimeMin := vtime_now - scaleByTaskWeight(p, slice_lag*lagScale)
	if timeBefore(p.Scx.DsqVtime, vtimeMin) {
		p.Scx.DsqVtime = vtimeMin
	}
	if timeBefore(awakeMax, tctx.AwakeVtime) {
		tctx.AwakeVtime = awakeMax
	}
	return p.Scx.DsqVtime + tctx.AwakeVtime
}

// taskSlice returns a time slice scaled by p's weight and the number of waiting tasks, in kernel mode.
func taskSlice(p *bpfCoreTaskStruct, cpu int32) uint64 {
	nrWait := uint64(bpfKfuncScxBpfDsqNrQueued(cpuToDSQ(cpu))) + uint64(bpfKfuncScxBpfDsqNrQueued(sharedDSQ))
	if nrWait < 1 {
		nrWait = 1
	}
	return scaleByTaskWeight(p, default_slice) / nrWait
}

func isPCPUTask(p *bpfCoreTaskStruct) bool { return p.NrCpusAllowed == 1 || isMigrationDisabled(p) }

// dispatchTaskKernelMode inserts p into a DSQ by deadline, in kernel mode.
func dispatchTaskKernelMode(p *bpfCoreTaskStruct, dsq uint64, cpu int32, enqFlags uint64) {
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		scxBpfDsqInsertVtime(p, dsq, default_slice, p.Scx.DsqVtime, enqFlags)
	} else {
		scxBpfDsqInsertVtime(p, dsq, taskSlice(p, cpu), taskDeadline(p, cpu, tctx), enqFlags)
	}
	atomic.AddUint64(&nr_kernel_dispatches, 1)
}

// selectCPUArgs are select_cpu's: (struct task_struct *p, s32 prev_cpu, u64 wake_flags).
type selectCPUArgs struct {
	P         *bpfCoreTaskStruct
	PrevCPU   int32
	_         int32
	WakeFlags uint64
}

func goland_select_cpu(ctx unsafe.Pointer) int32 {
	args := (*selectCPUArgs)(ctx)
	p, prevCPU, wakeFlags := args.P, args.PrevCPU, args.WakeFlags
	thisCPU := int32(bpf.GetSmpProcessorID())
	thisAllowed := bpfKfuncBpfCpumaskTestCpu(uint32(thisCPU), p.CpusPtr)

	// Use a CPU the task can run on: prev_cpu, else the waker's, else the first allowed.
	if !bpfKfuncBpfCpumaskTestCpu(uint32(prevCPU), p.CpusPtr) {
		if thisAllowed {
			prevCPU = thisCPU
		} else {
			prevCPU = int32(bpfKfuncBpfCpumaskFirst(p.CpusPtr))
		}
	}
	// .dispatch dispatches the userspace scheduler, and userspace picks the CPUs of the others.
	if !kernel_mode && isBelongUserschedTask(p) {
		return prevCPU
	}
	if !builtin_idle && !kernel_mode {
		return prevCPU
	}

	cpu := pickIdleCPU(p, prevCPU, wakeFlags)
	if cpu < 0 {
		return prevCPU
	}
	if canDirectDispatch(cpu) {
		if kernel_mode {
			dispatchTaskKernelMode(p, cpuToDSQ(cpu), cpu, 0)
		} else {
			scxBpfDsqInsertVtime(p, cpuToDSQ(cpu), default_slice, p.Scx.DsqVtime, 0)
			atomic.AddUint64(&nr_kernel_dispatches, 1)
		}
	}
	return cpu
}

// do_preempt preempts a CPU for the userspace scheduler.
//
//export do_preempt
func do_preempt(ctx unsafe.Pointer) int32 {
	input := (*preemptCPUArg)(ctx)
	bpfKfuncScxBpfKickCpu(input.CPUID, __SCX_KICK_PREEMPT)
	return 0
}

// rs_select_cpu picks and wakes an idle CPU for a task, for the userspace scheduler.
//
//export rs_select_cpu
func rs_select_cpu(ctx unsafe.Pointer) int32 {
	input := (*taskCPUArg)(ctx)
	cpu := input.CPU
	p := (*bpfCoreTaskStruct)(bpfKfuncBpfTaskFromPid(input.Pid))
	if p == nil {
		return errEINVAL
	}
	// The current CPU is idle enough when no other task waits: the scheduler, which runs on it, releases it soon.
	if cpu == int32(bpf.GetSmpProcessorID()) {
		nrTasks := nr_running + nr_queued + nr_scheduled + 1
		if nrTasks < nr_online_cpus && bpfKfuncScxBpfDsqNrQueued(uint64(cpu)) == 0 {
			bpfKfuncBpfTaskRelease(unsafe.Pointer(p))
			return cpu
		}
	}
	bpfKfuncBpfRcuReadLock()
	if !hasSelectCPUAnd() {
		// Older kernels allow the built-in idle selection only from select_cpu and enqueue.
		if !bpfKfuncScxBpfTestAndClearCpuIdle(cpu) {
			cpu = bpfKfuncScxBpfPickIdleCpu(p.CpusPtr, 0)
		}
	} else {
		cpu = pickIdleCPU(p, cpu, scxWakeTTWU)
	}
	bpfKfuncBpfRcuReadUnlock()
	bpfKfuncBpfTaskRelease(unsafe.Pointer(p))
	return cpu
}

// getTaskInfo fills in task with what the userspace scheduler needs to know of p.
func getTaskInfo(task *queuedTaskCtx, p *bpfCoreTaskStruct, prevCPU int32, enqFlags uint64) {
	tctx := tryLookupTaskCtx(p)
	task.Pid = p.Pid
	task.CPU = prevCPU
	task.NrCPUsAllowed = uint64(p.NrCpusAllowed)
	task.Flags = enqFlags
	task.StartTs, task.StopTs, task.ExecRuntime = 0, 0, 0
	if tctx != nil {
		task.StartTs = tctx.StartTs
		task.StopTs = tctx.StopTs
		task.ExecRuntime = tctx.ExecRuntime
		if adaptive_wakeup && enqFlags&__SCX_ENQ_WAKEUP != 0 {
			task.ExecRuntime = tctx.PreviousBurstRuntime
		}
	}
	task.Weight = uint64(p.Scx.Weight)
	task.Vtime = p.Scx.DsqVtime
	task.Tgid = p.Tgid
}

func schedCongested(p *bpfCoreTaskStruct) {
	dbgTask("congested: pid=%d (%s)\x00", p, 0)
	atomic.AddUint64(&nr_sched_congested, 1)
}

// isQueuedWakeup reports whether p was enqueued as a remote wakeup, without ops.select_cpu.
func isQueuedWakeup(p *bpfCoreTaskStruct, enqFlags uint64) bool {
	return !isEnqCPUSelected(enqFlags) && !bpfKfuncScxBpfTaskRunning(unsafe.Pointer(p))
}

// queueTaskToUserspace sends p to the userspace scheduler, or, when its queue is full, to the shared DSQ.
func queueTaskToUserspace(p *bpfCoreTaskStruct, prevCPU int32, enqFlags uint64) {
	task := (*queuedTaskCtx)(bpf.RingbufReserve(unsafe.Pointer(&queued), uint64(unsafe.Sizeof(queuedTaskCtx{})), 0))
	if task == nil {
		schedCongested(p)
		scxBpfDsqInsertVtime(p, sharedDSQ, __SCX_SLICE_DFL, p.Scx.DsqVtime, enqFlags)
		atomic.AddUint64(&nr_kernel_dispatches, 1)
		return
	}
	dbgTask("enqueue: pid=%d (%s)\x00", p, 0)
	getTaskInfo(task, p, prevCPU, enqFlags)
	if measure_latency {
		if tctx := tryLookupTaskCtx(p); tctx != nil {
			tctx.UserspaceEnqueuedAt = bpf.KtimeGetNs()
		}
	}
	// Count it before publishing it: the consumer checks nr_queued after taking it.
	atomic.AddUint64(&nr_queued, 1)
	bpf.RingbufSubmit(unsafe.Pointer(task), 0)
}

// enqueueTaskKernelMode schedules p in BPF, by deadline, in kernel mode.
func enqueueTaskKernelMode(p *bpfCoreTaskStruct, enqFlags uint64) {
	prevCPU := bpfKfuncScxBpfTaskCpu(unsafe.Pointer(p))

	// Per-CPU kthreads, kswapd, and khugepaged run first on their CPUs, as stalling them can stall the system.
	if (isKthread(p) && p.NrCpusAllowed == 1) || isKswapd(p) || isKhugepaged(p) {
		scxBpfDsqInsert(p, __SCX_DSQ_LOCAL, taskSlice(p, prevCPU), enqFlags)
		atomic.AddUint64(&nr_kernel_dispatches, 1)
		return
	}
	if handlePriorityTask(p, prevCPU, enqFlags, &nr_kernel_dispatches) {
		return
	}
	if isPCPUTask(p) {
		dispatchTaskKernelMode(p, cpuToDSQ(prevCPU), prevCPU, enqFlags)
		return
	}
	// Dispatch to an idle CPU if ops.select_cpu was skipped.
	if !isEnqCPUSelected(enqFlags) && !bpfKfuncScxBpfTaskRunning(unsafe.Pointer(p)) {
		if cpu := pickIdleCPU(p, prevCPU, 0); cpu >= 0 {
			dispatchTaskKernelMode(p, cpuToDSQ(cpu), cpu, enqFlags)
			if prevCPU != cpu || !bpfKfuncScxBpfTaskRunning(unsafe.Pointer(p)) {
				bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
			}
			return
		}
	}
	dispatchTaskKernelMode(p, sharedDSQ, prevCPU, enqFlags)
	bpfKfuncScxBpfKickCpu(prevCPU, __SCX_KICK_IDLE)
}

// enqueueUserschedTask queues the userspace scheduler, which runs on an idle CPU when it has work.
func enqueueUserschedTask(p *bpfCoreTaskStruct, enqFlags uint64) {
	if userschedHasPendingTasks() {
		if cpu := bpfKfuncScxBpfPickIdleCpu(p.CpusPtr, 0); cpu >= 0 {
			scxBpfDsqInsert(p, __SCX_DSQ_LOCAL_ON|uint64(uint32(cpu)), default_slice, __SCX_ENQ_LAST)
			bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
			return
		}
		if usersched_loop_tid != 0 && uint32(p.Pid) == usersched_loop_tid && enqFlags&__SCX_ENQ_WAKEUP != 0 {
			now := scxBpfNow()
			last := usersched_last_preempt_at
			cpu := bpfKfuncScxBpfTaskCpu(unsafe.Pointer(p))
			if bpfKfuncBpfCpumaskTestCpu(uint32(cpu), p.CpusPtr) && now-last >= userschedPreemptNs &&
				atomic.CompareAndSwapUint64(&usersched_last_preempt_at, last, now) {
				scxBpfDsqInsert(p, __SCX_DSQ_LOCAL_ON|uint64(uint32(cpu)), default_slice, __SCX_ENQ_PREEMPT)
				bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_PREEMPT)
				return
			}
		}
	}
	scxBpfDsqInsert(p, schedDSQ, default_slice, __SCX_ENQ_LAST)
}

// enqueueArgs are enqueue's and runnable's: (struct task_struct *p, u64 enq_flags).
type enqueueArgs struct {
	P        *bpfCoreTaskStruct
	EnqFlags uint64
}

func goland_enqueue(ctx unsafe.Pointer) int32 {
	args := (*enqueueArgs)(ctx)
	p, enqFlags := args.P, args.EnqFlags
	prevCPU := bpfKfuncScxBpfTaskCpu(unsafe.Pointer(p))
	wakeup := isQueuedWakeup(p, enqFlags)

	if kernel_mode {
		enqueueTaskKernelMode(p, enqFlags)
		return 0
	}
	if isBelongUserschedTask(p) {
		enqueueUserschedTask(p, enqFlags)
		return 0
	}
	if (isKthread(p) && p.NrCpusAllowed == 1 && early_processing) || isKswapd(p) || isKhugepaged(p) {
		cpu := bpfKfuncScxBpfTaskCpu(unsafe.Pointer(p))
		scxBpfDsqInsertVtime(p, cpuToDSQ(cpu), default_slice, p.Scx.DsqVtime, enqFlags)
		atomic.AddUint64(&nr_kernel_dispatches, 1)
		return 0
	}
	if handlePriorityTask(p, prevCPU, enqFlags, &nr_user_dispatches) {
		return 0
	}

	// With builtin_idle, a wakeup that skipped ops.select_cpu may go straight to an idle CPU; every other task
	// goes to the userspace scheduler.
	if !(builtin_idle && wakeup) {
		queueTaskToUserspace(p, prevCPU, enqFlags)
	} else if cpu := pickIdleCPU(p, prevCPU, 0); cpu < 0 {
		queueTaskToUserspace(p, prevCPU, enqFlags)
	} else {
		// Wake the CPU either way, so it can go back to idle.
		prevCPU, wakeup = cpu, true
		if bpfKfuncScxBpfDsqNrQueued(sharedDSQ) == 0 && bpfKfuncScxBpfDsqNrQueued(cpuToDSQ(cpu)) == 0 {
			// The task's affinity may have changed since the CPU was picked; it is enqueued again then.
			if bpfKfuncBpfCpumaskTestCpu(uint32(cpu), p.CpusPtr) {
				scxBpfDsqInsertVtime(p, cpuToDSQ(cpu), __SCX_SLICE_DFL, p.Scx.DsqVtime, enqFlags)
				atomic.AddUint64(&nr_kernel_dispatches, 1)
			}
		} else {
			queueTaskToUserspace(p, prevCPU, enqFlags)
		}
	}
	if wakeup {
		bpfKfuncScxBpfKickCpu(prevCPU, __SCX_KICK_IDLE)
	}
	return 0
}

// handleDispatchedTask dispatches one task of the dispatched user ring buffer. Its result is the C version's,
// !!scx_bpf_dispatch_nr_slots(): 1, which stops the drain, while a dispatch slot is left.
func handleDispatchedTask(dynptr, context unsafe.Pointer) int64 {
	task := (*dispatchedTaskCtx)(bpf.DynptrData(dynptr, 0, uint32(unsafe.Sizeof(dispatchedTaskCtx{}))))
	if task == nil {
		return 0
	}
	dispatchTask(task)
	if bpfKfuncScxBpfDispatchNrSlots() != 0 {
		return 1
	}
	return 0
}

// keepRunning reports whether p can keep running on its CPU from ops.dispatch, in kernel mode.
func keepRunning(p *bpfCoreTaskStruct) bool { return isQueued(p) }

// dispatchArgs are dispatch's: (s32 cpu, struct task_struct *prev).
type dispatchArgs struct {
	CPU  int32
	_    int32
	Prev *bpfCoreTaskStruct
}

func goland_dispatch(ctx unsafe.Pointer) int32 {
	args := (*dispatchArgs)(ctx)
	cpu, prev := args.CPU, args.Prev

	if kernel_mode {
		if prev != nil && keepRunning(prev) && extendPriorityTask(prev) {
			return 0
		}
		if scxBpfDsqMoveToLocal(cpuToDSQ(cpu), 0) || scxBpfDsqMoveToLocal(sharedDSQ, 0) {
			return 0
		}
		// No other task wants to run: give the current one another slice.
		if prev != nil && keepRunning(prev) {
			prev.Scx.Slice = taskSlice(prev, cpu)
		}
		return 0
	}

	// Publish the userspace scheduler's decisions before scheduling more work for it.
	if ret := bpf.UserRingbufDrain(unsafe.Pointer(&dispatched), bpf.Callback(handleDispatchedTask), nil,
		bpf.RingbufNoWakeup); ret < 0 {
		dbgMsg("User ringbuf drain error: %d\x00", uint64(ret))
	}

	// Run the userspace scheduler if it has work, up to maxUserschedDispatch threads of it.
	if userschedHasPendingTasks() {
		consumed := 0
		for consumed < maxUserschedDispatch && scxBpfDsqMoveToLocal(schedDSQ, 0) {
			consumed++
		}
		if consumed != 0 {
			return 0
		}
	}
	if scxBpfDsqMoveToLocal(cpuToDSQ(cpu), 0) || scxBpfDsqMoveToLocal(sharedDSQ, 0) {
		return 0
	}
	// No other task wants to run: give the current one another slice, the userspace scheduler only while it has
	// work.
	if prev != nil && isQueued(prev) && (!isBelongUserschedTask(prev) || userschedHasPendingTasks()) {
		prev.Scx.Slice = default_slice
	}
	return 0
}

func goland_runnable(ctx unsafe.Pointer) int32 {
	p := (*enqueueArgs)(ctx).P
	now := bpf.KtimeGetNs()
	if !kernel_mode && isBelongUserschedTask(p) {
		return 0
	}
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return 0
	}
	if adaptive_wakeup {
		tctx.PreviousBurstRuntime = tctx.ExecRuntime
	}
	tctx.ExecRuntime = 0

	if kernel_mode {
		tctx.AwakeVtime = 0
		// Fold the time since the last wakeup into the wakeup frequency, capped.
		deltaT := uint64(1)
		if now > tctx.LastWokeAt {
			deltaT = now - tctx.LastWokeAt
		}
		freq := updateFreq(tctx.WakeupFreq, deltaT)
		if freq > maxWakeupFreq {
			freq = maxWakeupFreq
		}
		tctx.WakeupFreq = freq
		tctx.LastWokeAt = now
	}
	return 0
}

// taskArgs are the arguments of the operations that take only a task.
type taskArgs struct {
	P *bpfCoreTaskStruct
}

func goland_running(ctx unsafe.Pointer) int32 {
	p := (*taskArgs)(ctx).P
	cpu := bpfKfuncScxBpfTaskCpu(unsafe.Pointer(p))
	pid := uint32(p.Pid)
	bpf.MapUpdateElem(unsafe.Pointer(&running_task), unsafe.Pointer(&cpu), unsafe.Pointer(&pid), bpf.Any)

	if !kernel_mode && isBelongUserschedTask(p) {
		usersched_last_run_at = scxBpfNow()
		return 0
	}
	dbgTask("start: pid=%d (%s) cpu=%ld\x00", p, uint64(cpu))
	atomic.AddUint64(&nr_running, 1)

	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return 0
	}
	tctx.StartTs = scxBpfNow()
	if kernel_mode && timeBefore(vtime_now, p.Scx.DsqVtime) {
		vtime_now = p.Scx.DsqVtime
	}
	return 0
}

// stoppingArgs are stopping's: (struct task_struct *p, bool runnable).
type stoppingArgs struct {
	P        *bpfCoreTaskStruct
	Runnable uint64
}

func goland_stopping(ctx unsafe.Pointer) int32 {
	p := (*stoppingArgs)(ctx).P
	now := scxBpfNow()

	if !kernel_mode && isBelongUserschedTask(p) {
		if nr_scheduled+nr_queued == 0 {
			testAndClearUserschedNeeded()
		}
		return 0
	}
	dbgTask("stop: pid=%d (%s) cpu=%ld\x00", p, uint64(bpfKfuncScxBpfTaskCpu(unsafe.Pointer(p))))
	atomicDec(&nr_running)

	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return 0
	}
	tctx.StopTs = now
	tctx.ExecRuntime += now - tctx.StartTs

	if kernel_mode {
		deltaVtime := scaleByTaskWeightInverse(p, now-tctx.StartTs)
		p.Scx.DsqVtime += deltaVtime
		tctx.AwakeVtime += deltaVtime
	}
	return 0
}

func goland_enable(ctx unsafe.Pointer) int32 {
	p := (*taskArgs)(ctx).P
	if kernel_mode {
		p.Scx.DsqVtime = vtime_now
	} else {
		p.Scx.DsqVtime = 0
	}
	p.Scx.Slice = __SCX_SLICE_DFL
	return 0
}

// replaceCpumask stores a new cpumask in *slot, releasing the one it held.
func replaceCpumask(slot **bpfKptrBpfCpumask) int32 {
	mask := bpfKfuncBpfCpumaskCreate()
	if mask == nil {
		return errENOMEM
	}
	if old := bpf.KptrXchg(unsafe.Pointer(slot), mask); old != nil {
		bpfKfuncBpfCpumaskRelease(old)
	}
	return 0
}

// goland_init_task creates the context of a new task; it may sleep.
func goland_init_task(ctx unsafe.Pointer) int32 {
	p := (*taskArgs)(ctx).P
	tctx := (*taskCtx)(bpf.TaskStorageGet(unsafe.Pointer(&task_ctx_stor), unsafe.Pointer(p), nil,
		bpf.LocalStorageGetFCreate))
	if tctx == nil {
		return errENOMEM
	}
	if err := replaceCpumask(&tctx.L2Cpumask); err != 0 {
		return err
	}
	return replaceCpumask(&tctx.L3Cpumask)
}

// userschedTimerFn wakes the userspace scheduler when it has not run for a timer period, so an idle system does
// not trip the sched_ext watchdog, and rearms the timer.
func userschedTimerFn(m, key, timer unsafe.Pointer) int64 {
	if timeDelta(scxBpfNow(), usersched_last_run_at) >= userschedTimerNs {
		bpfKfuncBpfRcuReadLock()
		if p := bpfKfuncBpfTaskFromPid(int32(usersched_pid)); p != nil {
			setUserschedNeeded()
			bpfKfuncScxBpfKickCpu(bpfKfuncScxBpfTaskCpu(p), __SCX_KICK_IDLE)
			bpfKfuncBpfTaskRelease(p)
		}
		bpfKfuncBpfRcuReadUnlock()
	}
	if bpf.TimerStart(timer, userschedTimerNs, 0) != 0 {
		scxBpfError(&fmtStatsTimerArm)
	}
	return 0
}

func userschedTimerInit() int32 {
	key := uint32(0)
	t := (*userschedTimer)(bpf.MapLookupElem(unsafe.Pointer(&usersched_timer), unsafe.Pointer(&key)))
	if t == nil {
		scxBpfError(&fmtSchedTimerLookup)
		return errESRCH
	}
	bpf.TimerInit(unsafe.Pointer(&t.Timer), unsafe.Pointer(&usersched_timer), clockBoottime)
	bpf.TimerSetCallback(unsafe.Pointer(&t.Timer), bpf.Callback(userschedTimerFn))
	err := int32(bpf.TimerStart(unsafe.Pointer(&t.Timer), userschedTimerNs, 0))
	if err != 0 {
		scxBpfError(&fmtSchedTimerArm)
	}
	return err
}

// getNrOnlineCPUs counts the online CPUs.
func getNrOnlineCPUs() uint64 {
	online := bpfKfuncScxBpfGetOnlineCpumask()
	cpus := uint64(0)
	var it bpfIterNum
	bpfKfuncBpfIterNumNew(unsafe.Pointer(&it), 0, int32(nr_cpu_ids))
	for {
		i := (*int32)(bpfKfuncBpfIterNumNext(unsafe.Pointer(&it)))
		if i == nil {
			break
		}
		if bpfKfuncBpfCpumaskTestCpu(uint32(*i), online) {
			cpus++
		}
	}
	bpfKfuncBpfIterNumDestroy(unsafe.Pointer(&it))
	bpfKfuncScxBpfPutCpumask(online)
	return cpus
}

// dsqInit creates a DSQ for each CPU, the shared DSQ, and the userspace scheduler's DSQ.
func dsqInit() int32 {
	nr_online_cpus = getNrOnlineCPUs()

	var it bpfIterNum
	var err int32
	bpfKfuncBpfIterNumNew(unsafe.Pointer(&it), 0, int32(nr_cpu_ids))
	for {
		cpu := (*int32)(bpfKfuncBpfIterNumNext(unsafe.Pointer(&it)))
		if cpu == nil {
			break
		}
		if err = bpfKfuncScxBpfCreateDsq(cpuToDSQ(*cpu), -1); err != 0 {
			scxBpfError(&fmtCreatePcpuDSQ, uint64(*cpu), uint64(err))
			break
		}
	}
	bpfKfuncBpfIterNumDestroy(unsafe.Pointer(&it))
	if err != 0 {
		return err
	}
	if err = bpfKfuncScxBpfCreateDsq(sharedDSQ, -1); err != 0 {
		scxBpfError(&fmtCreateSharedDSQ, uint64(err))
		return err
	}
	if err = bpfKfuncScxBpfCreateDsq(schedDSQ, -1); err != 0 {
		scxBpfError(&fmtCreateSchedulerDSQ, uint64(err))
		return err
	}
	return 0
}

// enable_sibling_cpu adds a sibling to a CPU's L2 or L3 cache domain, for the userspace scheduler.
//
//export enable_sibling_cpu
func enable_sibling_cpu(ctx unsafe.Pointer) int32 {
	input := (*domainArg)(ctx)
	cctx := tryLookupCPUCtx(input.CPUID)
	if cctx == nil {
		return errENOENT
	}
	var slot **bpfKptrBpfCpumask
	switch input.LvlID {
	case 2:
		slot = &cctx.L2Cpumask
	case 3:
		slot = &cctx.L3Cpumask
	default:
		return errEINVAL
	}
	if *slot == nil {
		if err := replaceCpumask(slot); err != 0 {
			return err
		}
	}
	bpfKfuncBpfRcuReadLock()
	if mask := *slot; mask != nil {
		bpfKfuncBpfCpumaskSetCpu(uint32(input.SiblingCPUID), unsafe.Pointer(mask))
	}
	bpfKfuncBpfRcuReadUnlock()
	return 0
}

// goland_init initializes the scheduler; it sleeps, creating DSQs.
//
//go:section struct_ops.s
func goland_init(ctx unsafe.Pointer) int32 {
	nr_cpu_ids = uint64(bpfKfuncScxBpfNrCpuIds())
	if err := dsqInit(); err != 0 {
		return err
	}
	// The userspace scheduler's heartbeat; kernel mode has no userspace scheduler.
	if !kernel_mode {
		return userschedTimerInit()
	}
	return 0
}

// goland_exit_task forgets a task's priority.
func goland_exit_task(ctx unsafe.Pointer) int32 {
	pid := uint32((*taskArgs)(ctx).P.Pid)
	bpf.MapDeleteElem(unsafe.Pointer(&priority_tasks), unsafe.Pointer(&pid))
	bpf.MapDeleteElem(unsafe.Pointer(&priority_tasks_prio), unsafe.Pointer(&pid))
	return 0
}

// exitArgs are exit's: (struct scx_exit_info *ei).
type exitArgs struct {
	Ei *bpfCoreScxExitInfo
}

// goland_exit records why the scheduler exited, UEI_RECORD.
func goland_exit(ctx unsafe.Pointer) int32 {
	ei := (*exitArgs)(ctx).Ei
	bpf.ProbeReadKernelStr(unsafe.Pointer(&uei.Reason), uint32(len(uei.Reason)), ei.Reason)
	bpf.ProbeReadKernelStr(unsafe.Pointer(&uei.Msg), uint32(len(uei.Msg)), ei.Msg)
	bpf.ProbeReadKernelStr(unsafe.Pointer(&uei_dump), uei_dump_len, ei.Dump)
	if bpfCoreFieldExists(unsafe.Pointer(&ei.ExitCode)) != 0 {
		uei.ExitCode = ei.ExitCode
	}
	// A compare-and-swap for its memory barrier.
	atomic.CompareAndSwapInt32(&uei.Kind, uei.Kind, int32(ei.Kind))
	return 0
}

// updateIdleArgs are update_idle's: (s32 cpu, bool idle).
type updateIdleArgs struct {
	CPU  int32
	_    int32
	Idle uint8
}

// goland_update_idle wakes the userspace scheduler when a CPU goes idle while it has tasks to schedule.
func goland_update_idle(ctx unsafe.Pointer) int32 {
	args := (*updateIdleArgs)(ctx)
	if kernel_mode || args.Idle == 0 {
		return 0
	}
	if nr_queued != 0 || nr_scheduled != 0 {
		setUserschedNeeded()
		bpfKfuncScxBpfKickCpu(args.CPU, 0)
	}
	return 0
}

// goland_tick preempts a task that has run for longer than the watchdog threshold.
func goland_tick(ctx unsafe.Pointer) int32 {
	p := (*taskArgs)(ctx).P
	if !max_time_watchdog || (!kernel_mode && isBelongUserschedTask(p)) {
		return 0
	}
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return 0
	}
	if scxBpfNow()-tctx.StartTs > runtimeThresholdNs {
		bpfKfuncScxBpfKickCpu(int32(bpf.GetSmpProcessorID()), __SCX_KICK_PREEMPT)
		bpf.Printk("pid: %d exceed the threshold\x00", uint64(p.Pid), 0, 0)
	}
	return 0
}

// bpfCoreSchedExtOps is struct sched_ext_ops, with the members the scheduler sets.
type bpfCoreSchedExtOps struct {
	SelectCpu        func(ctx unsafe.Pointer) int32
	Enqueue          func(ctx unsafe.Pointer) int32
	Dispatch         func(ctx unsafe.Pointer) int32
	Tick             func(ctx unsafe.Pointer) int32
	UpdateIdle       func(ctx unsafe.Pointer) int32
	Runnable         func(ctx unsafe.Pointer) int32
	Running          func(ctx unsafe.Pointer) int32
	Stopping         func(ctx unsafe.Pointer) int32
	Enable           func(ctx unsafe.Pointer) int32
	InitTask         func(ctx unsafe.Pointer) int32
	ExitTask         func(ctx unsafe.Pointer) int32
	Init             func(ctx unsafe.Pointer) int32
	Exit             func(ctx unsafe.Pointer) int32
	TimeoutMs        uint32
	DispatchMaxBatch uint32
	Flags            uint64
	Name             [128]byte
}

// goland is the scheduler, a struct_ops map the loader attaches.
var goland = bpfCoreSchedExtOps{
	SelectCpu:        goland_select_cpu,
	Enqueue:          goland_enqueue,
	Dispatch:         goland_dispatch,
	Tick:             goland_tick,
	UpdateIdle:       goland_update_idle,
	Runnable:         goland_runnable,
	Running:          goland_running,
	Stopping:         goland_stopping,
	Enable:           goland_enable,
	InitTask:         goland_init_task,
	ExitTask:         goland_exit_task,
	Init:             goland_init,
	Exit:             goland_exit,
	TimeoutMs:        5000,
	DispatchMaxBatch: maxDispatchSlot,
	Flags:            scxOpsEnqLast | scxOpsKeepBuiltin,
	Name:             [128]byte{'g', 'o', 'l', 'a', 'n', 'd'},
}

// keep takes the addresses of variables no program reads, so TinyGo emits them: the C object has every sched_ext
// enumerator, and qumun's loader sets them all through its skeleton, and userspace reads nr_failed_dispatches.
func keep(...unsafe.Pointer) {}

func main() {
	bpf.StructOps(unsafe.Pointer(&goland))
	keep(
		unsafe.Pointer(&nr_failed_dispatches),
		unsafe.Pointer(&__SCX_OPS_NAME_LEN),
		unsafe.Pointer(&__SCX_SLICE_DFL),
		unsafe.Pointer(&__SCX_SLICE_INF),
		unsafe.Pointer(&__SCX_RQ_ONLINE),
		unsafe.Pointer(&__SCX_RQ_CAN_STOP_TICK),
		unsafe.Pointer(&__SCX_RQ_BAL_PENDING),
		unsafe.Pointer(&__SCX_RQ_BAL_KEEP),
		unsafe.Pointer(&__SCX_RQ_BYPASSING),
		unsafe.Pointer(&__SCX_RQ_CLK_VALID),
		unsafe.Pointer(&__SCX_RQ_IN_WAKEUP),
		unsafe.Pointer(&__SCX_RQ_IN_BALANCE),
		unsafe.Pointer(&__SCX_DSQ_FLAG_BUILTIN),
		unsafe.Pointer(&__SCX_DSQ_FLAG_LOCAL_ON),
		unsafe.Pointer(&__SCX_DSQ_INVALID),
		unsafe.Pointer(&__SCX_DSQ_GLOBAL),
		unsafe.Pointer(&__SCX_DSQ_LOCAL),
		unsafe.Pointer(&__SCX_DSQ_LOCAL_ON),
		unsafe.Pointer(&__SCX_DSQ_LOCAL_CPU_MASK),
		unsafe.Pointer(&__SCX_TASK_QUEUED),
		unsafe.Pointer(&__SCX_TASK_RESET_RUNNABLE_AT),
		unsafe.Pointer(&__SCX_TASK_DEQD_FOR_SLEEP),
		unsafe.Pointer(&__SCX_TASK_STATE_SHIFT),
		unsafe.Pointer(&__SCX_TASK_STATE_BITS),
		unsafe.Pointer(&__SCX_TASK_STATE_MASK),
		unsafe.Pointer(&__SCX_TASK_CURSOR),
		unsafe.Pointer(&__SCX_TASK_NONE),
		unsafe.Pointer(&__SCX_TASK_INIT),
		unsafe.Pointer(&__SCX_TASK_READY),
		unsafe.Pointer(&__SCX_TASK_ENABLED),
		unsafe.Pointer(&__SCX_TASK_NR_STATES),
		unsafe.Pointer(&__SCX_TASK_DSQ_ON_PRIQ),
		unsafe.Pointer(&__SCX_TASK_IMMED),
		unsafe.Pointer(&__SCX_TASK_SUB_INIT),
		unsafe.Pointer(&__SCX_KICK_IDLE),
		unsafe.Pointer(&__SCX_KICK_PREEMPT),
		unsafe.Pointer(&__SCX_KICK_WAIT),
		unsafe.Pointer(&__SCX_ENQ_WAKEUP),
		unsafe.Pointer(&__SCX_ENQ_HEAD),
		unsafe.Pointer(&__SCX_ENQ_PREEMPT),
		unsafe.Pointer(&__SCX_ENQ_IMMED),
		unsafe.Pointer(&__SCX_ENQ_REENQ),
		unsafe.Pointer(&__SCX_ENQ_LAST),
		unsafe.Pointer(&__SCX_ENQ_CLEAR_OPSS),
		unsafe.Pointer(&__SCX_ENQ_DSQ_PRIQ),
		unsafe.Pointer(&__SCX_DEQ_SCHED_CHANGE),
	)
}
