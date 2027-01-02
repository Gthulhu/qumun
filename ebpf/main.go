// Compiled by TinyGo; see main_stub.go for the standard-Go IDE placeholder.
//
// qumun's BPF scheduler, written in Go and built with tinybpf (github.com/kyleseneker/tinybpf); it replaces the C
// version, ebpf/main.bpf.c, which was based on scx_rustland_core. It is the BPF half of a sched_ext scheduler whose policy runs in a Go program in userspace. The BPF half sends each task
// that becomes ready to run to userspace through the queued ring buffer, and dispatches the tasks userspace sends
// back through the dispatched user ring buffer, each to a CPU or a shared queue with a deadline. In kernel mode, a
// variable the loader sets, it schedules every task by deadline in BPF, as scx_bpfland does.
//
// The object's maps, programs, struct_ops map, and variables have the C object's names and layouts, so qumun's
// loader, its libbpf skeleton, and wrapper.c and hotpath.c work with it as they did with the C one. Only the values of
// cpu_ctx_stor and task_ctx_stor, which userspace does not read, differ: tinybpf has no kernel pointers in map values,
// so the cache domains enable_sibling_cpu records are bitmaps, not bpf_cpumasks.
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
	userschedTimerNs     = nsecPerSec / 10
	userschedPreemptNs   = nsecPerMsec
	userschedStallNs     = nsecPerSec / 5
	maxUserschedStallNs  = 10 * nsecPerSec // after which the scheduler ends
	maxSentScan          = 64              // entries of sent that rescueTasks looks at
	maxWakeupFreq        = 64
	starvationMs         = 5000
	runtimeThresholdNs   = 500000000 // THRESHOLD
	priorityRunLimitNs   = 100 * nsecPerMsec
	priorityActiveNs     = 1000 * nsecPerMsec
	maxQueueRoundNs      = 1000 * nsecPerMsec // a fifth of the 5 s after which the kernel ejects the scheduler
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
var cgroup_weight bool // in user mode, order tasks by cpu.weight in BPF

//go:section .rodata
var adaptive_wakeup bool

//go:section .rodata
var slice_lag uint64 = 40 * nsecPerMsec // maximum vruntime credit in kernel mode

//go:section .rodata
var max_time_watchdog bool = true

//go:section .rodata
var uei_dump_len uint32

// Scheduler state and statistics, which userspace reads and, for nr_scheduled and nr_queued, writes, by name through the
// skeleton. Their order in .bss is up to TinyGo and changes with the code. nr_failed_dispatches, which no program uses, is
// kept by main.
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
	usersched_stalled         uint32 // whether BPF does without it, as it has not dispatched a task for userschedStallNs
	usersched_stalled_at      uint64
	sent_head                 uint64 // how many tasks have been sent to the userspace scheduler
	sent_tail                 uint64 // none before this one waits for it
	nr_cpu_ids                uint64
	priority_last_at          uint64 // when a preemptive priority task was last dispatched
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

// bpfCoreCpumask is struct cpumask, which the scheduler passes to kfuncs without reading it.
type bpfCoreCpumask struct {
	Bits [1]uint64
}

type bpfCoreTaskStruct struct {
	Pid               int32
	Tgid              int32
	Flags             uint32
	Comm              [taskCommLen]byte
	NrCpusAllowed     int32
	CpusPtr           *bpfCoreCpumask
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

// bpfCoreScxBpfSelectCpuAndArgs and bpfCoreScxBpfDsqInsertVtimeArgs are the kernel's structs that pack the scalar
// arguments of the kfuncs Linux 6.19 added for scx_bpf_select_cpu_and and scx_bpf_dsq_insert_vtime. They name the
// types in the checks that the kernel has them and in the kfuncs' prototypes. The program fills in selectCPUAndArgs
// and dsqInsertVtimeArgs, which it lays out itself: fields of a bpfCore struct are at the kernel's offsets.
type bpfCoreScxBpfSelectCpuAndArgs struct {
	PrevCpu   int32
	WakeFlags uint64
	Flags     uint64
}

type bpfCoreScxBpfDsqInsertVtimeArgs struct {
	DsqId    uint64
	Slice    uint64
	Vtime    uint64
	EnqFlags uint64
}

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

// The scheduler's maps.
var (
	dispatch_latency = bpf.Map[uint32, uint64]{Type: bpf.MapTypeArray, MaxEntries: 64}

	// queued carries tasks to the userspace scheduler.
	queued = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: maxEnqueuedTasks * uint32(unsafe.Sizeof(queuedTaskCtx{}))}

	// dispatched carries the tasks the userspace scheduler dispatches.
	dispatched = bpf.MapDef{Type: bpf.MapTypeUserRingbuf, MaxEntries: maxEnqueuedTasks * uint32(unsafe.Sizeof(dispatchedTaskCtx{}))}

	// priority_tasks holds the time slice of each priority task by pid, and priority_tasks_prio its level, 0-20:
	// 0-9 preempt tasks of lower priority, 10-20 get a vruntime reduction.
	priority_tasks      = bpf.Map[uint32, uint64]{Type: bpf.MapTypeHash, MaxEntries: maxEnqueuedTasks}
	priority_tasks_prio = bpf.Map[uint32, uint32]{Type: bpf.MapTypeHash, MaxEntries: maxEnqueuedTasks}

	// running_task holds the pid running on each CPU or, in kernel mode, that of the priority task about to take it over.
	running_task = bpf.Map[int32, uint32]{Type: bpf.MapTypeArray, MaxEntries: maxCPUs}

	cpu_ctx_stor    = bpf.Map[uint32, cpuCtx]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}
	task_ctx_stor   = bpf.Map[int32, taskCtx]{Type: bpf.MapTypeTaskStorage, MapFlags: bpf.FNoPrealloc}
	usersched_timer = bpf.Map[uint32, userschedTimer]{Type: bpf.MapTypeArray, MaxEntries: 1}

	// sent holds the pids of the last tasks sent to the userspace scheduler, for rescueTasks: the nth is at n % maxEnqueuedTasks.
	sent = bpf.Map[uint32, int32]{Type: bpf.MapTypeArray, MaxEntries: maxEnqueuedTasks}
)

// cpuBitmap is a set of CPUs.
type cpuBitmap [maxCPUs / 64]uint64

// cpuCtx is the per-CPU context: the CPUs that share the CPU's L2 and L3 caches, which enable_sibling_cpu fills in.
type cpuCtx struct {
	L2CPUs cpuBitmap
	L3CPUs cpuBitmap
}

// taskCtx is the per-task context.
type taskCtx struct {
	StartTs              uint64 // when the task last started running
	StopTs               uint64 // when the task last stopped running
	ExecRuntime          uint64 // CPU time since the last sleep
	PreviousBurstRuntime uint64
	AwakeVtime           uint64 // vruntime since the last sleep
	LastWokeAt           uint64
	WakeupFreq           uint64
	UserspaceEnqueuedAt  uint64

	// The rest is for weights; see cgroup.go.
	Vruntime    uint64
	Scale       uint64 // vruntime per CPU time, from the effective weight when last queued
	TurnNs      uint64 // CPU time since it last got a CPU, up to the last charge
	CgroupID    uint64
	RunCgroupID uint64 // where it is counted as runnable
	RunWeight   uint64 // with which weight; 0 while it sleeps
	QueuedAt    uint64
	InShared    bool // waits in the shared DSQ
	Boosted     bool // the userspace scheduler puts it first
	Claimed     bool // a CPU has been preempted for it, but it is still with the userspace scheduler
	HadBoost    bool // had priority level 0-9, or was Boosted, when it last started
	Counted     bool // a thread of the userspace scheduler that usersched_running counts

	SentAt uint64 // when it was sent to the userspace scheduler, which has yet to dispatch it, or 0
}

// userschedTimer is struct usersched_timer, the heartbeat that wakes the userspace scheduler.
type userschedTimer struct {
	Timer bpf.BpfTimer
}

// The kernel version, which libbpf sets itself. A __kconfig variable such as CONFIG_PREEMPT_RCU would make it read the
// kernel's Kconfig, which kernels without /proc/config.gz or /boot/config-* (virtme-ng's, for one) fail to load the
// object over, so isMigrationDisabled tests CONFIG_PREEMPT_RCU through a task_struct field instead.
//
//go:extern LINUX_KERNEL_VERSION
var LINUX_KERNEL_VERSION uint32

// Per-CPU kernel variables, and the array of each CPU's offset to its copies of them. They are typeless kernel symbols,
// whose addresses libbpf finds in /proc/kallsyms, so perCPUInt32 reads them by address: bpf_per_cpu_ptr takes only
// symbols with a type in the kernel's BTF, which tinybpf does not declare.
//
//go:extern sd_llc_id
var sd_llc_id byte

//go:extern sched_core_priority
var sched_core_priority byte

//go:extern __per_cpu_offset
var __per_cpu_offset byte

// kfuncs. The object's BTF has these prototypes, which the loader matches with the kernel's, so each has the types of
// the kernel's declaration.
func bpfKfuncScxBpfCreateDsq(dsqID uint64, node int32) int32
func bpfKfuncScxBpfDsqNrQueued(dsqID uint64) int32
func bpfKfuncScxBpfKickCpu(cpu int32, flags uint64)
func bpfKfuncScxBpfPickIdleCpu(cpusAllowed *bpfCoreCpumask, flags uint64) int32
func bpfKfuncScxBpfTestAndClearCpuIdle(cpu int32) bool
func bpfKfuncScxBpfGetIdleSmtmask() *bpfCoreCpumask
func bpfKfuncScxBpfGetOnlineCpumask() *bpfCoreCpumask
func bpfKfuncScxBpfPutCpumask(mask *bpfCoreCpumask)
func bpfKfuncScxBpfSelectCpuDfl(p *bpfCoreTaskStruct, prevCPU int32, wakeFlags uint64, isIdle *bool) int32
func bpfKfuncScxBpfTaskCpu(p *bpfCoreTaskStruct) int32
func bpfKfuncScxBpfTaskRunning(p *bpfCoreTaskStruct) bool
func bpfKfuncScxBpfDispatchNrSlots() uint32
func bpfKfuncScxBpfDispatchCancel()
func bpfKfuncScxBpfNrCpuIds() uint32
func bpfKfuncScxBpfErrorBstr(fmt *byte, data *uint64, size uint32)
func bpfKfuncScxBpfNow() uint64
func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct
func bpfKfuncBpfTaskRelease(p *bpfCoreTaskStruct)
func bpfKfuncBpfRcuReadLock()
func bpfKfuncBpfRcuReadUnlock()
func bpfKfuncBpfCpumaskTestCpu(cpu uint32, mask *bpfCoreCpumask) bool
func bpfKfuncBpfCpumaskFirst(mask *bpfCoreCpumask) uint32

// Versions of kfuncs that differ between kernels, as scx's compat.bpf.h declares them, each checked with
// bpf.KsymExists before it is called, the oldest too: the check makes a kfunc weak, and the object fails to load on a
// kernel that lacks one that is not.
func bpfKfuncScxBpfDsqInsert___v2___compat(p *bpfCoreTaskStruct, dsqID, slice, enqFlags uint64) bool
func bpfKfuncScxBpfDsqInsert___v1(p *bpfCoreTaskStruct, dsqID, slice, enqFlags uint64)
func bpfKfuncScxBpfDispatch___compat(p *bpfCoreTaskStruct, dsqID, slice, enqFlags uint64)
func bpfKfunc__scxBpfDsqInsertVtime(p *bpfCoreTaskStruct, args *bpfCoreScxBpfDsqInsertVtimeArgs) bool
func bpfKfuncScxBpfDsqInsertVtime___compat(p *bpfCoreTaskStruct, dsqID, slice, vtime, enqFlags uint64)
func bpfKfuncScxBpfDispatchVtime___compat(p *bpfCoreTaskStruct, dsqID, slice, vtime, enqFlags uint64)
func bpfKfuncScxBpfDsqMoveToLocal___v2(dsqID, enqFlags uint64) bool
func bpfKfuncScxBpfDsqMoveToLocal___v1(dsqID uint64) bool
func bpfKfuncScxBpfConsume___old(dsqID uint64) bool
func bpfKfunc__scxBpfSelectCpuAnd(p *bpfCoreTaskStruct, cpusAllowed *bpfCoreCpumask, args *bpfCoreScxBpfSelectCpuAndArgs) int32
func bpfKfuncScxBpfSelectCpuAnd___compat(p *bpfCoreTaskStruct, prevCPU int32, wakeFlags uint64, cpusAllowed *bpfCoreCpumask, flags uint64) int32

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
var fmtUserschedStall = newScxFmt("The userspace scheduler has stalled")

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
	bpfKfuncScxBpfErrorBstr(&f[0], &data[0], uint32(unsafe.Sizeof(data)))
}

// scxBpfDsqInsert inserts p into a DSQ, through the kfunc the kernel has.
func scxBpfDsqInsert(p *bpfCoreTaskStruct, dsqID, slice, enqFlags uint64) bool {
	if bpf.KsymExists(bpfKfuncScxBpfDsqInsert___v2___compat) {
		return bpfKfuncScxBpfDsqInsert___v2___compat(p, dsqID, slice, enqFlags)
	}
	if bpf.KsymExists(bpfKfuncScxBpfDsqInsert___v1) {
		bpfKfuncScxBpfDsqInsert___v1(p, dsqID, slice, enqFlags)
		return true
	}
	if bpf.KsymExists(bpfKfuncScxBpfDispatch___compat) {
		bpfKfuncScxBpfDispatch___compat(p, dsqID, slice, enqFlags)
		return true
	}
	return false
}

// scxBpfDsqInsertVtime inserts p into a DSQ ordered by vtime, through the kfunc the kernel has.
func scxBpfDsqInsertVtime(p *bpfCoreTaskStruct, dsqID, slice, vtime, enqFlags uint64) bool {
	// The kfunc is weak, as compat.bpf.h declares it: the check for it, which the type check implies, makes it so.
	if bpf.CoreTypeExists[bpfCoreScxBpfDsqInsertVtimeArgs]() != 0 && bpf.KsymExists(bpfKfunc__scxBpfDsqInsertVtime) {
		args := dsqInsertVtimeArgs{DsqID: dsqID, Slice: slice, Vtime: vtime, EnqFlags: enqFlags}
		kargs := (*bpfCoreScxBpfDsqInsertVtimeArgs)(unsafe.Pointer(&args)) // a variable, so TinyGo describes the type
		return bpfKfunc__scxBpfDsqInsertVtime(p, kargs)
	}
	if bpf.KsymExists(bpfKfuncScxBpfDsqInsertVtime___compat) {
		bpfKfuncScxBpfDsqInsertVtime___compat(p, dsqID, slice, vtime, enqFlags)
		return true
	}
	if bpf.KsymExists(bpfKfuncScxBpfDispatchVtime___compat) {
		bpfKfuncScxBpfDispatchVtime___compat(p, dsqID, slice, vtime, enqFlags)
		return true
	}
	return false
}

// scxBpfDsqMoveToLocal moves the first task of a DSQ to the current CPU's local DSQ.
func scxBpfDsqMoveToLocal(dsqID, enqFlags uint64) bool {
	if bpf.KsymExists(bpfKfuncScxBpfDsqMoveToLocal___v2) {
		return bpfKfuncScxBpfDsqMoveToLocal___v2(dsqID, enqFlags)
	}
	if bpf.KsymExists(bpfKfuncScxBpfDsqMoveToLocal___v1) {
		return bpfKfuncScxBpfDsqMoveToLocal___v1(dsqID)
	}
	return bpf.KsymExists(bpfKfuncScxBpfConsume___old) && bpfKfuncScxBpfConsume___old(dsqID)
}

// hasSelectCPUAnd reports whether the kernel has scx_bpf_select_cpu_and, __COMPAT_HAS_scx_bpf_select_cpu_and.
func hasSelectCPUAnd() bool {
	return bpf.CoreTypeExists[bpfCoreScxBpfSelectCpuAndArgs]() != 0 ||
		bpf.KsymExists(bpfKfuncScxBpfSelectCpuAnd___compat)
}

// scxBpfSelectCPUAnd picks an idle CPU of cpusAllowed for p.
func scxBpfSelectCPUAnd(p *bpfCoreTaskStruct, prevCPU int32, wakeFlags uint64, cpusAllowed *bpfCoreCpumask, flags uint64) int32 {
	if bpf.CoreTypeExists[bpfCoreScxBpfSelectCpuAndArgs]() != 0 && bpf.KsymExists(bpfKfunc__scxBpfSelectCpuAnd) {
		args := selectCPUAndArgs{PrevCPU: prevCPU, WakeFlags: wakeFlags, Flags: flags}
		kargs := (*bpfCoreScxBpfSelectCpuAndArgs)(unsafe.Pointer(&args)) // as scxBpfDsqInsertVtime's
		return bpfKfunc__scxBpfSelectCpuAnd(p, cpusAllowed, kargs)
	}
	return bpfKfuncScxBpfSelectCpuAnd___compat(p, prevCPU, wakeFlags, cpusAllowed, flags)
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
	if bpf.CoreFieldExists(unsafe.Pointer(&p.MigrationDisabled)) == 0 {
		return false
	}
	if p.MigrationDisabled == 1 {
		// CONFIG_PREEMPT_RCU, which adds task_struct's rcu_read_lock_nesting.
		if bpf.CoreFieldExists(unsafe.Pointer(&p.RcuReadLockNesting)) != 0 {
			return uintptr(bpf.GetCurrentTaskBtf()) != uintptr(unsafe.Pointer(p))
		}
		if LINUX_KERNEL_VERSION >= 6<<16|18<<8 {
			return true
		}
		return uintptr(bpf.GetCurrentTaskBtf()) != uintptr(unsafe.Pointer(p))
	}
	return p.MigrationDisabled != 0
}

// perCPUInt32 returns cpu's copy of the per-CPU int32 at the address sym, as C's *per_cpu_ptr(&sym, cpu).
func perCPUInt32(sym uintptr, cpu int32) int32 {
	if uint64(uint32(cpu)) >= nr_cpu_ids || !bpf.KsymExists(&__per_cpu_offset) {
		return errEINVAL
	}
	var offset uint64
	offsets := uintptr(unsafe.Pointer(&__per_cpu_offset))
	if bpf.ProbeReadKernel(unsafe.Pointer(&offset), 8, unsafe.Pointer(offsets+uintptr(uint32(cpu))*8)) != 0 {
		return errEINVAL
	}
	var v int32
	if bpf.ProbeReadKernel(unsafe.Pointer(&v), 4, unsafe.Pointer(sym+uintptr(offset))) != 0 {
		return errEINVAL
	}
	return v
}

// cpuLLCID and cpuPriority return a CPU's last-level cache ID and core priority, as percpu.bpf.h's
// DEFINE_PER_CPU_VAL_FUNC functions.
func cpuLLCID(cpu int32) int32 {
	if !bpf.KsymExists(&sd_llc_id) {
		return errENOENT
	}
	return perCPUInt32(uintptr(unsafe.Pointer(&sd_llc_id)), cpu)
}

func cpuPriority(cpu int32) int32 {
	if !bpf.KsymExists(&sched_core_priority) {
		return errENOENT
	}
	return perCPUInt32(uintptr(unsafe.Pointer(&sched_core_priority)), cpu)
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
	tctx := task_ctx_stor.TaskStorageGet(unsafe.Pointer(p), nil, 0)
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
	return baseVtime / 100 * reductionPct
}

// handlePriorityTask dispatches a priority task and reports whether it did. Levels 0-9 preempt tasks of lower
// priority; levels 10-20 get a vruntime reduction.
//
//go:noinline
func handlePriorityTask(p *bpfCoreTaskStruct, prevCPU int32, enqFlags uint64, dispatchCounter *uint64) bool {
	pid := uint32(p.Pid)
	prioElem := priority_tasks.Lookup(&pid)
	if prioElem == nil {
		return false
	}
	taskPrio := uint32(0) // in priority_tasks without a level: the highest
	if tp := priority_tasks_prio.Lookup(&pid); tp != nil {
		taskPrio = *tp
	}
	prioSlice := *prioElem

	if taskPrio >= 10 && taskPrio <= 20 {
		vtime := p.Scx.DsqVtime
		if weighted() {
			if tctx := tryLookupTaskCtx(p); tctx != nil {
				tctx.Scale = taskScale(p, tctx)
				endBoost(tctx)
				tctx.Boosted = false
				vtime = tctx.Vruntime
				// Not InShared: with its reduction, p can start before tasks that are behind it.
				tctx.InShared, tctx.QueuedAt = false, scxBpfNow()
			}
		}
		adjusted := vtime - calcVtimeReduction(taskPrio, vtime)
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

	claimed := false
	cpu := bpfKfuncScxBpfPickIdleCpu(p.CpusPtr, 0)
	if !kernel_mode {
		// Userspace places the other tasks: only preempt what runs on p's previous CPU.
		if cpu == errEBUSY {
			cpu = prevCPU
		}
		claimed = cpu >= 0 && runningPriority(cpu) > taskPrio
	} else if cpu == errEBUSY {
		var found bool
		if cpu, found = preemptibleCPU(p, prevCPU, taskPrio); found {
			if claimed = claimCPU(cpu, pid, taskPrio); !claimed {
				// Another priority task was faster. Look once more.
				if cpu, found = preemptibleCPU(p, prevCPU, taskPrio); found {
					claimed = claimCPU(cpu, pid, taskPrio)
				}
			}
		}
	} else if cpu >= 0 {
		claimed = claimCPU(cpu, pid, taskPrio)
	}
	if cpu < 0 {
		return false
	}
	if weighted() {
		if tctx := tryLookupTaskCtx(p); tctx != nil {
			tctx.Scale = taskScale(p, tctx)
			dropDebt(tctx)
			tctx.Boosted = false // its level says so
		}
	}
	priority_last_at = scxBpfNow()
	flags, kick := __SCX_ENQ_PREEMPT, __SCX_KICK_IDLE
	if weighted() && takeDisplaced(cpu, pid) {
		// The next task has been picked, but does not run yet: let it start, and preempt it then.
		flags, kick = __SCX_ENQ_HEAD, __SCX_KICK_PREEMPT
	} else if !claimed {
		// Preempt only a task of strictly lower priority.
		flags = __SCX_ENQ_HEAD
	} else if weighted() {
		closeToWeight(cpu)
	}
	scxBpfDsqInsert(p, __SCX_DSQ_LOCAL_ON|uint64(uint32(cpu)), prioSlice, flags)
	atomic.AddUint64(dispatchCounter, 1)
	bpfKfuncScxBpfKickCpu(cpu, kick)
	return true
}

// priorityLevel returns pid's priority level, or defaultPriorityLevel for a task without one.
func priorityLevel(pid uint32) uint32 {
	if level := priority_tasks_prio.Lookup(&pid); level != nil {
		return *level
	}
	if priority_tasks.Lookup(&pid) != nil {
		return 0
	}
	return defaultPriorityLevel
}

// runningPriority returns the priority level of the task running on cpu.
func runningPriority(cpu int32) uint32 {
	pid := running_task.Lookup(&cpu)
	if pid == nil {
		return defaultPriorityLevel
	}
	return priorityLevel(*pid)
}

// claimCPU reports whether pid, of level taskPrio, takes cpu over from a task of lower priority. It records that now rather
// than when pid starts, so that a priority task that wakes in between looks for another CPU instead of preempting it. Of
// several that try at once, one succeeds. If the CPU switches to another task before pid is in its local DSQ, the claim is
// lost, and another priority task may still end up behind pid.
func claimCPU(cpu int32, pid, taskPrio uint32) bool {
	running := running_task.Lookup(&cpu)
	if running == nil {
		return false
	}
	old := atomic.LoadUint32(running)
	return priorityLevel(old) > taskPrio && atomic.CompareAndSwapUint32(running, old, pid)
}

// preemptibleCPU returns the CPU where a task of level taskPrio should run when no CPU is idle: prevCPU if it runs a
// task of lower priority, else the allowed CPU that runs the task of lowest priority. A local DSQ is not balanced
// between CPUs, so waiting on prevCPU for a task of the same level would leave p there while other CPUs run tasks it
// can preempt. If no CPU runs a task of lower priority, it returns prevCPU and false.
func preemptibleCPU(p *bpfCoreTaskStruct, prevCPU int32, taskPrio uint32) (int32, bool) {
	if p.NrCpusAllowed == 1 {
		return prevCPU, runningPriority(prevCPU) > taskPrio
	}
	online := bpfKfuncScxBpfGetOnlineCpumask() // p.CpusPtr can have offline CPUs, where p would wait
	if bpfKfuncBpfCpumaskTestCpu(uint32(prevCPU), online) && runningPriority(prevCPU) > taskPrio {
		bpfKfuncScxBpfPutCpumask(online)
		return prevCPU, true
	}
	best, bestPrio := prevCPU, taskPrio
	for cpu := range bpf.For(0, int32(nr_cpu_ids)) {
		if !bpfKfuncBpfCpumaskTestCpu(uint32(cpu), p.CpusPtr) || !bpfKfuncBpfCpumaskTestCpu(uint32(cpu), online) {
			continue
		}
		if prio := runningPriority(cpu); prio > bestPrio {
			best, bestPrio = cpu, prio
			if prio == defaultPriorityLevel {
				break
			}
		}
	}
	bpfKfuncScxBpfPutCpumask(online)
	return best, bestPrio > taskPrio
}

// extendPriorityTask gives p, the task running on this CPU, another slice if it has used its own up and is a preemptive
// priority task. Without it, a level 0-9 task that outlives its slice waits for a whole slice of whichever task the
// DSQs hold, even one it could preempt: the kernel picks that task before it enqueues p again.
//
// It runs from ops.tick, whose caller looks at the slice next. ops.dispatch is too late: before 6.13, and in early
// 6.12.y, the kernel does not look at prev's slice after it, and p would stall in the local DSQ.
//
// A task in the local DSQ keeps its turn, whether it preempts p or has the same level. After priorityRunLimitNs without
// a break the other DSQs get theirs, so a priority task that never sleeps cannot starve them.
func extendPriorityTask(p *bpfCoreTaskStruct) {
	if p.Scx.Slice != 0 {
		return
	}
	pid := uint32(p.Pid)
	slice := priority_tasks.Lookup(&pid)
	if slice == nil || priorityLevel(pid) >= 10 || bpfKfuncScxBpfDsqNrQueued(__SCX_DSQ_LOCAL) != 0 {
		return
	}
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return
	}
	ran := scxBpfNow() - tctx.StartTs
	if ran >= priorityRunLimitNs {
		return
	}
	if left := priorityRunLimitNs - ran; left < *slice {
		p.Scx.Slice = left
	} else {
		p.Scx.Slice = *slice
	}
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
		cpu := bpfKfuncScxBpfSelectCpuDfl(p, prevCPU, wakeFlags, &isIdle)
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
	pid := running_task.Lookup(&cpu)
	if pid == nil || int32(*pid) == task.Pid {
		return
	}
	running := bpfKfuncBpfTaskFromPid(int32(*pid))
	if running == nil {
		return
	}
	tctx := tryLookupTaskCtx(running)
	switch {
	case !bpfKfuncScxBpfTaskRunning(running) || bpfKfuncScxBpfTaskCpu(running) != cpu:
		atomic.AddUint64(&adaptive_no_running, 1)
	case !timeBefore(task.Vtime, running.Scx.DsqVtime):
		atomic.AddUint64(&adaptive_not_earlier, 1)
	case isBelongUserschedTask(running) || tctx == nil:
		atomic.AddUint64(&adaptive_protected, 1)
	default:
		atomic.AddUint64(&adaptive_preempts, 1)
		bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_PREEMPT)
	}
	bpfKfuncBpfTaskRelease(running)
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
	if count := dispatch_latency.Lookup(&bucket); count != nil {
		atomic.AddUint64(count, 1)
	}
}

// insertDispatched inserts p, which the userspace scheduler dispatches as task, into a DSQ. BPF orders the tasks if it is to
// do so by weight, except those with a Vtime of 0, which userspace puts first.
func insertDispatched(p *bpfCoreTaskStruct, task *dispatchedTaskCtx, dsq uint64, enqFlags uint64) {
	if weighted() {
		if tctx := tryLookupTaskCtx(p); tctx != nil {
			cpu := bpfKfuncScxBpfTaskCpu(p)
			deadline := task_deadline(p, cpu, tctx)
			claim, claimed := int32(-1), tctx.Claimed
			tctx.Claimed, tctx.Boosted = false, task.Vtime == 0
			if dsq == sharedDSQ && !claimed {
				claim = claim_cpu(p, cpu, deadline, claimableCPUs(p))
			}
			slice := task.SliceNs
			if slice == 0 {
				slice = default_slice
			}
			if tctx.Boosted {
				dropDebt(tctx)
				deadline = 0
			}
			if claimed {
				deadline = first_in(dsq, deadline, cpu)
			}
			insertByWeight(p, tctx, dsq, cpu, slice, deadline, enqFlags)
			kickClaimed(claim)
			return
		}
	}
	scxBpfDsqInsertVtime(p, dsq, task.SliceNs, task.Vtime, enqFlags)
}

// dispatchTask dispatches a task the userspace scheduler sent.
func dispatchTask(task *dispatchedTaskCtx) {
	enqFlags := task.Flags
	if adaptive_wakeup {
		enqFlags &^= __SCX_ENQ_PREEMPT
	}
	p := bpfKfuncBpfTaskFromPid(task.Pid)
	if p == nil {
		return // the task exited
	}
	usersched_stalled = 0
	if tctx := tryLookupTaskCtx(p); tctx != nil {
		if tctx.SentAt == 0 { // it was rescued, or queued without the userspace scheduler since
			bpfKfuncBpfTaskRelease(p)
			return
		}
		tctx.SentAt = 0
	}
	recordDispatchLatency(p)
	prevCPU := bpfKfuncScxBpfTaskCpu(p)

	switch {
	case task.CPU == rlCPUAny:
		insertDispatched(p, task, sharedDSQ, enqFlags)
		kickTaskCPU(p, prevCPU)
	case !bpfKfuncBpfCpumaskTestCpu(uint32(task.CPU), p.CpusPtr):
		// The CPU userspace picked cannot run the task.
		insertDispatched(p, task, sharedDSQ, enqFlags)
		atomic.AddUint64(&nr_bounce_dispatches, 1)
		kickTaskCPU(p, prevCPU)
	default:
		if task.Vtime != 0 {
			insertDispatched(p, task, cpuToDSQ(task.CPU), enqFlags)
			atomic.AddUint64(&nr_user_dispatches, 1)
		} else {
			curPid := uint32(task.Pid)
			if priority_tasks.Lookup(&curPid) == nil {
				insertDispatched(p, task, cpuToDSQ(task.CPU), enqFlags)
				atomic.AddUint64(&nr_user_dispatches, 1)
			}
		}
		// The task's affinity may have changed: cancel the dispatch, and the kernel enqueues it again.
		if !bpfKfuncBpfCpumaskTestCpu(uint32(task.CPU), p.CpusPtr) {
			bpfKfuncScxBpfDispatchCancel()
			atomic.AddUint64(&nr_cancel_dispatches, 1)
			break
		}
		// By weight, claim_cpu has decided, except for the tasks that userspace puts first.
		if adaptive_wakeup && task.Flags&__SCX_ENQ_PREEMPT != 0 && (!weighted() || task.Vtime == 0) {
			preemptLaterDeadline(task)
		}
		bpfKfuncScxBpfKickCpu(task.CPU, __SCX_KICK_IDLE)
	}
	bpfKfuncBpfTaskRelease(p)
}

// canDirectDispatch reports whether a task can go straight to cpu's DSQ.
func canDirectDispatch(cpu int32) bool {
	return bpfKfuncScxBpfDsqNrQueued(sharedDSQ) == 0 && bpfKfuncScxBpfDsqNrQueued(cpuToDSQ(cpu)) == 0
}

// calcAvg returns the exponentially weighted moving average old*.75 + new*.25.
func calcAvg(oldVal, newVal uint64) uint64 { return oldVal - oldVal>>2 + newVal>>2 }

// updateFreq folds the frequency of an interval into freq.
func updateFreq(freq, interval uint64) uint64 { return calcAvg(freq, 100*nsecPerMsec/interval) }

// task_deadline returns p's deadline in kernel mode: its vruntime plus its vruntime since it last slept, which
// favors tasks that run in short bursts. It brings p's scale up to date.
//
//export task_deadline
func task_deadline(p *bpfCoreTaskStruct, cpu int32, tctx *taskCtx) uint64 {
	if tctx == nil {
		return vtime_now
	}
	qThresh := uint64(1)
	if slice := default_slice; slice != 0 && slice < starvationThreshNs {
		qThresh = div(starvationThreshNs, slice)
	}
	nrQueue := uint64(bpfKfuncScxBpfDsqNrQueued(uint64(uint32(cpu)))) + uint64(bpfKfuncScxBpfDsqNrQueued(sharedDSQ))
	lagScale := tctx.WakeupFreq
	if lagScale < 1 || tctx.ExecRuntime >= default_slice {
		lagScale = 1 // it no longer runs in short bursts, however often it woke before
	}
	scale := taskScale(p, tctx)
	tctx.Scale = scale
	endBoost(tctx)
	average := averageScale()
	awakeMax := toVruntime(scale, slice_lag)
	cpus := nr_online_cpus // that p can use: only these must be busy while it waits
	if isPCPUTask(p) {
		cpus = 1
	} else if allowed := uint64(p.NrCpusAllowed); allowed < cpus {
		cpus = allowed
	}
	lead := maxVruntimeLead(cpus)

	// Scale the credit by the queue pressure, and give none when the queued work spans the starvation window.
	if nrQueue*default_slice >= starvationThreshNs {
		lagScale = 1
	} else if lagScale = div(lagScale*qThresh, qThresh+nrQueue); lagScale < 1 {
		lagScale = 1
	}

	credit := div(slice_lag*lagScale*average, scale)
	if credit > maxCreditNs {
		credit = maxCreditNs
	}
	credit = toVruntime(average, credit)
	// The credit of a heavier task must not make the others wait for longer than their weight does.
	if limit := toVruntime(average, slice_lag); scale < average && credit > limit && credit > lead {
		credit = limit
		if lead > credit {
			credit = lead
		}
	}
	// A task that has not slept is not given credit but is owed what it waited for, and it had to wait until the others'
	// deadlines passed its own, which is up to awakeMax after its vruntime.
	if tctx.ExecRuntime != 0 && credit < 2*awakeMax {
		credit = 2 * awakeMax
	}
	if vtimeMin := vtime_now - credit; timeBefore(tctx.Vruntime, vtimeMin) {
		tctx.Vruntime = vtimeMin
	}
	if timeBefore(awakeMax, tctx.AwakeVtime) {
		tctx.AwakeVtime = awakeMax
	}
	deadline := tctx.Vruntime + tctx.AwakeVtime
	// Of the tasks bound to a CPU, which may together get more than their share of the machine, the heavy ones have the same
	// limit. Otherwise they would fall behind the light ones there.
	if scale > average+average/8 || isPCPUTask(p) {
		if latest := vtime_now + lead; timeBefore(latest, deadline) {
			deadline = latest
			if timeBefore(latest, tctx.Vruntime) {
				tctx.Vruntime = latest
			}
		}
	}
	return deadline
}

// fairSlice returns a time slice scaled by the number of waiting tasks, in kernel mode.
func fairSlice(cpu int32, tctx *taskCtx) uint64 {
	nrOwn := uint64(bpfKfuncScxBpfDsqNrQueued(cpuToDSQ(cpu)))
	nrShared := uint64(bpfKfuncScxBpfDsqNrQueued(sharedDSQ))
	slice := default_slice
	// A task that has used a whole slice without sleeping gains nothing from switching more often, and the tasks that
	// need the CPU soon preempt it. Yet however many wait in a DSQ, each gets its turn within about maxQueueRoundNs.
	if tctx != nil && tctx.ExecRuntime >= default_slice && scxBpfNow()-priority_last_at < priorityActiveNs {
		if limit := div(maxQueueRoundNs, nrOwn+1); slice > limit {
			slice = limit
		}
		if limit := div(maxQueueRoundNs*nr_online_cpus, nrShared+1); slice > limit {
			slice = limit
		}
	} else if nrOwn+nrShared > 1 {
		slice = div(slice, nrOwn+nrShared)
	}
	if slice < minSliceNs {
		slice = minSliceNs
	}
	return slice
}

// task_slice returns the time slice of a task in kernel mode: less for a light task, so that heavier ones wait less for it. Its
// share does not depend on this, only how often it switches.
//
//export task_slice
func task_slice(cpu int32, tctx *taskCtx) uint64 {
	slice := fairSlice(cpu, tctx)
	if tctx != nil && slice > minLightSliceNs {
		if average := averageScale(); tctx.Scale > average {
			if slice = div(slice*average, tctx.Scale); slice < minLightSliceNs {
				slice = minLightSliceNs
			}
		}
	}
	return slice
}

func isPCPUTask(p *bpfCoreTaskStruct) bool { return p.NrCpusAllowed == 1 || isMigrationDisabled(p) }

// insertByWeight inserts p into a DSQ with its deadline. slice is p's time slice, or 0 for that of kernel mode.
func insertByWeight(p *bpfCoreTaskStruct, tctx *taskCtx, dsq uint64, cpu int32, slice, deadline, enqFlags uint64) {
	tctx.InShared, tctx.QueuedAt = dsq == sharedDSQ, scxBpfNow()
	if slice == 0 {
		slice = task_slice(cpu, tctx)
	}
	scxBpfDsqInsertVtime(p, dsq, slice, deadline, enqFlags)
}

// dispatchTaskKernelMode inserts p into a DSQ by deadline, in kernel mode. With nr != 0, no CPU is idle, and p may preempt
// one of nr from cpu on.
func dispatchTaskKernelMode(p *bpfCoreTaskStruct, dsq uint64, cpu int32, enqFlags, nr uint64) {
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		scxBpfDsqInsertVtime(p, dsq, default_slice, vtime_now, enqFlags)
	} else {
		deadline := task_deadline(p, cpu, tctx) // before task_slice, for the scale
		claim := int32(-1)
		if nr != 0 {
			claim = claim_cpu(p, cpu, deadline, nr)
		}
		insertByWeight(p, tctx, dsq, cpu, 0, deadline, enqFlags)
		kickClaimed(claim)
	}
	atomic.AddUint64(&nr_kernel_dispatches, 1)
}

// dispatchTaskUserMode inserts p into a DSQ without asking the userspace scheduler, in user mode.
func dispatchTaskUserMode(p *bpfCoreTaskStruct, dsq uint64, cpu int32, slice, enqFlags uint64) {
	atomic.AddUint64(&nr_kernel_dispatches, 1)
	if tctx := tryLookupTaskCtx(p); tctx != nil {
		tctx.SentAt = 0
		if weighted() {
			deadline := task_deadline(p, cpu, tctx)
			tctx.Boosted, tctx.Claimed = false, false
			insertByWeight(p, tctx, dsq, cpu, slice, deadline, enqFlags)
			return
		}
	}
	scxBpfDsqInsertVtime(p, dsq, slice, p.Scx.DsqVtime, enqFlags)
}

func goland_select_cpu(ctx unsafe.Pointer, p *bpfCoreTaskStruct, prevCPU int32, wakeFlags uint64) int32 {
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
			dispatchTaskKernelMode(p, cpuToDSQ(cpu), cpu, 0, 0)
		} else {
			dispatchTaskUserMode(p, cpuToDSQ(cpu), cpu, default_slice, 0)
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
	p := bpfKfuncBpfTaskFromPid(input.Pid)
	if p == nil {
		return errEINVAL
	}
	// The current CPU is idle enough when no other task waits: the scheduler, which runs on it, releases it soon.
	if cpu == int32(bpf.GetSmpProcessorID()) {
		nrTasks := nr_running + nr_queued + nr_scheduled + 1
		if nrTasks < nr_online_cpus && bpfKfuncScxBpfDsqNrQueued(uint64(cpu)) == 0 {
			bpfKfuncBpfTaskRelease(p)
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
	bpfKfuncBpfTaskRelease(p)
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
		if weighted() {
			task.StartTs = tctx.StopTs - tctx.TurnNs // charge moves StartTs
		}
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
	return !isEnqCPUSelected(enqFlags) && !bpfKfuncScxBpfTaskRunning(p)
}

// queueTaskToUserspace sends p to the userspace scheduler, or, when its queue is full, to the shared DSQ.
func queueTaskToUserspace(p *bpfCoreTaskStruct, prevCPU int32, enqFlags uint64) {
	if usersched_stalled != 0 {
		dispatchTaskUserMode(p, sharedDSQ, prevCPU, default_slice, enqFlags)
		return
	}
	task := (*queuedTaskCtx)(bpf.RingbufReserve(unsafe.Pointer(&queued), uint64(unsafe.Sizeof(queuedTaskCtx{})), 0))
	if task == nil {
		schedCongested(p)
		dispatchTaskUserMode(p, sharedDSQ, prevCPU, __SCX_SLICE_DFL, enqFlags)
		return
	}
	dbgTask("enqueue: pid=%d (%s)\x00", p, 0)
	getTaskInfo(task, p, prevCPU, enqFlags)
	if measure_latency {
		if tctx := tryLookupTaskCtx(p); tctx != nil {
			tctx.UserspaceEnqueuedAt = bpf.KtimeGetNs()
		}
	}
	noteSent(p)
	// Count it before publishing it: the consumer checks nr_queued after taking it.
	atomic.AddUint64(&nr_queued, 1)
	bpf.RingbufSubmit(unsafe.Pointer(task), 0)
	if weighted() && usersched_running == 0 {
		// The CPU that p may preempt runs the userspace scheduler first, which would otherwise wait for a slice to end.
		if tctx := tryLookupTaskCtx(p); tctx != nil {
			claim := claim_cpu(p, prevCPU, task_deadline(p, prevCPU, tctx), claimableCPUs(p))
			tctx.Claimed = claim >= 0
			kickClaimed(claim)
		}
	}
}

// claimableCPUs returns at how many CPUs claim_cpu should look for p.
func claimableCPUs(p *bpfCoreTaskStruct) uint64 {
	if isPCPUTask(p) {
		return 1
	}
	return nr_cpu_ids
}

// enqueueTaskKernelMode schedules p in BPF, by deadline, in kernel mode. This, enqueueTaskUserMode and handlePriorityTask are
// not inlined, as the stacks of a function and all it calls are limited to 512 bytes together.
//
//go:noinline
func enqueueTaskKernelMode(p *bpfCoreTaskStruct, enqFlags uint64) {
	prevCPU := bpfKfuncScxBpfTaskCpu(p)

	// Per-CPU kthreads, kswapd, and khugepaged run first on their CPUs, as stalling them can stall the system.
	if (isKthread(p) && p.NrCpusAllowed == 1) || isKswapd(p) || isKhugepaged(p) {
		scxBpfDsqInsert(p, __SCX_DSQ_LOCAL, task_slice(prevCPU, nil), enqFlags)
		atomic.AddUint64(&nr_kernel_dispatches, 1)
		return
	}
	if handlePriorityTask(p, prevCPU, enqFlags, &nr_kernel_dispatches) {
		return
	}
	if isPCPUTask(p) {
		dispatchTaskKernelMode(p, cpuToDSQ(prevCPU), prevCPU, enqFlags, 1)
		return
	}
	// Dispatch to an idle CPU if ops.select_cpu was skipped.
	if !isEnqCPUSelected(enqFlags) && !bpfKfuncScxBpfTaskRunning(p) {
		if cpu := pickIdleCPU(p, prevCPU, 0); cpu >= 0 {
			dispatchTaskKernelMode(p, cpuToDSQ(cpu), cpu, enqFlags, 0)
			if prevCPU != cpu || !bpfKfuncScxBpfTaskRunning(p) {
				bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
			}
			return
		}
	}
	dispatchTaskKernelMode(p, sharedDSQ, prevCPU, enqFlags, nr_cpu_ids)
	bpfKfuncScxBpfKickCpu(prevCPU, __SCX_KICK_IDLE)
}

// noteSent records that p waits for the userspace scheduler.
func noteSent(p *bpfCoreTaskStruct) {
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return
	}
	tctx.SentAt = scxBpfNow()
	key, pid := uint32(atomic.AddUint64(&sent_head, 1)-1)%maxEnqueuedTasks, p.Pid
	sent.Update(&key, &pid, bpf.Any)
}

// oldestSent advances sent_tail past the tasks that no longer wait for the userspace scheduler, and reports whether the
// first that does has waited for userschedStallNs.
func oldestSent() bool {
	now := scxBpfNow()
	for range bpf.For(0, maxEnqueuedTasks) {
		if sent_tail == sent_head {
			return false
		}
		if sent_head-sent_tail > maxEnqueuedTasks {
			sent_tail = sent_head - maxEnqueuedTasks
		}
		waits, late := sentTask(uint32(sent_tail), now, false)
		if waits {
			return late
		}
		sent_tail++
	}
	return false
}

// sentTask looks at the nth task sent to the userspace scheduler: whether it still waits for it, and has for userschedStallNs.
// In that case it can move it to the shared DSQ.
func sentTask(n uint32, now uint64, rescue bool) (waits, late bool) {
	key := n % maxEnqueuedTasks
	pid := sent.Lookup(&key)
	if pid == nil {
		return false, false
	}
	p := bpfKfuncBpfTaskFromPid(*pid)
	if p == nil {
		return false, false
	}
	if tctx := tryLookupTaskCtx(p); tctx != nil && tctx.SentAt != 0 {
		waits, late = true, timeDelta(now, tctx.SentAt) >= userschedStallNs
		if late && rescue {
			dispatchTaskUserMode(p, sharedDSQ, bpfKfuncScxBpfTaskCpu(p), default_slice, 0)
		}
	}
	bpfKfuncBpfTaskRelease(p)
	return waits, late
}

// rescueTasks moves the tasks that the userspace scheduler has not dispatched for userschedStallNs to the shared DSQ.
//
// The userspace scheduler can wait for a task that waits for it. To create a thread, which the Go runtime does at any time, it
// needs the kernel's cgroup lock. What moves a process to another cgroup, as every container start does, can lose its CPU
// while it holds that lock. Without this, the kernel would eject the scheduler after 5 seconds. If it stays stalled for
// maxUserschedStallNs, the timer ends the scheduler.
func rescueTasks() {
	now := scxBpfNow()
	for i := range bpf.For(0, maxSentScan) {
		n := sent_tail + uint64(i)
		if n >= sent_head || bpfKfuncScxBpfDispatchNrSlots() <= 1 {
			return
		}
		sentTask(uint32(n), now, true)
	}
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
			cpu := bpfKfuncScxBpfTaskCpu(p)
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

// enqueueTaskUserMode sends p to the userspace scheduler, unless it can or must run without.
//
//go:noinline
func enqueueTaskUserMode(p *bpfCoreTaskStruct, enqFlags uint64) {
	prevCPU := bpfKfuncScxBpfTaskCpu(p)
	wakeup := isQueuedWakeup(p, enqFlags)

	if isBelongUserschedTask(p) {
		enqueueUserschedTask(p, enqFlags)
		return
	}
	if (isKthread(p) && p.NrCpusAllowed == 1 && early_processing) || isKswapd(p) || isKhugepaged(p) {
		cpu := bpfKfuncScxBpfTaskCpu(p)
		dispatchTaskUserMode(p, cpuToDSQ(cpu), cpu, default_slice, enqFlags)
		return
	}
	if handlePriorityTask(p, prevCPU, enqFlags, &nr_user_dispatches) {
		return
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
				dispatchTaskUserMode(p, cpuToDSQ(cpu), cpu, __SCX_SLICE_DFL, enqFlags)
			}
		} else {
			queueTaskToUserspace(p, prevCPU, enqFlags)
		}
	}
	if wakeup {
		bpfKfuncScxBpfKickCpu(prevCPU, __SCX_KICK_IDLE)
	}
}

func goland_enqueue(ctx unsafe.Pointer, p *bpfCoreTaskStruct, enqFlags uint64) int32 {
	if kernel_mode {
		enqueueTaskKernelMode(p, enqFlags)
	} else {
		enqueueTaskUserMode(p, enqFlags)
	}
	return 0
}

// handleDispatchedTask dispatches one task of the dispatched user ring buffer. Its result is the C version's,
// !!scx_bpf_dispatch_nr_slots(): 1, which stops the drain, while a dispatch slot is left. By weight, tasks are extended without
// ops.dispatch, so there the drain goes on while a slot is left: the rest would have to wait for the next ops.dispatch.
func handleDispatchedTask(dynptr unsafe.Pointer) int64 {
	task := (*dispatchedTaskCtx)(bpf.DynptrData(dynptr, 0, uint32(unsafe.Sizeof(dispatchedTaskCtx{}))))
	if task == nil {
		return 0
	}
	dispatchTask(task)
	slotLeft := bpfKfuncScxBpfDispatchNrSlots() != 0
	if slotLeft != weighted() {
		return 1
	}
	return 0
}

// keepRunning reports whether p can keep running on its CPU from ops.dispatch, in kernel mode.
func keepRunning(p *bpfCoreTaskStruct) bool { return isQueued(p) }

// dispatchByWeight gives cpu, which prev may still want, the waiting task with the earliest deadline.
func dispatchByWeight(cpu int32, prev *bpfCoreTaskStruct) {
	noteDisplaced(cpu, prev)
	if serve_starved(sharedDSQ, cpu) != 0 || serve_starved(cpuToDSQ(cpu), cpu) != 0 {
		return
	}
	if dsq := next_dsq(cpu); dsq != noDSQ && scxBpfDsqMoveToLocal(dsq, 0) {
		return
	}
	// The task is gone, or cannot run here.
	if scxBpfDsqMoveToLocal(cpuToDSQ(cpu), 0) || scxBpfDsqMoveToLocal(sharedDSQ, 0) {
		return
	}
	// No other task wants to run: give the current one another slice, the userspace scheduler only while it has work.
	if prev == nil || !keepRunning(prev) {
		return
	}
	if !kernel_mode && isBelongUserschedTask(prev) {
		if userschedHasPendingTasks() {
			prev.Scx.Slice = default_slice
		}
		return
	}
	tctx := tryLookupTaskCtx(prev)
	if tctx != nil && !tctx.Boosted && priorityLevel(uint32(prev.Pid)) >= 10 {
		recharge(prev, cpu, tctx)
		tctx.TurnNs = 0
	}
	prev.Scx.Slice = extension(cpu, tctx)
	takeDisplaced(cpu, uint32(prev.Pid)) // it was not
}

func goland_dispatch(ctx unsafe.Pointer, cpu int32, prev *bpfCoreTaskStruct) int32 {
	if kernel_mode {
		dispatchByWeight(cpu, prev)
		return 0
	}

	// Publish the userspace scheduler's decisions before scheduling more work for it.
	if ret := bpf.UserRingbufDrain(unsafe.Pointer(&dispatched), handleDispatchedTask, bpf.RingbufNoWakeup); ret < 0 {
		dbgMsg("User ringbuf drain error: %d\x00", uint64(ret))
	}

	if usersched_stalled != 0 {
		rescueTasks()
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
	if weighted() {
		dispatchByWeight(cpu, prev)
		return 0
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

func goland_runnable(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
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

	if weighted() {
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
		if tctx.RunWeight == 0 {
			tctx.RunCgroupID, tctx.RunWeight = tctx.CgroupID, uint64(p.Scx.Weight)
			add_weight(tctx.RunCgroupID, tctx.RunWeight)
		}
	}
	return 0
}

func goland_running(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	cpu := bpfKfuncScxBpfTaskCpu(p)
	pid := uint32(p.Pid)
	running_task.Update(&cpu, &pid, bpf.Any)

	if !kernel_mode && isBelongUserschedTask(p) {
		usersched_last_run_at = scxBpfNow()
		if weighted() {
			if tctx := tryLookupTaskCtx(p); tctx != nil && !tctx.Counted {
				tctx.Counted = true
				atomic.AddUint64(&usersched_running, 1)
			}
			closeToWeight(cpu)
		}
		return 0
	}
	dbgTask("start: pid=%d (%s) cpu=%ld\x00", p, uint64(cpu))
	atomic.AddUint64(&nr_running, 1)

	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return 0
	}
	tctx.StartTs = scxBpfNow()
	tctx.SentAt = 0
	if weighted() {
		tctx.TurnNs = 0
		// The global vruntime must not fall behind what waits, or new tasks would run for long to catch up. p had the
		// earliest deadline of the shared DSQ, so the other long-running tasks in it are not behind this. A task that
		// found an idle CPU tells nothing: it may be far ahead. Nor does one that ran while others, which may be further
		// behind, were with the userspace scheduler.
		if tctx.InShared && (kernel_mode || !userschedHasPendingTasks()) {
			advanceVtime(deadlineOf(tctx) - toVruntime(tctx.Scale, slice_lag))
		}
		tctx.InShared = false
		tctx.HadBoost = tctx.Boosted || priorityLevel(pid) < 10
		publishRun(cpu, p, tctx, tctx.HadBoost)
	}
	return 0
}

func goland_stopping(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	now := scxBpfNow()

	if !kernel_mode && isBelongUserschedTask(p) {
		// It is not counted if it already ran when the scheduler started.
		if tctx := tryLookupTaskCtx(p); tctx != nil && tctx.Counted {
			tctx.Counted = false
			atomicDec(&usersched_running)
		}
		if nr_scheduled+nr_queued == 0 {
			testAndClearUserschedNeeded()
		}
		return 0
	}
	dbgTask("stop: pid=%d (%s) cpu=%ld\x00", p, uint64(bpfKfuncScxBpfTaskCpu(p)))
	atomicDec(&nr_running)

	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return 0
	}
	tctx.StopTs = now
	if weighted() {
		charge(tctx, now)
	} else {
		tctx.ExecRuntime += now - tctx.StartTs
	}
	return 0
}

func goland_enable(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	if kernel_mode {
		p.Scx.DsqVtime = vtime_now
		if tctx := tryLookupTaskCtx(p); tctx != nil {
			tctx.Vruntime, tctx.Scale = vtime_now, scaleOne
		}
	} else {
		p.Scx.DsqVtime = 0
		if weighted() {
			if tctx := tryLookupTaskCtx(p); tctx != nil {
				tctx.Vruntime, tctx.Scale = vtime_now, scaleOne
			}
		}
	}
	p.Scx.Slice = __SCX_SLICE_DFL
	return 0
}

// goland_init_task creates the context of a new task.
func goland_init_task(ctx unsafe.Pointer, p *bpfCoreTaskStruct, args *bpfCoreScxInitTaskArgs) int32 {
	tctx := task_ctx_stor.TaskStorageGet(unsafe.Pointer(p), nil, bpf.LocalStorageGetFCreate)
	if tctx == nil {
		return errENOMEM
	}
	if weighted() && bpf.CoreFieldExists(unsafe.Pointer(&args.Cgroup)) != 0 {
		tctx.CgroupID = cgroupID(args.Cgroup)
	}
	return 0
}

// userschedTimerFn wakes the userspace scheduler when it has not run for a timer period, so an idle system does
// not trip the sched_ext watchdog, notices when it has stalled, and rearms the timer.
func userschedTimerFn(_ *bpf.Map[uint32, userschedTimer], _ *uint32, t *userschedTimer) int32 {
	if timeDelta(scxBpfNow(), usersched_last_run_at) >= userschedTimerNs {
		bpfKfuncBpfRcuReadLock()
		if p := bpfKfuncBpfTaskFromPid(int32(usersched_pid)); p != nil {
			setUserschedNeeded()
			bpfKfuncScxBpfKickCpu(bpfKfuncScxBpfTaskCpu(p), __SCX_KICK_IDLE)
			bpfKfuncBpfTaskRelease(p)
		}
		bpfKfuncBpfRcuReadUnlock()
	}
	if oldestSent() {
		if usersched_stalled == 0 {
			usersched_stalled, usersched_stalled_at = 1, scxBpfNow()
		}
		for cpu := range bpf.For(0, int32(nr_cpu_ids)) {
			bpfKfuncScxBpfKickCpu(cpu, __SCX_KICK_IDLE)
		}
	} else if nr_queued == 0 && nr_scheduled == 0 {
		usersched_stalled = 0
	}
	if usersched_stalled != 0 && timeDelta(scxBpfNow(), usersched_stalled_at) > maxUserschedStallNs {
		scxBpfError(&fmtUserschedStall) // it does not recover: leave the tasks to the kernel
	}
	if t.Timer.Start(userschedTimerNs, 0) != 0 {
		scxBpfError(&fmtStatsTimerArm)
	}
	return 0
}

func userschedTimerInit() int32 {
	key := uint32(0)
	t := usersched_timer.Lookup(&key)
	if t == nil {
		scxBpfError(&fmtSchedTimerLookup)
		return errESRCH
	}
	usersched_timer.TimerInit(&t.Timer, bpf.ClockBoottime)
	usersched_timer.TimerSetCallback(&t.Timer, userschedTimerFn)
	err := int32(t.Timer.Start(userschedTimerNs, 0))
	if err != 0 {
		scxBpfError(&fmtSchedTimerArm)
	}
	return err
}

// getNrOnlineCPUs counts the online CPUs.
func getNrOnlineCPUs() uint64 {
	online := bpfKfuncScxBpfGetOnlineCpumask()
	cpus := uint64(0)
	for cpu := range bpf.For(0, int32(nr_cpu_ids)) {
		if bpfKfuncBpfCpumaskTestCpu(uint32(cpu), online) {
			cpus++
		}
	}
	bpfKfuncScxBpfPutCpumask(online)
	return cpus
}

// dsqInit creates a DSQ for each CPU, the shared DSQ, and the userspace scheduler's DSQ.
func dsqInit() int32 {
	nr_online_cpus = getNrOnlineCPUs()

	for cpu := range bpf.For(0, int32(nr_cpu_ids)) {
		if err := bpfKfuncScxBpfCreateDsq(cpuToDSQ(cpu), -1); err != 0 {
			scxBpfError(&fmtCreatePcpuDSQ, uint64(cpu), uint64(err))
			return err
		}
	}
	if err := bpfKfuncScxBpfCreateDsq(sharedDSQ, -1); err != 0 {
		scxBpfError(&fmtCreateSharedDSQ, uint64(err))
		return err
	}
	if err := bpfKfuncScxBpfCreateDsq(schedDSQ, -1); err != 0 {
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
	cpu := uint32(input.SiblingCPUID)
	if cpu >= maxCPUs {
		return errEINVAL
	}
	switch input.LvlID {
	case 2:
		atomic.OrUint64(&cctx.L2CPUs[cpu/64], 1<<(cpu%64))
	case 3:
		atomic.OrUint64(&cctx.L3CPUs[cpu/64], 1<<(cpu%64))
	default:
		return errEINVAL
	}
	return 0
}

// goland_init initializes the scheduler. It sleeps, creating DSQs, so tinybpf.json puts it in struct_ops.s.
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
func goland_exit_task(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	pid := uint32(p.Pid)
	priority_tasks.Delete(&pid)
	priority_tasks_prio.Delete(&pid)
	return 0
}

// goland_exit records why the scheduler exited, UEI_RECORD.
func goland_exit(ctx unsafe.Pointer, ei *bpfCoreScxExitInfo) int32 {
	bpf.ProbeReadKernelStr(unsafe.Pointer(&uei.Reason), uint32(len(uei.Reason)), ei.Reason)
	bpf.ProbeReadKernelStr(unsafe.Pointer(&uei.Msg), uint32(len(uei.Msg)), ei.Msg)
	bpf.ProbeReadKernelStr(unsafe.Pointer(&uei_dump), uei_dump_len, ei.Dump)
	if bpf.CoreFieldExists(unsafe.Pointer(&ei.ExitCode)) != 0 {
		uei.ExitCode = ei.ExitCode
	}
	// A compare-and-swap for its memory barrier.
	atomic.CompareAndSwapInt32(&uei.Kind, uei.Kind, int32(ei.Kind))
	return 0
}

// goland_update_idle wakes the userspace scheduler when a CPU goes idle while it has tasks to schedule.
func goland_update_idle(ctx unsafe.Pointer, cpu int32, idle bool) int32 {
	if kernel_mode || !idle {
		return 0
	}
	if nr_queued != 0 || nr_scheduled != 0 {
		setUserschedNeeded()
		bpfKfuncScxBpfKickCpu(cpu, 0)
	}
	return 0
}

// goland_tick preempts a task that has run for longer than the watchdog threshold.
func goland_tick(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	if kernel_mode {
		extendPriorityTask(p)
		extendByWeight(p)
	} else if weighted() && !isBelongUserschedTask(p) {
		extendByWeight(p)
	}
	if !max_time_watchdog || (!kernel_mode && isBelongUserschedTask(p)) {
		return 0
	}
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return 0
	}
	// An extension by weight charges what ran before to TurnNs and resets StartTs.
	if tctx.TurnNs+scxBpfNow()-tctx.StartTs > runtimeThresholdNs {
		bpfKfuncScxBpfKickCpu(int32(bpf.GetSmpProcessorID()), __SCX_KICK_PREEMPT)
		bpf.Printk("pid: %d exceed the threshold\x00", uint64(p.Pid), 0, 0)
	}
	return 0
}

// bpfCoreSchedExtOps is struct sched_ext_ops, with the members the scheduler sets.
type bpfCoreSchedExtOps struct {
	SelectCpu        func(ctx unsafe.Pointer, p *bpfCoreTaskStruct, prevCPU int32, wakeFlags uint64) int32
	Enqueue          func(ctx unsafe.Pointer, p *bpfCoreTaskStruct, enqFlags uint64) int32
	Dispatch         func(ctx unsafe.Pointer, cpu int32, prev *bpfCoreTaskStruct) int32
	Tick             func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	UpdateIdle       func(ctx unsafe.Pointer, cpu int32, idle bool) int32
	Runnable         func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	Running          func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	Stopping         func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	Quiescent        func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	Enable           func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	InitTask         func(ctx unsafe.Pointer, p *bpfCoreTaskStruct, args *bpfCoreScxInitTaskArgs) int32
	ExitTask         func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	CgroupInit       func(ctx unsafe.Pointer, cgrp *bpfCoreCgroup, args *bpfCoreScxCgroupInitArgs) int32
	CgroupExit       func(ctx unsafe.Pointer, cgrp *bpfCoreCgroup) int32
	CgroupMove       func(ctx unsafe.Pointer, p *bpfCoreTaskStruct, from, to *bpfCoreCgroup) int32
	CgroupSetWeight  func(ctx unsafe.Pointer, cgrp *bpfCoreCgroup, weight uint32) int32
	Init             func(ctx unsafe.Pointer) int32
	Exit             func(ctx unsafe.Pointer, ei *bpfCoreScxExitInfo) int32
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
	Quiescent:        goland_quiescent,
	Enable:           goland_enable,
	InitTask:         goland_init_task,
	ExitTask:         goland_exit_task,
	CgroupInit:       goland_cgroup_init,
	CgroupExit:       goland_cgroup_exit,
	CgroupMove:       goland_cgroup_move,
	CgroupSetWeight:  goland_cgroup_set_weight,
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
