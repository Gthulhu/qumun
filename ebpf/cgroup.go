// cgroup v2 cpu.weight, in kernel mode and, if the userspace scheduler asks for it, in user mode.
//
// The kernel tells the scheduler of every cgroup with the cpu controller, its weight, and the tasks that move between
// them. From these the scheduler keeps, for each cgroup, the summed weight of what competes in it: its runnable tasks,
// by nice weight, and its child cgroups with a runnable task below them, by cpu.weight. A task's effective weight is then
//
//	                  cgroup weight
//	task weight  x  ------------------  for each cgroup from the task's up to, but without, the root,
//	                weight inside it
//
// and it gets CPU time in proportion to it, as with EEVDF's group scheduling, but over the whole machine instead of per
// CPU. The root needs no division: it would change all weights alike, and what tasks are charged would jump whenever
// another cgroup or a task in the root wakes. Without cgroups, or the cpu controller, a task has its nice weight.

//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	maxCgroups     = 16384 // tasks of further cgroups have only their nice weight
	maxCgroupDepth = 16    // levels of the hierarchy that count, from the task's up
	maxStarvedScan = 8     // tasks that serveStarved looks at
	maxFirstScan   = 8     // tasks that firstOf looks at
	maxSyncPasses  = 32    // see syncContrib
	defaultWeight  = 100
	effectiveShift = 20 // effective weights are fixed-point numbers

	// A task's scale is the vruntime it is charged per 1<<scaleShift ns it runs: scaleOne at effective weight 100, more
	// for a lighter task.
	scaleShift = 10
	scaleOne   = 1 << scaleShift
	maxScale   = scaleOne * 1000000

	// heavierFactor is how many times heavier a task must be to preempt another.
	heavierFactor = 2
	// maxWeightWaitNs bounds how long a task waits only because others are heavier, far below the 5 s after which the
	// kernel ejects a scheduler that starves a task.
	maxWeightWaitNs = nsecPerSec
	maxCreditNs     = 8 * nsecPerSec // times maxScale, it still fits in 64 bits
	minSliceNs      = nsecPerMsec    // the tick is no finer
	// minLightSliceNs is the shortest slice a task gets for being light, about the base slice of EEVDF.
	minLightSliceNs = 3 * nsecPerMsec
)

type bpfCoreKernfsNode struct {
	Id uint64
}

type bpfCoreCgroupSubsysState struct {
	Cgroup *bpfCoreCgroup
	Parent *bpfCoreCgroupSubsysState
}

type bpfCoreCgroup struct {
	Self bpfCoreCgroupSubsysState
	Kn   *bpfCoreKernfsNode
}

type bpfCoreScxCgroupInitArgs struct {
	Weight uint32
}

type bpfCoreScxInitTaskArgs struct {
	Cgroup *bpfCoreCgroup // absent in a kernel without CONFIG_EXT_GROUP_SCHED
}

// cgroupCtx is what the scheduler knows of a cgroup.
type cgroupCtx struct {
	ParentID uint64
	Weight   uint64
	Total    uint64 // summed weight of the runnable tasks and active children in it; active while not 0
	Contrib  uint64 // what it adds to its parent's Total: Weight while active, else 0
}

// cpuRun is what a CPU runs, for tasks that look for a CPU to preempt.
type cpuRun struct {
	Scale     uint64 // 0 if it may not be preempted by weight
	Deadline  uint64 // when it started, or was last charged
	StartTs   uint64
	Displaced uint32 // the priority task that ops.dispatch took the CPU from before its time, or 0
	_         uint32
}

var (
	cgroups  = bpf.Map[uint64, cgroupCtx]{Type: bpf.MapTypeHash, MaxEntries: maxCgroups}
	cpu_runs = bpf.Map[uint32, cpuRun]{Type: bpf.MapTypeArray, MaxEntries: maxCPUs}
)

// runnable_weight is the summed nice weight of all runnable tasks.
//
//go:section .data.weight
var runnable_weight uint64 = 0

// root_id is the ID of the root cgroup, or 0 if the scheduler does not know the cgroups.
//
//go:section .data.weight
var root_id uint64 = 0

// usersched_running is how many threads of the userspace scheduler run.
//
//go:section .data.weight
var usersched_running uint64 = 0

// The exported functions here are BPF global functions: the verifier checks each once for all arguments, not anew on each
// path that leads to it, which is too much for that of Linux 6.12 or 7.0.

func cgroupID(cgrp *bpfCoreCgroup) uint64 {
	if cgrp == nil {
		return 0
	}
	return cgrp.Kn.Id
}

// sync_contrib brings what the cgroup id adds to its parent's total in line with whether it is active. If that made the
// parent active or inactive, it returns the parent's ID, else 0. Activations and deactivations race without a lock: each swaps
// in the new contribution and adds the difference, so the parent's total always is the sum of its parts, and then looks again
// whether the cgroup is active or has a new weight. It ends only when it finds nothing to change, or a stale contribution would
// stay until the next activation. Each further pass takes another change at the same moment; maxSyncPasses is for the verifier.
//
// It is a global function so that the verifier does not check all passes again for each level of the hierarchy.
//
//export sync_contrib
func sync_contrib(id uint64) uint64 {
	c := cgroups.Lookup(&id)
	if c == nil {
		return 0
	}
	parentID := c.ParentID
	parent := cgroups.Lookup(&parentID)
	if parent == nil {
		return 0
	}
	toggled := uint64(0)
	for i := 0; i < maxSyncPasses; i++ {
		want := uint64(0)
		if atomic.LoadUint64(&c.Total) != 0 {
			want = atomic.LoadUint64(&c.Weight)
		}
		delta := want - atomic.SwapUint64(&c.Contrib, want)
		if delta == 0 {
			break
		}
		total := atomic.AddUint64(&parent.Total, delta)
		if total == 0 || total == delta {
			toggled = parentID
		}
	}
	return toggled
}

// add_weight adds weight, which may be negative, to the runnable tasks of the cgroup id.
//
//export add_weight
func add_weight(id, weight uint64) int32 {
	atomic.AddUint64(&runnable_weight, weight)
	c := cgroups.Lookup(&id)
	if c == nil {
		return 0
	}
	total := atomic.AddUint64(&c.Total, weight)
	if total != 0 && total != weight {
		return 0 // c was active and still is
	}
	syncUp(id)
	return 0
}

// syncUp brings the contributions of the cgroup id and, as far as that makes them active or inactive, its ancestors up to date.
func syncUp(id uint64) {
	for depth := 0; depth < maxCgroupDepth && id != 0; depth++ {
		id = sync_contrib(id)
	}
}

// taskScale returns the scale of p from its effective weight.
func taskScale(p *bpfCoreTaskStruct, tctx *taskCtx) uint64 {
	weight := p.Scx.Weight
	if weight == 0 {
		weight = 1
	}
	uncounted := uint32(0)
	if tctx.RunWeight == 0 { // ops.select_cpu runs before ops.runnable
		uncounted = 1
	}
	return scale_in_cgroup(tctx.CgroupID, weight, uncounted)
}

// scale_in_cgroup returns the scale of a task with a weight in the cgroup id. If uncounted is not 0, the cgroup's total does
// not include the task yet.
//
//export scale_in_cgroup
func scale_in_cgroup(id uint64, taskWeight, uncounted uint32) uint64 {
	weight := uint64(taskWeight)
	effective := weight << effectiveShift
	for depth := 0; depth < maxCgroupDepth; depth++ {
		c := cgroups.Lookup(&id)
		if c == nil || c.ParentID == 0 {
			break
		}
		total := c.Total
		if uncounted != 0 {
			total += weight
		}
		if total < weight {
			total = weight // its peers are just leaving
		}
		weight, uncounted = c.Weight, 0
		if c.Contrib == 0 {
			uncounted = 1
		}
		effective = div(effective*weight, total)
		id = c.ParentID
	}
	return scaleOf(effective)
}

// scaleOf returns the scale for an effective weight, in 1<<effectiveShift.
func scaleOf(effective uint64) uint64 {
	if effective == 0 { // rounded down, for a very light task
		return maxScale
	}
	scale := div(defaultWeight<<(effectiveShift+scaleShift), effective)
	if scale == 0 {
		return 1
	}
	if scale > maxScale {
		return maxScale
	}
	return scale
}

// rootWeight returns the summed weight of what competes in the root cgroup, which is that of all effective weights.
func rootWeight() uint64 {
	id := root_id
	if c := cgroups.Lookup(&id); c != nil && c.Total != 0 {
		return c.Total
	}
	if runnable_weight == 0 {
		return defaultWeight
	}
	return runnable_weight
}

// averageScale returns the scale for which a task of nice 0 gets the share it would have if there were no cgroups. The
// scheduler's time constants hold for it.
func averageScale() uint64 {
	if runnable_weight == 0 {
		return scaleOne
	}
	return scaleOf(div(rootWeight()*(defaultWeight<<effectiveShift), runnable_weight))
}

// div divides by a number the compiler can't tell is never 0. A division that can panic could not be in a subprogram.
func div(a, b uint64) uint64 {
	if b == 0 {
		return 0
	}
	return a / b
}

// toVruntime converts CPU time to vruntime.
func toVruntime(scale, ns uint64) uint64 { return ns * scale >> scaleShift }

// maxVruntimeLead returns how far the deadline of a lighter task that can use the given number of CPUs may be ahead of the
// global vruntime. If heavier tasks keep these CPUs busy, the global vruntime advances at least this much in maxWeightWaitNs.
func maxVruntimeLead(cpus uint64) uint64 {
	return div(maxWeightWaitNs*defaultWeight*cpus, rootWeight())
}

// charge adds the time a task ran since it started, or was last charged, to its vruntime. The global vruntime advances by
// what that adds to the average over all weights, as in EEVDF.
func charge(tctx *taskCtx, now uint64) {
	ran := now - tctx.StartTs
	tctx.StartTs = now
	tctx.TurnNs += ran
	tctx.ExecRuntime += ran
	vtime := toVruntime(tctx.Scale, ran)
	tctx.Vruntime += vtime
	tctx.AwakeVtime += vtime
	atomic.AddUint64(&vtime_now, div(ran*defaultWeight, rootWeight()))
}

// advanceVtime brings the global vruntime up to v if it is behind. Others may charge to it at the same time.
func advanceVtime(v uint64) {
	for i := 0; i < 8; i++ {
		now := atomic.LoadUint64(&vtime_now)
		if !timeBefore(now, v) || atomic.CompareAndSwapUint64(&vtime_now, now, v) {
			return
		}
	}
}

// dropDebt forgets that a task has run for more than its share, which one with priority level 0-9 may.
func dropDebt(tctx *taskCtx) {
	if now := vtime_now; timeBefore(now, tctx.Vruntime) {
		tctx.Vruntime = now
	}
}

// endBoost drops the debt from a task's last turn if it had priority level 0-9 then. It is for when the task goes on
// without that level: its policy may be gone.
func endBoost(tctx *taskCtx) {
	if tctx.HadBoost {
		tctx.HadBoost = false
		dropDebt(tctx)
	}
}

// deadlineOf returns the deadline of a task from its state: see task_deadline.
func deadlineOf(tctx *taskCtx) uint64 {
	awake := tctx.AwakeVtime
	if limit := toVruntime(tctx.Scale, slice_lag); awake > limit {
		awake = limit
	}
	return tctx.Vruntime + awake
}

// weighted reports whether BPF orders tasks by weight. In user mode, the userspace scheduler then picks the CPUs and the
// slices, and may still put a task first.
func weighted() bool { return kernel_mode || cgroup_weight }

// publishRun records that p runs on cpu.
func publishRun(cpu int32, p *bpfCoreTaskStruct, tctx *taskCtx, boosted bool) {
	key := uint32(cpu)
	run := cpu_runs.Lookup(&key)
	if run == nil {
		return
	}
	run.Deadline, run.StartTs = deadlineOf(tctx), tctx.StartTs
	run.Displaced = 0
	if boosted || (isKthread(p) && p.NrCpusAllowed == 1) {
		run.Scale = 0
	} else {
		run.Scale = tctx.Scale
	}
}

// closeToWeight makes claim_lighter leave cpu alone, which a priority task takes over. The task will do so itself when it
// starts, but others may look before.
func closeToWeight(cpu int32) {
	key := uint32(cpu)
	if run := cpu_runs.Lookup(&key); run != nil {
		run.Scale = 0
	}
}

// noteDisplaced records, for ops.dispatch on cpu, whether the next task takes the CPU from the priority task prev before
// its time. It can: claim_cpu may ask for the CPU while it runs a light task, and the request arrive when prev has
// taken over. The kernel enqueues prev after it has picked the next task, too late for prev to preempt that.
//
// The kernel calls ops.dispatch only if the local DSQ is empty, so prev does not give way to a task that waits there.
func noteDisplaced(cpu int32, prev *bpfCoreTaskStruct) {
	key := uint32(cpu)
	run := cpu_runs.Lookup(&key)
	if run == nil {
		return
	}
	run.Displaced = 0
	if prev == nil || !isQueued(prev) || priorityLevel(uint32(prev.Pid)) >= 10 {
		return
	}
	if tctx := tryLookupTaskCtx(prev); tctx != nil && scxBpfNow()-tctx.StartTs < priorityRunLimitNs {
		run.Displaced = uint32(prev.Pid)
	}
}

// takeDisplaced reports whether p is the task that noteDisplaced recorded for cpu, once.
func takeDisplaced(cpu int32, pid uint32) bool {
	key := uint32(cpu)
	run := cpu_runs.Lookup(&key)
	if run == nil || run.Displaced != pid {
		return false
	}
	run.Displaced = 0
	return true
}

// recharge charges p, which keeps running on cpu, and brings its state and what others see up to date, as if it had been
// queued again: the global vruntime may have moved on far, and p's deadline would otherwise look ever earlier than those of
// the tasks that wait. It returns p's deadline.
func recharge(p *bpfCoreTaskStruct, cpu int32, tctx *taskCtx) uint64 {
	charge(tctx, scxBpfNow())
	deadline := task_deadline(p, cpu, tctx)
	publishRun(cpu, p, tctx, false)
	return deadline
}

// claim_lighter returns 1 if cpu runs a much lighter task than one with the given scale and deadline, which may then preempt
// it, and records that it does, so that the next one looks elsewhere.
//
//export claim_lighter
func claim_lighter(cpu uint32, scale, deadline, now uint64) int32 {
	run := cpu_runs.Lookup(&cpu)
	if run == nil {
		return 0
	}
	running := run.Scale
	if running < heavierFactor*scale {
		return 0
	}
	if !timeBefore(deadline, run.Deadline+toVruntime(running, uint64(timeDelta(now, run.StartTs)))) {
		return 0
	}
	if !atomic.CompareAndSwapUint64(&run.Scale, running, scale) {
		return 0
	}
	return 1
}

// claim_cpu looks for a CPU that runs a much lighter task than p, which p, with the given deadline, may then preempt. It looks
// at nr CPUs from prevCPU on, and returns the CPU, or -1. A task that has used up its share has a late deadline, and preempts
// nothing. The caller queues p and kicks the CPU.
//
//export claim_cpu
func claim_cpu(p *bpfCoreTaskStruct, prevCPU int32, deadline, nr uint64) int32 {
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return -1
	}
	now, scale := scxBpfNow(), tctx.Scale
	claim := int32(-1)
	bpf.Loop(uint32(nr), func(i uint64) int64 {
		cpu := uint32(prevCPU) + uint32(i)
		if cpu >= uint32(nr_cpu_ids) {
			cpu -= uint32(nr_cpu_ids)
		}
		if bpfKfuncBpfCpumaskTestCpu(cpu, p.CpusPtr) && claim_lighter(cpu, scale, deadline, now) != 0 {
			claim = int32(cpu)
			return 1
		}
		return 0
	}, 0)
	return claim
}

// kickClaimed makes the CPU that claim_cpu found take the next task from the DSQs.
func kickClaimed(claim int32) {
	if claim >= 0 {
		bpfKfuncScxBpfKickCpu(claim, __SCX_KICK_PREEMPT)
	}
}

// first_in returns the deadline with which a task is queued in a DSQ if a CPU has been preempted for it before, while it was
// with the userspace scheduler: before the first one there that may run on cpu, which must not get the CPU instead, unless
// userspace has put that first.
//
//export first_in
func first_in(dsqID, deadline uint64, cpu int32) uint64 {
	if bpfKfuncScxBpfDsqNrQueued(dsqID) == 0 {
		return deadline
	}
	if first, _, ok := firstOf(dsqID, cpu); ok && first != 0 && timeBefore(first, deadline) {
		return first - 1
	}
	return deadline
}

// iterScxDsq is struct bpf_iter_scx_dsq.
type iterScxDsq struct {
	_ [6]uint64
}

func bpfKfuncBpfIterScxDsqNew(it *iterScxDsq, dsqID, flags uint64) int32
func bpfKfuncBpfIterScxDsqNext(it *iterScxDsq) *bpfCoreTaskStruct
func bpfKfuncBpfIterScxDsqDestroy(it *iterScxDsq)

// mayRunFrom reports whether cpu may take p from a DSQ. Only the shared one has tasks that may not run on every CPU it serves.
func mayRunFrom(dsqID uint64, p *bpfCoreTaskStruct, cpu int32) bool {
	return dsqID != sharedDSQ || (!isMigrationDisabled(p) && bpfKfuncBpfCpumaskTestCpu(uint32(cpu), p.CpusPtr))
}

// firstOf returns the deadline and scale of the first task of a DSQ that may run on cpu, and whether there is one among the
// first maxFirstScan.
func firstOf(dsqID uint64, cpu int32) (deadline, scale uint64, ok bool) {
	var it iterScxDsq
	bpfKfuncBpfIterScxDsqNew(&it, dsqID, 0)
	for i := 0; i < maxFirstScan; i++ {
		p := bpfKfuncBpfIterScxDsqNext(&it)
		if p == nil {
			break
		}
		if !mayRunFrom(dsqID, p, cpu) {
			continue
		}
		deadline, scale, ok = p.Scx.DsqVtime, scaleOne, true
		if tctx := task_ctx_stor.TaskStorageGet(unsafe.Pointer(p), nil, 0); tctx != nil {
			scale = tctx.Scale
		}
		break
	}
	bpfKfuncBpfIterScxDsqDestroy(&it)
	return
}

// nextDSQ returns which of the two DSQs that cpu serves has the task with the earliest deadline that may run on cpu, and that
// task's deadline and scale.
func nextDSQ(cpu int32) (dsqID, deadline, scale uint64, ok bool) {
	if bpfKfuncScxBpfDsqNrQueued(sharedDSQ) != 0 {
		dsqID = sharedDSQ
		deadline, scale, ok = firstOf(sharedDSQ, cpu)
	}
	own := cpuToDSQ(cpu)
	if bpfKfuncScxBpfDsqNrQueued(own) != 0 {
		if d, sc, found := firstOf(own, cpu); found && (!ok || !timeBefore(deadline, d)) {
			return own, d, sc, true
		}
	}
	return
}

// noDSQ is what next_dsq returns if there is no task for the CPU.
const noDSQ = ^uint64(0)

// next_dsq returns only the DSQ of nextDSQ, or noDSQ. It is a global function for the same reason as serve_starved.
//
//export next_dsq
func next_dsq(cpu int32) uint64 {
	if dsqID, _, _, ok := nextDSQ(cpu); ok {
		return dsqID
	}
	return noDSQ
}

func bpfKfuncScxBpfDsqMove(it *iterScxDsq, p *bpfCoreTaskStruct, dsqID, enqFlags uint64) bool
func bpfKfuncScxBpfDispatchFromDsq(it *iterScxDsq, p *bpfCoreTaskStruct, dsqID, enqFlags uint64) bool

// serveStarved looks at the last tasks of a DSQ, and reports whether one of them has waited for longer than maxWeightWaitNs
// and may run on cpu. With move, which only ops.dispatch may ask for, it moves the task to the CPU's local DSQ first.
//
// This is for a light task that was queued when no heavy one was runnable: its deadline may then be out of reach, as it
// stays what it was while the global vruntime slows down. Later ones are bounded by maxVruntimeLead, and so before it. It looks at
// more than one as the last may be new, or not allowed on cpu.
func serveStarved(dsqID uint64, cpu int32, move bool) bool {
	const scxDSQIterRev = 1 << 16
	if bpfKfuncScxBpfDsqNrQueued(dsqID) == 0 {
		return false
	}
	var it iterScxDsq
	served := false
	bpfKfuncBpfIterScxDsqNew(&it, dsqID, scxDSQIterRev)
	now := scxBpfNow()
	for i := 0; i < maxStarvedScan; i++ {
		p := bpfKfuncBpfIterScxDsqNext(&it)
		if p == nil {
			break
		}
		tctx := task_ctx_stor.TaskStorageGet(unsafe.Pointer(p), nil, 0)
		if tctx == nil || timeDelta(now, tctx.QueuedAt) <= maxWeightWaitNs || !mayRunFrom(dsqID, p, cpu) {
			continue
		}
		if !move {
			served = true
		} else if bpf.KsymExists(bpfKfuncScxBpfDsqMove) {
			served = bpfKfuncScxBpfDsqMove(&it, p, __SCX_DSQ_LOCAL, 0)
		} else if bpf.KsymExists(bpfKfuncScxBpfDispatchFromDsq) { // before Linux 6.13
			served = bpfKfuncScxBpfDispatchFromDsq(&it, p, __SCX_DSQ_LOCAL, 0)
		} else {
			break
		}
		if !served {
			continue // another CPU took it
		}
		if move {
			tctx.InShared = false // it did not have the earliest deadline, so goland_running must not advance to it
		}
		break
	}
	bpfKfuncBpfIterScxDsqDestroy(&it)
	return served
}

// serve_starved is serveStarved for ops.dispatch: it moves the task, and returns 1 if it did. It is a global function so that the
// verifier does not check all that follows it in ops.dispatch again for each way through it.
//
//export serve_starved
func serve_starved(dsqID uint64, cpu int32) int32 {
	if serveStarved(dsqID, cpu, true) {
		return 1
	}
	return 0
}

// extension returns for how long a task that keeps its CPU does so. In user mode it is brief, as a task that wakes up then
// cannot take the CPU at once, and neither can the userspace scheduler.
func extension(cpu int32, tctx *taskCtx) uint64 {
	if !kernel_mode {
		return minSliceNs
	}
	return task_slice(cpu, tctx)
}

// extendByWeight gives p, the task running on this CPU, more time if it has used its slice up and would be picked again. As
// for extendPriorityTask, the kernel picks the next task before it enqueues p, so without this a heavy task would give way
// to a light one at the end of every slice, whatever their weights.
//
// A light task has a shorter slice, so that heavier ones get their turn soon. If the next task is not heavier, it runs on
// for as long as its slice would be without weights.
func extendByWeight(p *bpfCoreTaskStruct) {
	if p.Scx.Slice != 0 || bpfKfuncScxBpfDsqNrQueued(__SCX_DSQ_LOCAL) != 0 || priorityLevel(uint32(p.Pid)) < 10 {
		return
	}
	tctx := tryLookupTaskCtx(p)
	if tctx == nil || tctx.Boosted {
		return
	}
	cpu := int32(bpf.GetSmpProcessorID())
	_, deadline, scale, ok := nextDSQ(cpu)
	if !ok || serveStarved(sharedDSQ, cpu, false) || serveStarved(cpuToDSQ(cpu), cpu, false) {
		return
	}
	own := recharge(p, cpu, tctx)
	// The next task may be one that the userspace scheduler puts first, and so may those that it has yet to dispatch.
	if !kernel_mode && (deadline == 0 || usersched_running == 0 && userschedHasPendingTasks()) {
		return
	}
	if !timeBefore(own, deadline) && (tctx.TurnNs >= fairSlice(cpu, tctx) || heavierFactor*scale <= tctx.Scale) {
		return
	}
	p.Scx.Slice = extension(cpu, tctx)
}

func goland_quiescent(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	if !weighted() {
		return 0
	}
	if tctx := tryLookupTaskCtx(p); tctx != nil && tctx.RunWeight != 0 {
		add_weight(tctx.RunCgroupID, -tctx.RunWeight)
		tctx.RunWeight = 0
	}
	return 0
}

func goland_cgroup_init(ctx unsafe.Pointer, cgrp *bpfCoreCgroup, args *bpfCoreScxCgroupInitArgs) int32 {
	id := cgroupID(cgrp)
	c := cgroupCtx{Weight: uint64(args.Weight)}
	if parent := cgrp.Self.Parent; parent != nil {
		c.ParentID = cgroupID(parent.Cgroup)
	} else {
		root_id = id
	}
	cgroups.Update(&id, &c, bpf.Any) // an error, for too many cgroups, would make the kernel refuse the cgroup
	return 0
}

func goland_cgroup_exit(ctx unsafe.Pointer, cgrp *bpfCoreCgroup) int32 {
	id := cgroupID(cgrp)
	cgroups.Delete(&id)
	return 0
}

func goland_cgroup_move(ctx unsafe.Pointer, p *bpfCoreTaskStruct, from, to *bpfCoreCgroup) int32 {
	if tctx := tryLookupTaskCtx(p); tctx != nil {
		tctx.CgroupID = cgroupID(to)
	}
	return 0
}

func goland_cgroup_set_weight(ctx unsafe.Pointer, cgrp *bpfCoreCgroup, weight uint32) int32 {
	id := cgroupID(cgrp)
	c := cgroups.Lookup(&id)
	if c == nil {
		return 0
	}
	atomic.StoreUint64(&c.Weight, uint64(weight))
	syncUp(id) // the cgroup may become active at the same time, and its parent with it
	return 0
}
