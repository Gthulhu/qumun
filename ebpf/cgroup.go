// cgroup v2 cpu.weight, in kernel mode.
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
	Scale    uint64 // 0 if it may not be preempted by weight
	Deadline uint64 // when it started, or was last charged
	StartTs  uint64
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

func cgroupID(cgrp *bpfCoreCgroup) uint64 {
	if cgrp == nil {
		return 0
	}
	return cgrp.Kn.Id
}

// syncContrib brings what c adds to its parent's total in line with whether c is active, and reports whether that made the
// parent active or inactive. Activations and deactivations race without a lock: each swaps in the new contribution and adds
// the difference, so the parent's total always is the sum of its parts, and then looks again whether c is active.
func syncContrib(c, parent *cgroupCtx) bool {
	toggled := false
	for i := 0; i < 2; i++ {
		want := uint64(0)
		if atomic.LoadUint64(&c.Total) != 0 {
			want = c.Weight
		}
		delta := want - atomic.SwapUint64(&c.Contrib, want)
		if delta == 0 {
			break
		}
		total := atomic.AddUint64(&parent.Total, delta)
		if total == 0 || total == delta {
			toggled = true
		}
	}
	return toggled
}

// addWeight adds weight, which may be negative, to the runnable tasks of the cgroup id.
//
//go:noinline
func addWeight(id, weight uint64) {
	atomic.AddUint64(&runnable_weight, weight)
	c := cgroups.Lookup(&id)
	if c == nil {
		return
	}
	total := atomic.AddUint64(&c.Total, weight)
	if total != 0 && total != weight {
		return // c was active and still is
	}
	for depth := 0; depth < maxCgroupDepth; depth++ {
		if c == nil {
			return
		}
		parentID := c.ParentID
		parent := cgroups.Lookup(&parentID)
		if parent == nil || !syncContrib(c, parent) {
			return
		}
		c = parent
	}
}

// taskScale returns the scale of p from its effective weight.
//
//go:noinline
func taskScale(p *bpfCoreTaskStruct, tctx *taskCtx) uint64 {
	if p == nil || tctx == nil {
		return scaleOne
	}
	weight := uint64(p.Scx.Weight)
	if weight == 0 {
		weight = 1
	}
	effective := weight << effectiveShift
	counted := tctx.RunWeight != 0 // ops.select_cpu runs before ops.runnable
	id := tctx.CgroupID
	c := cgroups.Lookup(&id)
	for depth := 0; depth < maxCgroupDepth; depth++ {
		if c == nil || c.ParentID == 0 {
			break
		}
		total := c.Total
		if !counted {
			total += weight
		}
		if total < weight {
			total = weight // its peers are just leaving
		}
		weight, counted = c.Weight, c.Contrib != 0
		effective = div(effective*weight, total)
		parentID := c.ParentID
		c = cgroups.Lookup(&parentID)
	}
	return scaleOf(effective)
}

// scaleOf returns the scale for an effective weight, in 1<<effectiveShift.
func scaleOf(effective uint64) uint64 {
	scale := div(defaultWeight<<(effectiveShift+scaleShift), effective)
	if scale == 0 {
		return 1
	}
	if effective == 0 || scale > maxScale {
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
	return scaleOf(div(rootWeight()*(defaultWeight<<effectiveShift), runnable_weight))
}

// div divides by a number the compiler can't tell is never 0. A division that can panic could not be in a subprogram.
func div(a, b uint64) uint64 {
	if b == 0 {
		return 0
	}
	return a / b
}

// toVruntime converts CPU time to vruntime, and fromVruntime back.
func toVruntime(scale, ns uint64) uint64 { return ns * scale >> scaleShift }

func fromVruntime(scale, vruntime uint64) uint64 {
	if scale == 0 {
		return vruntime
	}
	return div(vruntime<<scaleShift, scale)
}

// maxVruntimeLead returns how far a lighter task's deadline may be ahead of the global vruntime. If heavier tasks keep all
// CPUs busy, each has at most an equal part of all weight per CPU, so the global vruntime advances at least this much in
// maxWeightWaitNs.
func maxVruntimeLead() uint64 {
	return div(maxWeightWaitNs*defaultWeight*nr_online_cpus, rootWeight())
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

// deadlineOf returns the deadline of a task from its state: see taskDeadline.
func deadlineOf(tctx *taskCtx) uint64 {
	awake := tctx.AwakeVtime
	if limit := toVruntime(tctx.Scale, slice_lag); awake > limit {
		awake = limit
	}
	return tctx.Vruntime + awake
}

// publishRun records that p runs on cpu.
func publishRun(cpu int32, p *bpfCoreTaskStruct, tctx *taskCtx, boosted bool) {
	key := uint32(cpu)
	run := cpu_runs.Lookup(&key)
	if run == nil {
		return
	}
	run.Deadline, run.StartTs = deadlineOf(tctx), tctx.StartTs
	if boosted || (isKthread(p) && p.NrCpusAllowed == 1) {
		run.Scale = 0
	} else {
		run.Scale = tctx.Scale
	}
}

// recharge charges p, which keeps running on cpu, and brings its scale and what others see up to date.
func recharge(p *bpfCoreTaskStruct, cpu int32, tctx *taskCtx) {
	charge(tctx, scxBpfNow())
	tctx.Scale = taskScale(p, tctx)
	publishRun(cpu, p, tctx, false)
}

// claimLighter reports whether cpu runs a much lighter task than one with the given scale and deadline, which it may
// preempt, and if so records that it does, so that the next one looks elsewhere.
//
//go:noinline
func claimLighter(cpu uint32, scale, deadline, now uint64) bool {
	run := cpu_runs.Lookup(&cpu)
	if run == nil {
		return false
	}
	running := run.Scale
	if running < heavierFactor*scale {
		return false
	}
	if !timeBefore(deadline, run.Deadline+toVruntime(running, uint64(timeDelta(now, run.StartTs)))) {
		return false
	}
	return atomic.CompareAndSwapUint64(&run.Scale, running, scale)
}

// preemptLighter makes a CPU that runs a much lighter task than p take the next task from the DSQs, where p now is with
// deadline. A task that has used up its share has a late deadline, and preempts nothing.
func preemptLighter(p *bpfCoreTaskStruct, prevCPU int32, deadline uint64, onlyPrev bool) {
	if p == nil {
		return
	}
	tctx := tryLookupTaskCtx(p)
	if tctx == nil {
		return
	}
	now, scale := scxBpfNow(), tctx.Scale
	if claimLighter(uint32(prevCPU), scale, deadline, now) {
		bpfKfuncScxBpfKickCpu(prevCPU, __SCX_KICK_PREEMPT)
		return
	}
	if onlyPrev {
		return
	}
	for i := range bpf.For(1, int32(nr_cpu_ids)) { // from the next CPU on, so that the first are not preferred
		// Computed from i alone: older state in the loop keeps Linux 7.0's verifier from seeing that it converges.
		cpu := uint32(prevCPU) + uint32(i)
		if cpu >= uint32(nr_cpu_ids) {
			cpu -= uint32(nr_cpu_ids)
		}
		if bpfKfuncBpfCpumaskTestCpu(cpu, p.CpusPtr) && claimLighter(cpu, scale, deadline, now) {
			bpfKfuncScxBpfKickCpu(int32(cpu), __SCX_KICK_PREEMPT)
			return
		}
	}
}

// iterScxDsq is struct bpf_iter_scx_dsq.
type iterScxDsq struct {
	_ [6]uint64
}

func bpfKfuncBpfIterScxDsqNew(it *iterScxDsq, dsqID, flags uint64) int32
func bpfKfuncBpfIterScxDsqNext(it *iterScxDsq) *bpfCoreTaskStruct
func bpfKfuncBpfIterScxDsqDestroy(it *iterScxDsq)

// firstOf returns the deadline and scale of the first task of a DSQ, and whether there is one.
func firstOf(dsqID uint64) (deadline, scale uint64, ok bool) {
	var it iterScxDsq
	bpfKfuncBpfIterScxDsqNew(&it, dsqID, 0)
	if p := bpfKfuncBpfIterScxDsqNext(&it); p != nil {
		deadline, scale, ok = p.Scx.DsqVtime, scaleOne, true
		if tctx := task_ctx_stor.TaskStorageGet(unsafe.Pointer(p), nil, 0); tctx != nil {
			scale = tctx.Scale
		}
	}
	bpfKfuncBpfIterScxDsqDestroy(&it)
	return
}

// nextDSQ returns which of the two DSQs that cpu serves has the task with the earliest deadline, and that task's deadline
// and scale.
func nextDSQ(cpu int32) (dsqID, deadline, scale uint64, ok bool) {
	if bpfKfuncScxBpfDsqNrQueued(sharedDSQ) != 0 {
		dsqID = sharedDSQ
		deadline, scale, ok = firstOf(sharedDSQ)
	}
	own := cpuToDSQ(cpu)
	if bpfKfuncScxBpfDsqNrQueued(own) != 0 {
		if d, sc, found := firstOf(own); found && (!ok || !timeBefore(deadline, d)) {
			return own, d, sc, true
		}
	}
	return
}

func bpfKfuncScxBpfDsqMove(it *iterScxDsq, p *bpfCoreTaskStruct, dsqID, enqFlags uint64) bool
func bpfKfuncScxBpfDispatchFromDsq(it *iterScxDsq, p *bpfCoreTaskStruct, dsqID, enqFlags uint64) bool

// serveStarved looks at the last task of a DSQ, and reports whether it has waited for longer than maxWeightWaitNs and may
// run on cpu. With move, which only ops.dispatch may ask for, it moves the task to the CPU's local DSQ first.
//
// This is for a light task that was queued when no heavy one was runnable: its deadline may then be out of reach, as it
// stays what it was while the global vruntime slows down. Later ones are bounded by maxVruntimeLead, and so before it.
func serveStarved(dsqID uint64, cpu int32, move bool) bool {
	const scxDSQIterRev = 1 << 16
	if bpfKfuncScxBpfDsqNrQueued(dsqID) == 0 {
		return false
	}
	var it iterScxDsq
	served := false
	bpfKfuncBpfIterScxDsqNew(&it, dsqID, scxDSQIterRev)
	if p := bpfKfuncBpfIterScxDsqNext(&it); p != nil {
		tctx := task_ctx_stor.TaskStorageGet(unsafe.Pointer(p), nil, 0)
		if tctx != nil && timeDelta(scxBpfNow(), tctx.QueuedAt) > maxWeightWaitNs && !isMigrationDisabled(p) &&
			bpfKfuncBpfCpumaskTestCpu(uint32(cpu), p.CpusPtr) {
			if !move {
				served = true
			} else if bpf.KsymExists(bpfKfuncScxBpfDsqMove) {
				served = bpfKfuncScxBpfDsqMove(&it, p, __SCX_DSQ_LOCAL, 0)
			} else if bpf.KsymExists(bpfKfuncScxBpfDispatchFromDsq) { // before Linux 6.13
				served = bpfKfuncScxBpfDispatchFromDsq(&it, p, __SCX_DSQ_LOCAL, 0)
			}
		}
	}
	bpfKfuncBpfIterScxDsqDestroy(&it)
	return served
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
	if tctx == nil {
		return
	}
	cpu := int32(bpf.GetSmpProcessorID())
	_, deadline, scale, ok := nextDSQ(cpu)
	if !ok || serveStarved(sharedDSQ, cpu, false) {
		return
	}
	recharge(p, cpu, tctx)
	if !timeBefore(deadlineOf(tctx), deadline) && (tctx.TurnNs >= fairSlice(cpu, tctx) || heavierFactor*scale <= tctx.Scale) {
		return
	}
	p.Scx.Slice = taskSlice(cpu, tctx)
}

func goland_quiescent(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	if !kernel_mode {
		return 0
	}
	if tctx := tryLookupTaskCtx(p); tctx != nil && tctx.RunWeight != 0 {
		addWeight(tctx.RunCgroupID, -tctx.RunWeight)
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
	c.Weight = uint64(weight)
	parentID := c.ParentID
	if parent := cgroups.Lookup(&parentID); parent != nil {
		syncContrib(c, parent)
	}
	return 0
}
