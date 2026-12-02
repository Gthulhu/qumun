// SPDX-License-Identifier: GPL-2.0
//
// Refers to each kfunc the scheduler calls, as sched-ext/scx's headers declare them, so that clang emits their
// prototypes, and the kernel types they use, in the object's BTF. tools/kernelbtf turns that into sched_ext.btf, the
// stand-in for a sched_ext kernel's BTF that tinybpf copies the scheduler's kfunc prototypes from. See
// scripts/gen_sched_ext_btf.sh.
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define REF(f) asm volatile("" ::"r"(f));

SEC("syscall")
int kfuncs(void *ctx)
{
	REF(scx_bpf_create_dsq) REF(scx_bpf_dsq_nr_queued) REF(scx_bpf_kick_cpu) REF(scx_bpf_pick_idle_cpu)
	REF(scx_bpf_test_and_clear_cpu_idle) REF(scx_bpf_get_idle_smtmask) REF(scx_bpf_get_online_cpumask)
	REF(scx_bpf_put_cpumask) REF(scx_bpf_select_cpu_dfl) REF(scx_bpf_task_cpu) REF(scx_bpf_task_running)
	REF(scx_bpf_dispatch_nr_slots) REF(scx_bpf_dispatch_cancel) REF(scx_bpf_nr_cpu_ids) REF(scx_bpf_error_bstr)
	REF(scx_bpf_now) REF(bpf_task_from_pid) REF(bpf_task_release) REF(bpf_rcu_read_lock) REF(bpf_rcu_read_unlock)
	REF(bpf_cpumask_create) REF(bpf_cpumask_release) REF(bpf_cpumask_set_cpu) REF(bpf_cpumask_test_cpu)
	REF(bpf_cpumask_first) REF(bpf_iter_num_new) REF(bpf_iter_num_next) REF(bpf_iter_num_destroy)
	/* The kernel's names of the versions compat.bpf.h declares with flavors. */
	REF(scx_bpf_dsq_insert___v2___compat) REF(scx_bpf_dsq_insert___v1) REF(__scx_bpf_dsq_insert_vtime)
	REF(scx_bpf_dsq_insert_vtime___compat) REF(scx_bpf_dsq_move_to_local___v2)
	REF(scx_bpf_dsq_move_to_local___v1) REF(__scx_bpf_select_cpu_and) REF(scx_bpf_select_cpu_and___compat)
	/* The pre-6.13 names, which compat.bpf.h falls back to and declares with flavors. */
	REF(scx_bpf_dispatch___compat) REF(scx_bpf_dispatch_vtime___compat) REF(scx_bpf_consume___old)
	return 0;
}
