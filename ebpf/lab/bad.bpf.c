// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// LAB ONLY: an object the verifier must reject (map value used without a NULL check). It has the maps the helper needs
// (cfg, rb, counters) so that the failure is the verifier's and not a missing map. Loaded only by a `lab` build.
#include "core.h"
#include "events.h"

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 19); } rb SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 16); __type(key, __u32); __type(value, __u64); } counters SEC(".maps");
struct config { __u32 limit[N_GROUPS]; __u32 self_tgid; __u32 udp_interval_s; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct config); } cfg SEC(".maps");
/* HASH: on an ARRAY with a constant key newer verifiers prove non-NULL themselves */
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } m SEC(".maps");

SEC("tp_btf/sched_process_exec")
int BPF_PROG(ty_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	__u32 k = 0;
	__u64 *v = bpf_map_lookup_elem(&m, &k);
	*v = 1; /* no NULL check: rejected */
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(ty_exit, struct task_struct *p)
{
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
