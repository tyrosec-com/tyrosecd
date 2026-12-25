// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// tyrosecd eBPF sensors (stage E1/E2): OBSERVERS ONLY - they read and report, never change or block anything.
// No bpf_override_return, no bpf_send_signal, no bpf_probe_write_user, no XDP/TC/LSM.
// Every sensor group has a rate limit and loss counters in the kernel; filters run before any data is copied.
#include "core.h"
#include <bpf/bpf_endian.h>
#include "events.h"

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 19); /* 512 KiB, the loader may change it */
} rb SEC(".maps");

/* [group*4 + 0 ok, 1 ring full, 2 rate limited, 3 filtered], [EXIT_SLOT] ended processes */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, N_GROUPS * 4 + 1); /* + the exit count */
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

struct config {
	__u32 limit[N_GROUPS]; /* events per second and CPU, 0 = group off */
	__u32 self_tgid;       /* the helper: never reported */
	__u32 udp_interval_s;
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} cfg SEC(".maps");

struct bucket {
	__u64 window;
	__u32 n;
	__u32 pad;
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, N_GROUPS);
	__type(key, __u32);
	__type(value, struct bucket);
} rate SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ev_exec);
} scratch SEC(".maps");

struct flow_key {
	__u32 tgid;
	__u16 dport;
	__u8 proto;
	__u8 family;
	__u8 daddr[16];
};
struct flow_val {
	__u64 last_emit;
	__u32 count;
	__u32 pad;
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
} flows SEC(".maps");

static __always_inline void bump(__u32 g, __u32 c)
{
	__u32 k = g * 4 + c;
	__u64 *v = bpf_map_lookup_elem(&counters, &k);
	if (v)
		__sync_fetch_and_add(v, 1); /* atomic: the program can be preempted by another one on the same CPU (review N6) */
}

static __always_inline struct config *getcfg(void)
{
	__u32 z = 0;
	return bpf_map_lookup_elem(&cfg, &z);
}

/* 1 = report, 0 = drop (group off, helper itself, rate limit) */
static __always_inline int allow(__u32 g, struct config *c, __u32 tgid)
{
	if (g >= N_GROUPS)
		return 0;
	__u32 limit = c->limit[g];
	if (!limit)
		return 0;
	if (tgid == c->self_tgid) {
		bump(g, 3);
		return 0;
	}
	struct bucket *b = bpf_map_lookup_elem(&rate, &g);
	if (!b)
		return 0;
	__u64 now = bpf_ktime_get_ns();
	if (now - b->window >= 1000000000ULL) {
		b->window = now;
		b->n = 0;
	}
	if (b->n >= limit) {
		bump(g, 2);
		return 0;
	}
	b->n++;
	return 1;
}

static __always_inline void fill(struct hdr *h, __u32 kind, __u32 size, struct task_struct *t)
{
	struct task_struct *par = BPF_CORE_READ(t, real_parent);
	h->kind = kind;
	h->size = size;
	h->ts_ns = bpf_ktime_get_ns();
	h->tgid = BPF_CORE_READ(t, tgid);
	h->ppid = BPF_CORE_READ(par, tgid);
	h->pcomm[0] = 0;
	bpf_probe_read_kernel_str(h->pcomm, sizeof(h->pcomm), &par->comm);
	h->uid = (__u32)bpf_get_current_uid_gid();
	h->flags = 0;
	h->cgroup = bpf_get_current_cgroup_id();
	bpf_get_current_comm(&h->comm, sizeof(h->comm));
}

/* the wake-up is left to the reader's timer: one wake-up per event costs ~50x more CPU (spike S-E1.1) */
static __always_inline void submit(void *e, __u32 g)
{
	bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
	bump(g, 0);
}

// ---------------------------------------------------------------- E2.1 exec / exit

SEC("tp_btf/sched_process_exec")
int BPF_PROG(ty_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	struct config *c = getcfg();
	if (!c)
		return 0;
	__u32 tgid = BPF_CORE_READ(p, tgid);
	if (!allow(G_EXEC, c, tgid))
		return 0;
	__u32 z = 0;
	struct ev_exec *e = bpf_map_lookup_elem(&scratch, &z);
	if (!e)
		return 0;
	fill(&e->h, EV_EXEC, 0, p);
	__builtin_memset(e->file, 0, sizeof(e->file));
	bpf_probe_read_kernel_str(e->file, sizeof(e->file), BPF_CORE_READ(bprm, filename));
	unsigned long a0 = BPF_CORE_READ(p, mm, arg_start);
	unsigned long a1 = BPF_CORE_READ(p, mm, arg_end);
	unsigned long n = a1 > a0 ? a1 - a0 : 0;
	e->argv_len = 0;
	e->pad = 0;
	if (n > ARGV_MAX) {
		/* KNOWN LIMIT (review L4a): only the first 1023 bytes of argv are reported (F_ARGV_TRUNC says so). Whoever starts a
		 * program can put padding arguments in front, so a rule must never rely on a late argument being present; the file
		 * name and comm are always complete. */
		n = ARGV_MAX;
		e->h.flags |= F_ARGV_TRUNC;
	}
	n &= 0x3ff;
	if (n > 0 && bpf_probe_read_user(e->argv, n, (void *)a0) == 0)
		e->argv_len = (__u32)n;
	__u32 size = EXEC_FIXED + (e->argv_len & 0x3ff);
	e->h.size = size;
	if (bpf_ringbuf_output(&rb, e, size, BPF_RB_NO_WAKEUP) != 0) {
		bump(G_EXEC, 1);
		return 0;
	}
	bump(G_EXEC, 0);
	return 0;
}

/* Process ends are only COUNTED in the kernel (slot EXIT_SLOT), no event: the agent never used more than the number, and
 * an event per exit let an unprivileged fork storm fill the ring (exec events pushed out) and the helper's CPU budget
 * (review M3). The count is one per-CPU increment, no ring buffer, no rate limit needed. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(ty_exit, struct task_struct *p)
{
	/* only the end of a process, not of its threads */
	if (BPF_CORE_READ(p, pid) != BPF_CORE_READ(p, tgid))
		return 0;
	struct config *c = getcfg();
	if (!c || !c->limit[G_EXEC])
		return 0;
	__u32 k = EXIT_SLOT;
	__u64 *v = bpf_map_lookup_elem(&counters, &k);
	if (v)
		__sync_fetch_and_add(v, 1); /* atomic: the program can be preempted by another one on the same CPU (review N6) */
	return 0;
}

// ---------------------------------------------------------------- flow helpers (TCP and UDP)

/* report a flow when it is new, then at most every `interval_ns`; the count is the number of calls since */
static __always_inline int flow_gate(struct flow_key *k, __u64 interval_ns, __u32 *count)
{
	__u64 now = bpf_ktime_get_ns();
	struct flow_val *v = bpf_map_lookup_elem(&flows, k);
	if (!v) {
		struct flow_val nv = { .last_emit = now, .count = 0 };
		bpf_map_update_elem(&flows, k, &nv, BPF_ANY);
		*count = 1;
		return 1;
	}
	v->count++;
	if (now - v->last_emit < interval_ns)
		return 0;
	*count = v->count;
	v->count = 0;
	v->last_emit = now;
	return 1;
}

static __always_inline void put_addr6(__u8 *dst, const struct in6_addr *a)
{
	bpf_probe_read_kernel(dst, 16, a);
}

static __always_inline void emit_flow(__u32 kind, __u32 g, __u8 dir, __u8 proto, struct sock *sk,
				      struct flow_key *k, __u16 dport, __u32 count, struct task_struct *t)
{
	struct ev_net *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bump(g, 1);
		return;
	}
	struct sock_common *sc = &sk->__sk_common;
	fill(&e->h, kind, sizeof(*e), t);
	e->dir = dir;
	e->proto = proto;
	e->family = k->family;
	e->pad = 0;
	e->sport = BPF_CORE_READ(sc, skc_num); /* host order */
	e->dport = dport;
	e->count = count;
	e->pad2 = 0;
	__builtin_memset(e->saddr, 0, 16);
	if (k->family == 2)
		*(__u32 *)e->saddr = BPF_CORE_READ(sc, skc_rcv_saddr);
	else
		put_addr6(e->saddr, &sc->skc_v6_rcv_saddr);
	__builtin_memcpy(e->daddr, k->daddr, 16);
	submit(e, g);
}

// ---------------------------------------------------------------- E2.2 TCP (connect attempt, accept)

static __always_inline void tcp_event(struct config *c, __u8 dir, struct sock *sk, struct task_struct *t)
{
	struct sock_common *sc = &sk->__sk_common;
	__u8 fam = (__u8)BPF_CORE_READ(sc, skc_family);
	if (fam != 2 && fam != 10)
		return;
	__u32 tgid = BPF_CORE_READ(t, tgid);
	struct flow_key k;
	__builtin_memset(&k, 0, sizeof(k));
	k.tgid = tgid;
	k.proto = 6;
	k.family = fam;
	__u16 peer_port = BPF_CORE_READ(sc, skc_dport);
	k.dport = peer_port;
	if (dir == NET_ACCEPT) {
		/* the peer of an accepted socket is a client with a random port: aggregate by the local service port */
		k.proto = 7;
		k.dport = BPF_CORE_READ(sc, skc_num);
	}
	if (fam == 2)
		*(__u32 *)k.daddr = BPF_CORE_READ(sc, skc_daddr);
	else
		put_addr6(k.daddr, &sc->skc_v6_daddr);
	__u32 count = 0;
	if (!flow_gate(&k, 10ULL * 1000000000ULL, &count))
		return;
	if (!allow(G_NET, c, tgid))
		return;
	emit_flow(EV_NET, G_NET, dir, 6, sk, &k, peer_port, count, t);
}

/* CLOSE -> SYN_SENT happens inside connect(2) in the context of the calling process, so the PID is right
 * (ESTABLISHED of a non-blocking connect is reached in the soft interrupt, where `current` is any process) */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(ty_state, struct sock *sk, int oldstate, int newstate)
{
	if (oldstate != 7 /* TCP_CLOSE */ || newstate != 2 /* TCP_SYN_SENT */)
		return 0;
	struct config *c = getcfg();
	if (!c || !c->limit[G_NET])
		return 0;
	tcp_event(c, NET_CONNECT, sk, (struct task_struct *)bpf_get_current_task());
	return 0;
}

/* accept: the caller of accept(2) gets the new connection */
SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(ty_accept, struct sock *sk)
{
	if (!sk)
		return 0;
	struct config *c = getcfg();
	if (!c || !c->limit[G_NET])
		return 0;
	tcp_event(c, NET_ACCEPT, sk, (struct task_struct *)bpf_get_current_task());
	return 0;
}

// ---------------------------------------------------------------- E2.3 UDP send (aggregated, no payload)

struct sockaddr_in_k {
	__u16 family;
	__u16 port;
	__u32 addr;
};
struct sockaddr_in6_k {
	__u16 family;
	__u16 port;
	__u32 flow;
	__u8 addr[16];
};

static __always_inline void udp_event(struct sock *sk, struct msghdr *msg, __u8 fam)
{
	struct config *c = getcfg();
	if (!c || !c->limit[G_UDP])
		return;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 tgid = BPF_CORE_READ(t, tgid);
	struct flow_key k;
	__builtin_memset(&k, 0, sizeof(k));
	k.tgid = tgid;
	k.proto = 17;
	k.family = fam;
	void *name = BPF_CORE_READ(msg, msg_name);
	struct sock_common *sc = &sk->__sk_common;
	if (name) {
		if (fam == 2) {
			struct sockaddr_in_k sa;
			if (bpf_probe_read_kernel(&sa, sizeof(sa), name))
				return;
			k.dport = sa.port;
			*(__u32 *)k.daddr = sa.addr;
		} else {
			struct sockaddr_in6_k sa;
			if (bpf_probe_read_kernel(&sa, sizeof(sa), name))
				return;
			k.dport = sa.port;
			__builtin_memcpy(k.daddr, sa.addr, 16);
		}
	} else {
		k.dport = BPF_CORE_READ(sc, skc_dport);
		if (fam == 2)
			*(__u32 *)k.daddr = BPF_CORE_READ(sc, skc_daddr);
		else
			put_addr6(k.daddr, &sc->skc_v6_daddr);
	}
	/* DNS, NTP and mDNS are not reported (kernel side allow list, only counted) */
	__u16 dp = bpf_ntohs(k.dport);
	if (dp == 53 || dp == 123 || dp == 5353) {
		bump(G_UDP, 3);
		return;
	}
	__u32 count = 0;
	__u64 iv = (__u64)(c->udp_interval_s ? c->udp_interval_s : 10) * 1000000000ULL;
	if (!flow_gate(&k, iv, &count))
		return;
	if (!allow(G_UDP, c, tgid))
		return;
	emit_flow(EV_UDP, G_UDP, NET_CONNECT, 17, sk, &k, k.dport, count, t);
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(ty_udp4, struct sock *sk, struct msghdr *msg)
{
	udp_event(sk, msg, 2);
	return 0;
}

SEC("kprobe/udpv6_sendmsg")
int BPF_KPROBE(ty_udp6, struct sock *sk, struct msghdr *msg)
{
	udp_event(sk, msg, 10);
	return 0;
}

// ---------------------------------------------------------------- E2.4 / E2.5 kernel modules, bpf(2), memfd

/* KNOWN LIMIT (review L4b): these tracepoints do not fire for 32-bit (compat) system calls - ftrace gives such calls the
 * number -1 - so a 32-bit program on a 64-bit kernel can call init_module/bpf/memfd_create unseen. The same holds for any
 * syscall tracepoint based sensor. Closing it needs kprobes on the x64/ia32 entry points (a later step, only after
 * measurements show 32-bit programs in the fleet). */

static __always_inline void sys_event(__u32 kind, struct sys_enter_ctx *ctx, __u32 cmd, const char *name_user)
{
	struct config *c = getcfg();
	if (!c || !c->limit[G_INTEG])
		return;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 tgid = BPF_CORE_READ(t, tgid);
	if (!allow(G_INTEG, c, tgid))
		return;
	struct ev_sys *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bump(G_INTEG, 1);
		return;
	}
	fill(&e->h, kind, sizeof(*e), t);
	e->arg0 = ctx->args[0];
	e->arg1 = ctx->args[1];
	e->cmd = cmd;
	e->pad = 0;
	e->name[0] = 0;
	if (name_user)
		bpf_probe_read_user_str(e->name, sizeof(e->name), name_user);
	submit(e, G_INTEG);
}

SEC("tracepoint/syscalls/sys_enter_init_module")
int ty_initmod(struct sys_enter_ctx *ctx)
{
	sys_event(EV_MODULE, ctx, 0, 0); /* init_module(image, len, params): the image is not read */
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int ty_finitmod(struct sys_enter_ctx *ctx)
{
	sys_event(EV_MODULE, ctx, 1, 0); /* finit_module(fd, params, flags): the helper resolves the fd */
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_delete_module")
int ty_delmod(struct sys_enter_ctx *ctx)
{
	sys_event(EV_MODULE, ctx, 2, (const char *)ctx->args[0]);
	return 0;
}

/* only creation/attach commands: MAP_CREATE 0, PROG_LOAD 5, PROG_ATTACH 8, RAW_TRACEPOINT_OPEN 17, BTF_LOAD 18, LINK_CREATE 28 */
SEC("tracepoint/syscalls/sys_enter_bpf")
int ty_bpf(struct sys_enter_ctx *ctx)
{
	__u32 cmd = (__u32)ctx->args[0];
	if (cmd != 0 && cmd != 5 && cmd != 8 && cmd != 17 && cmd != 18 && cmd != 28)
		return 0;
	sys_event(EV_BPF, ctx, cmd, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int ty_memfd(struct sys_enter_ctx *ctx)
{
	sys_event(EV_MEMFD, ctx, 0, (const char *)ctx->args[0]);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
