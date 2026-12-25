// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// tyrosec TLS observer (stage T1): uprobes on SSL_read/SSL_write(+_ex), SSL_set_fd, SSL_free.
// Observer only: reads user memory, never writes it, never changes a return value. All names are tyrosec_*.
//   write: entry (the buffer is readable at once); only the first bytes of a call are copied (status line, HTTP/2 settings)
//   read : uprobe remembers the buffer, uretprobe reads the delivered bytes (a read without uretprobe loses
//          most calls, spike S-T1.1)
//   fd   : SSL_set_fd(ssl, fd) is the mandatory way to connect an SSL object with its socket (the syscall way
//          misses on arm64); the optional sys_enter tracepoint is only attached for programs that never call
//          SSL_set_fd (Apache mod_ssl uses its own BIO)
// Plain data only: the helper redacts, parses and judges in user space.
//
// Review fixes (19.12.2026):
//   H2  who may be observed: comm AND process identity (pid list from the agent's scan, or a child of such a process with
//       a web server user id); a local user who names a process "nginx" delivers nothing and cannot flood the helper
//   M1  no per-CPU scratch any more: every event is built in place in a ring buffer reservation (size classes), so a
//       preempted probe can never see another task's data
//   M2  no bpf_get_current_task_btf (5.11): plain bpf_get_current_task() with CO-RE reads, works from 5.8 (ring buffer)
//   M4  the write side copies at most WRITE_COPY bytes of a call
//   M6  fd map key is {tgid, ssl} (no collision); the file behind the fd must really be a socket
//   M8  token bucket in the kernel: a flood is shed here (counted), the helper is not stopped by it
#include "core.h"

#if defined(__TARGET_ARCH_arm64)
#define NR_READ 63
#define NR_WRITE 64
#define NR_SENDTO 206
#define NR_RECVFROM 207
#else
#define NR_READ 0
#define NR_WRITE 1
#define NR_SENDTO 44
#define NR_RECVFROM 45
#endif
#define CAP 4096
#define DIR_WRITE 1
#define DIR_READ 2
#define MAXCHUNKS 16 /* 16 x 4095 B = about 64 KiB per call, the rest is only counted (full_len) */
#define WRITE_COPY 255 /* of a write call only the first bytes are copied (response status line, HTTP/2 SETTINGS) */

struct ev_hdr {
	__u64 ts_ns;
	__u64 ssl;
	__u32 pid;
	__u32 tid;
	__s32 fd;
	__u32 len;      /* copied bytes in this piece */
	__u32 full_len; /* bytes of the whole call */
	__u8 dir;
	__u8 pad[3];
	__u32 off;      /* offset of this piece inside the call */
	__u32 seq;      /* per SSL object, counts calls (0 = unknown); a jump means lost events */
	__u8 daddr[16]; /* peer (IPv4: first 4 bytes) */
	__u16 dport;    /* host byte order */
	__u16 family;   /* AF_INET=2, AF_INET6=10, 0=unknown */
	__u32 pad3;
};
/* ring buffer records come in three sizes; the reader takes `len` bytes after the header and ignores the rest */
struct ev256 { struct ev_hdr h; char data[256]; };
struct ev1k { struct ev_hdr h; char data[1024]; };
struct ev4k { struct ev_hdr h; char data[CAP]; };
struct tyr_skey { __u32 tgid; __u32 pad; __u64 ssl; };
struct fdinfo { __s32 fd; __u16 family; __u16 dport; __u8 daddr[16]; __u32 seq; __u32 pad; };
struct inflight { __u64 ssl; __u64 buf; __u64 num; __u64 outp; };
struct tyr_bucket { __u64 last_ns; __u64 tokens; };

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 2 << 20); } tyrosec_rb SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 16); __type(key, __u32); __type(value, __u64); } tyrosec_cnt SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 8192); __type(key, __u64); __type(value, struct inflight); } tyrosec_cur SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 32768); __type(key, struct tyr_skey); __type(value, struct fdinfo); } tyrosec_fdmap SEC(".maps");
/* identity of the processes that may be observed: filled by the agent's scan (pids of web servers that run from
 * root-owned paths below a root master, their user ids); children of such a process join by themselves */
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, __u8); } tyrosec_pids SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 16); __type(key, __u32); __type(value, __u8); } tyrosec_uids SEC(".maps");
/* cgroup ids of the trusted web servers (from the scan): a foreign pid namespace is accepted only inside one of them */struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 64); __type(key, __u64); __type(value, __u8); } tyrosec_cgrps SEC(".maps");
/* kernel-global tgids of accepted workers and their parents (filled by the program itself, see ident_ok) */
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, __u8); } tyrosec_gpids SEC(".maps");
/* [0] = throttle level set by the helper (the allowed rate is halved per level) */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } tyrosec_cfg SEC(".maps");
/* one bucket for the whole host (not per CPU: the load of a web server is rarely spread evenly over the CPUs). Updated without
 * atomics: a lost update only makes the limit a little fuzzy, it can never cause an unsafe access. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct tyr_bucket); } tyrosec_rate SEC(".maps");
/* reserve for calls that start a request, and one small bucket per connection (fairness) */struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct tyr_bucket); } tyrosec_rate_head SEC(".maps");struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384); __type(key, struct tyr_skey); __type(value, struct tyr_bucket); } tyrosec_rate_conn SEC(".maps");

enum { C_CALLS, C_EVENTS, C_DROP, C_BYTES, C_FD_HIT, C_FD_MISS, C_SKIPPED, C_FILTERED, C_RATE_DROP, C_ID_REJECT, C_NOT_SOCKET, C_PID_ADDED, C_CONN_DROP, C_HEAD_RESERVE,
       C_APR_OK, C_APR_BAD /* Apache (see tyrosec_ssl_set_ex_data); 14/15, not to be confused with 8/9 (rate_drop/id_reject) */ };
static __always_inline void bump(__u32 k, __u64 d)
{
	__u64 *v = bpf_map_lookup_elem(&tyrosec_cnt, &k);
	if (v) *v += d;
}

const volatile __u32 min_len = 0;          /* calls smaller than this are ignored (cheap filter) */
const volatile __u64 want_comm[8][2] = {}; /* only processes with one of these names (zero padded, 16 bytes as 2 words; none listed = nothing is observed) */
const volatile __u32 enabled = 1;
const volatile __u64 pidns_dev = 0;        /* the agent's pid namespace (device and inode of /proc/self/ns/pid) */
const volatile __u64 pidns_ino = 0;
const volatile __u32 pid_strict = 0;       /* the agent runs in the root pid namespace */
const volatile __u32 conn_client_addr_off = 32; /* offset of conn_rec->client_addr (see tyrosec_ssl_set_ex_data); lab switch TYROSD_TLS_CONN_OFF */
const volatile __u32 rate_total = 0;       /* calls per second on the whole host that are passed on (0 = no limit) */

static __always_inline int comm_ok(void)
{
	__u64 c[2] = {0, 0};
	bpf_get_current_comm(c, sizeof(c)); /* the kernel pads the name with zeros */
#pragma unroll
	for (int i = 0; i < 8; i++)
		if ((want_comm[i][0] || want_comm[i][1]) && c[0] == want_comm[i][0] && c[1] == want_comm[i][1]) return 1;
	return 0;
}

/* Who is a web server the agent identified.
 * Agent in the ROOT pid namespace (`pid_strict`, a normal server or a container with the host's pid namespace): its pid
 * numbers are the kernel's. A process is accepted when its tgid is in the scan's list, or it already was accepted (learned
 * in `tyrosec_gpids`), or it runs as one of the web server users and was forked by an accepted master (a worker started by
 * a reload joins at once).
 * Agent in a NESTED pid namespace (WSL2, a container without the host's namespace): its numbers are not the kernel's and
 * the kernel cannot translate them for tasks in a deeper namespace. Then: a task in the agent's own namespace must be in the
 * list (translated with bpf_get_ns_current_pid_tgid), any other must at least run as one of the web server users. */
static __always_inline int ident_ok(void)
{
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	if (!pid_strict) {
		struct bpf_pidns_info ns = {};
		if (pidns_ino && bpf_get_ns_current_pid_tgid(pidns_dev, pidns_ino, &ns, sizeof(ns)) == 0)
			/* a task of the agent's own namespace: on the list AND running as one of the web server users (the number may have been
			 * handed to another process since the scan) */
			return bpf_map_lookup_elem(&tyrosec_pids, &ns.tgid) != 0 && bpf_map_lookup_elem(&tyrosec_uids, &uid) != 0;
		/* a task in another pid namespace (a container): its numbers cannot be translated. It is accepted only as a web server user
		 * AND inside the cgroup of a process the scan found trusted; a process "nginx" of another container or of a user is not */
		if (!bpf_map_lookup_elem(&tyrosec_uids, &uid)) return 0;
		__u64 cg = bpf_get_current_cgroup_id();
		return cg && bpf_map_lookup_elem(&tyrosec_cgrps, &cg) != 0;
	}
	__u32 gt = bpf_get_current_pid_tgid() >> 32;
	__u8 one = 1;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 pg = BPF_CORE_READ(t, real_parent, tgid);
	if (bpf_map_lookup_elem(&tyrosec_pids, &gt)) {
		/* the list is replaced every few seconds and a pid can come back: the user id must be a web server user as well */
		if (!bpf_map_lookup_elem(&tyrosec_uids, &uid)) return 0;
		bpf_map_update_elem(&tyrosec_gpids, &gt, &one, BPF_ANY);
		/* the parent joins only when it is itself a listed server process (the master of a worker): the parent of the master is init */
		if (pg && bpf_map_lookup_elem(&tyrosec_pids, &pg)) bpf_map_update_elem(&tyrosec_gpids, &pg, &one, BPF_ANY);
		return 1;
	}
	if (!bpf_map_lookup_elem(&tyrosec_uids, &uid)) return 0;
	if (bpf_map_lookup_elem(&tyrosec_gpids, &gt)) return 1; /* a worker seen before */
	if (!pg || !bpf_map_lookup_elem(&tyrosec_gpids, &pg)) return 0;
	bpf_map_update_elem(&tyrosec_gpids, &gt, &one, BPF_ANY); /* a worker forked by the trusted master */
	bump(C_PID_ADDED, 1);
	return 1;
}

static __always_inline int want(void)
{
	if (!enabled) return 0;
	if (!comm_ok()) { bump(C_FILTERED, 1); return 0; }
	if (!ident_ok()) { bump(C_ID_REJECT, 1); return 0; }
	return 1;
}

/* token buckets. A bucket refills `rate` tokens per second up to `burst`; a call needs `need` tokens and takes one. */
static __always_inline int take(struct tyr_bucket *b, __u64 rate, __u64 burst, __u64 need, __u64 now)
{
	if (b->last_ns == 0) { b->last_ns = now; b->tokens = burst; }
	/* another CPU may have stored a later time than the one just read: no time has passed then (it must not refill) */
	__u64 add = now > b->last_ns ? (now - b->last_ns) / 1000 * rate / 1000000 : 0; /* tokens earned since the last refill (microseconds x rate) */
	if (add) {
		b->tokens += add;
		if (b->tokens > burst) b->tokens = burst;
		b->last_ns = now;
	}
	if (b->tokens < need) return 0;
	b->tokens -= 1;
	return 1;
}

/* does the call start a request (or the HTTP/2 preface)? Four bytes are looked at, nothing else is read. */
#define W4(a, b, c, d) ((__u32)(a) | ((__u32)(b) << 8) | ((__u32)(c) << 16) | ((__u32)(d) << 24))
static __always_inline int looks_like_head(__u64 buf)
{
	__u32 w = 0;
	if (bpf_probe_read_user(&w, sizeof(w), (void *)buf) != 0) return 0;
	return w == W4('G','E','T',' ') || w == W4('P','O','S','T') || w == W4('H','E','A','D') || w == W4('P','U','T',' ') ||
	       w == W4('D','E','L','E') || w == W4('O','P','T','I') || w == W4('P','A','T','C') || w == W4('P','R','I',' ') ||
	       w == W4('C','O','N','N') || w == W4('T','R','A','C');
}

/* Admission of a call (F4: a flood must not blind the sensor to the few requests that matter).
 *   1. fairness: every connection has its own small bucket (1/32 of the host rate), so one busy connection cannot use up what
 *      the others need; a call shed here costs the host bucket nothing
 *   2. the host bucket (`rate_total` calls/s, halved per throttle level): reads that start a request may take its last token,
 *      other reads only while it is more than 1/8 full, writes (response status line only) while it is more than half full
 *   3. requests that start a request may also use a reserve bucket (a quarter of the rate) when the host bucket is empty
 * Updated without atomics: a lost update only makes the limits a little fuzzy, it can never cause an unsafe access. */
static __always_inline int rate_ok(__u8 dir, int head, struct tyr_skey *key)
{
	if (!rate_total) return 1;
	__u32 z = 0;
	struct tyr_bucket *b = bpf_map_lookup_elem(&tyrosec_rate, &z);
	if (!b) return 1;
	__u32 *lv = bpf_map_lookup_elem(&tyrosec_cfg, &z);
	__u32 shift = lv ? *lv : 0;
	if (shift > 6) shift = 6;
	__u64 rate = rate_total >> shift;
	if (rate < 8) rate = 8;
	__u64 now = bpf_ktime_get_ns();
	__u64 crate = rate / 32;
	if (crate < 8) crate = 8;
	struct tyr_bucket *cb = bpf_map_lookup_elem(&tyrosec_rate_conn, key);
	if (!cb) {
		struct tyr_bucket nb = {};
		bpf_map_update_elem(&tyrosec_rate_conn, key, &nb, BPF_NOEXIST);
		cb = bpf_map_lookup_elem(&tyrosec_rate_conn, key);
	}
	if (cb && !take(cb, crate, crate / 2 + 16, 1, now)) { bump(C_CONN_DROP, 1); return 0; }
	__u64 burst = rate / 4 + 8;
	__u64 need = dir == DIR_WRITE ? burst / 2 : (head ? 1 : 1 + burst / 8);
	if (take(b, rate, burst, need, now)) return 1;
	if (head) {
		struct tyr_bucket *hb = bpf_map_lookup_elem(&tyrosec_rate_head, &z);
		__u64 hrate = rate / 4;
		if (hrate < 8) hrate = 8;
		if (hb && take(hb, hrate, hrate / 4 + 8, 1, now)) { bump(C_HEAD_RESERVE, 1); return 1; }
	}
	bump(C_RATE_DROP, 1);
	return 0;
}

static __always_inline void fill_hdr(struct ev_hdr *h, __u64 ts, __u64 ssl, __u64 id, __u8 dir, __u32 off, __u32 seq, __u64 num, struct fdinfo *fd)
{
	h->ts_ns = ts;
	h->ssl = ssl;
	h->pid = id >> 32;
	h->tid = (__u32)id;
	h->dir = dir;
	h->pad[0] = h->pad[1] = h->pad[2] = 0;
	h->off = off;
	h->seq = seq;
	h->len = 0;
	h->fd = fd ? fd->fd : -1;
	h->family = fd ? fd->family : 0;
	h->dport = fd ? fd->dport : 0;
	h->pad3 = 0;
	if (fd) __builtin_memcpy(h->daddr, fd->daddr, 16); else __builtin_memset(h->daddr, 0, 16);
	h->full_len = num > 0xffffffff ? 0xffffffff : (__u32)num;
}

/* one piece of a call into the ring buffer, built in place (no shared scratch: safe when a probe is preempted) */
static __noinline int put256(struct ev_hdr *h, __u64 src, __u32 n)
{
	struct ev256 *e = bpf_ringbuf_reserve(&tyrosec_rb, sizeof(*e), 0);
	if (!e) return -1;
	n &= 0xff;
	__builtin_memcpy(&e->h, h, sizeof(*h));
	if (bpf_probe_read_user(e->data, n, (void *)src) != 0) { bpf_ringbuf_discard(e, 0); return -2; }
	e->h.len = n;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
static __noinline int put1k(struct ev_hdr *h, __u64 src, __u32 n)
{
	struct ev1k *e = bpf_ringbuf_reserve(&tyrosec_rb, sizeof(*e), 0);
	if (!e) return -1;
	n &= 0x3ff;
	__builtin_memcpy(&e->h, h, sizeof(*h));
	if (bpf_probe_read_user(e->data, n, (void *)src) != 0) { bpf_ringbuf_discard(e, 0); return -2; }
	e->h.len = n;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
static __noinline int put4k(struct ev_hdr *h, __u64 src, __u32 n)
{
	struct ev4k *e = bpf_ringbuf_reserve(&tyrosec_rb, sizeof(*e), 0);
	if (!e) return -1;
	n &= 0xfff;
	__builtin_memcpy(&e->h, h, sizeof(*h));
	if (bpf_probe_read_user(e->data, n, (void *)src) != 0) { bpf_ringbuf_discard(e, 0); return -2; }
	e->h.len = n;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline __u64 skey_tgid(__u64 id) { return id >> 32; }

static __always_inline int emit(__u64 ssl, __u64 buf, __u64 num, __u8 dir, __u64 id)
{
	bump(C_CALLS, 1);
	if (num < min_len) { bump(C_SKIPPED, 1); return 0; }
	__u64 cap = dir == DIR_WRITE ? WRITE_COPY : (__u64)MAXCHUNKS * (CAP - 1);
	__u64 total_n = num > cap ? cap : num;
	struct tyr_skey key = { .tgid = (__u32)skey_tgid(id), .pad = 0, .ssl = ssl };
	struct fdinfo *fd = bpf_map_lookup_elem(&tyrosec_fdmap, &key);
	bump(fd ? C_FD_HIT : C_FD_MISS, 1);
	__u32 seq = 0;
	if (fd) { fd->seq += 1; seq = fd->seq; } /* one thread at a time works on an SSL object; counted before the rate check so a shed call shows as a gap */
	if (!rate_ok(dir, dir == DIR_READ && rate_total && looks_like_head(buf), &key)) return 0;
	__u64 now = bpf_ktime_get_ns();
	struct ev_hdr h;
#pragma unroll
	for (int c = 0; c < MAXCHUNKS; c++) {
		__u64 off = (__u64)c * (CAP - 1);
		if (off >= total_n) break;
		__u64 rem = total_n - off;
		__u32 n = rem > (CAP - 1) ? (CAP - 1) : (__u32)rem;
		fill_hdr(&h, now, ssl, id, dir, (__u32)off, seq, num, fd);
		int r;
		if (n < 256) r = put256(&h, buf + off, n);
		else if (n < 1024) r = put1k(&h, buf + off, n);
		else r = put4k(&h, buf + off, n);
		if (r == -2) return 0; /* the page was not readable: nothing more from this call */
		if (r != 0) { bump(C_DROP, 1); return 0; }
		bump(C_EVENTS, 1);
		bump(C_BYTES, n);
	}
	return 0;
}

SEC("uprobe/SSL_write")
int BPF_KPROBE(tyrosec_ssl_write, void *ssl, const void *buf, int num)
{
	if (!want()) return 0;
	__u64 id = bpf_get_current_pid_tgid();
	struct inflight f = { .ssl = (__u64)ssl, .buf = (__u64)buf, .num = num };
	bpf_map_update_elem(&tyrosec_cur, &id, &f, BPF_ANY);
	if (num > 0) emit((__u64)ssl, (__u64)buf, num, DIR_WRITE, id);
	return 0;
}
SEC("uprobe/SSL_write_ex")
int BPF_KPROBE(tyrosec_ssl_write_ex, void *ssl, const void *buf, __u64 num)
{
	if (!want()) return 0;
	__u64 id = bpf_get_current_pid_tgid();
	struct inflight f = { .ssl = (__u64)ssl, .buf = (__u64)buf, .num = num };
	bpf_map_update_elem(&tyrosec_cur, &id, &f, BPF_ANY);
	if (num > 0) emit((__u64)ssl, (__u64)buf, num, DIR_WRITE, id);
	return 0;
}
SEC("uretprobe/SSL_write")
int BPF_KRETPROBE(tyrosec_ssl_write_ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&tyrosec_cur, &id);
	return 0;
}

SEC("uprobe/SSL_read")
int BPF_KPROBE(tyrosec_ssl_read, void *ssl, void *buf, int num)
{
	if (!want()) return 0;
	__u64 id = bpf_get_current_pid_tgid();
	struct inflight f = { .ssl = (__u64)ssl, .buf = (__u64)buf, .num = num };
	bpf_map_update_elem(&tyrosec_cur, &id, &f, BPF_ANY);
	return 0;
}
SEC("uretprobe/SSL_read")
int BPF_KRETPROBE(tyrosec_ssl_read_ret, int ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct inflight *f = bpf_map_lookup_elem(&tyrosec_cur, &id); /* only entries of identified processes exist */
	if (!f) return 0;
	struct inflight q = *f;
	bpf_map_delete_elem(&tyrosec_cur, &id);
	if (ret > 0) emit(q.ssl, q.buf, ret, DIR_READ, id);
	return 0;
}
SEC("uprobe/SSL_read_ex")
int BPF_KPROBE(tyrosec_ssl_read_ex, void *ssl, void *buf, __u64 num, __u64 *readbytes)
{
	if (!want()) return 0;
	__u64 id = bpf_get_current_pid_tgid();
	struct inflight f = { .ssl = (__u64)ssl, .buf = (__u64)buf, .num = num, .outp = (__u64)readbytes };
	bpf_map_update_elem(&tyrosec_cur, &id, &f, BPF_ANY);
	return 0;
}
SEC("uretprobe/SSL_read_ex")
int BPF_KRETPROBE(tyrosec_ssl_read_ex_ret, int ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct inflight *f = bpf_map_lookup_elem(&tyrosec_cur, &id);
	if (!f) return 0;
	struct inflight q = *f;
	bpf_map_delete_elem(&tyrosec_cur, &id);
	if (ret == 1) {
		__u64 got = 0;
		if (bpf_probe_read_user(&got, sizeof(got), (void *)q.outp) == 0 && got > 0)
			emit(q.ssl, q.buf, got, DIR_READ, id);
	}
	return 0;
}

/* peer address straight from the kernel: task->files->fdt->fd[fd]->private_data (struct socket) ->sk (CO-RE).
 * Plain bpf_get_current_task() (not the _btf variant of 5.11); every pointer is read with probe_read_kernel, so a wrong
 * guess never faults. The file must really be a socket: socket->file points back to it and sk->sk_socket to the socket. */
static __always_inline void fill_peer(struct fdinfo *v)
{
	if (v->fd < 0 || v->fd > 65535) return;
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
	struct file **arr = BPF_CORE_READ(fdt, fd);
	struct file *f = 0;
	if (bpf_probe_read_kernel(&f, sizeof(f), arr + v->fd) || !f) return;
	struct socket *so = BPF_CORE_READ(f, private_data);
	if (!so) return;
	if (BPF_CORE_READ(so, file) != f) { bump(C_NOT_SOCKET, 1); return; }
	struct sock *sk = BPF_CORE_READ(so, sk);
	if (!sk) return;
	if (BPF_CORE_READ(sk, sk_socket) != so) { bump(C_NOT_SOCKET, 1); return; }
	__u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (fam == 2) {
		__u32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(v->daddr, &a, 4);
	} else if (fam == 10) {
		struct in6_addr a6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
		__builtin_memcpy(v->daddr, &a6, 16);
	} else return;
	__u16 p = BPF_CORE_READ(sk, __sk_common.skc_dport);
	v->dport = (p >> 8) | (p << 8);
	v->family = fam;
}

SEC("uprobe/SSL_set_fd")
int BPF_KPROBE(tyrosec_ssl_set_fd, void *ssl, int fd)
{
	if (!want()) return 0;
	__u64 id = bpf_get_current_pid_tgid();
	struct tyr_skey key = { .tgid = (__u32)skey_tgid(id), .pad = 0, .ssl = (__u64)ssl };
	struct fdinfo v = {};
	v.fd = fd;
	fill_peer(&v);
	bpf_map_update_elem(&tyrosec_fdmap, &key, &v, BPF_ANY);
	return 0;
}

/* Apache mod_ssl (no SSL_set_fd): mod_ssl.c does SSL_set_app_data(ssl, c) = SSL_set_ex_data(ssl, 0, c) with the
 * conn_rec once per connection, before the first read. The peer is read from conn_rec->client_addr (an apr_sockaddr_t).
 * Both structs are public Apache/APR API; on 64-bit Linux the offsets below hold for the whole 2.4 series / APR 1.x
 * (new fields are only appended). Every read is sanity-checked (family twice); a mismatch is counted (C_APR_BAD) and
 * leaves the connection without an address, the loader then falls back to the sys_enter way.
 * Only a process that passed want() (name AND identity of a trusted web server) gets here, so the counters below cannot be
 * moved by an unrelated local process that merely calls itself "apache2".
 *   conn_rec:      pool 0, base_server 8, vhost_lookup_data 16, local_addr 24, client_addr 32
 *   apr_sockaddr_t: pool 0, hostname 8, servname 16, port 24 (u16), family 28 (s32), salen 32, ipaddr_len 36,
 *                   addr_str_len 40, ipaddr_ptr 48, next 56, union sa at 64 (sockaddr_in: family 64, port 66, addr 68;
 *                   sockaddr_in6: family 64, port 66, flowinfo 68, addr 72) */
#define SA_FAMILY 28
#define SA_SIN_FAMILY 64
#define SA_SIN_PORT 66
#define SA_SIN_ADDR 68
#define SA_SIN6_ADDR 72
static __always_inline int fill_peer_apr(struct fdinfo *v, __u64 conn)
{
	__u64 sa = 0;
	__s32 fam = 0;
	__u16 sfam = 0, port = 0;
	if (conn < 4096 || bpf_probe_read_user(&sa, sizeof(sa), (void *)(conn + conn_client_addr_off)) || sa < 4096) return -1;
	if (bpf_probe_read_user(&fam, sizeof(fam), (void *)(sa + SA_FAMILY))) return -1;
	if (bpf_probe_read_user(&sfam, sizeof(sfam), (void *)(sa + SA_SIN_FAMILY)) || sfam != fam) return -1;
	if (bpf_probe_read_user(&port, sizeof(port), (void *)(sa + SA_SIN_PORT))) return -1;
	if (fam == 2) {
		if (bpf_probe_read_user(v->daddr, 4, (void *)(sa + SA_SIN_ADDR))) return -1;
	} else if (fam == 10) {
		if (bpf_probe_read_user(v->daddr, 16, (void *)(sa + SA_SIN6_ADDR))) return -1;
	} else return -1;
	v->dport = (port >> 8) | (port << 8);
	v->family = fam;
	return 0;
}

SEC("uprobe/SSL_set_ex_data")
int BPF_KPROBE(tyrosec_ssl_set_ex_data, void *ssl, int idx, void *arg)
{
	if (idx != 0 || !want()) return 0; /* want() first: name + identity, before anything is read or counted */
	__u64 id = bpf_get_current_pid_tgid();
	struct tyr_skey key = { .tgid = (__u32)skey_tgid(id), .pad = 0, .ssl = (__u64)ssl };
	struct fdinfo v = {};
	v.fd = -1;
	if (fill_peer_apr(&v, (__u64)arg)) { bump(C_APR_BAD, 1); return 0; }
	bump(C_APR_OK, 1);
	bpf_map_update_elem(&tyrosec_fdmap, &key, &v, BPF_ANY);
	return 0;
}

/* fallback for programs without SSL_set_fd and without the Apache way: the first socket syscall inside an SSL_* call names the fd.
 * Host-wide tracepoint, but it does nothing for a thread without an entry in tyrosec_cur, and such entries are only made by
 * the SSL probes after want() (name + identity): foreign processes cost one failed lookup. */
SEC("tp_btf/sys_enter")
int BPF_PROG(tyrosec_sys_enter, struct pt_regs *regs, long id)
{
	if (!enabled) return 0;
	if (id != NR_READ && id != NR_WRITE && id != NR_SENDTO && id != NR_RECVFROM) return 0;
	__u64 tid = bpf_get_current_pid_tgid();
	struct inflight *f = bpf_map_lookup_elem(&tyrosec_cur, &tid);
	if (!f) return 0;
	struct tyr_skey key = { .tgid = (__u32)skey_tgid(tid), .pad = 0, .ssl = f->ssl };
	if (bpf_map_lookup_elem(&tyrosec_fdmap, &key)) return 0;
	struct fdinfo v = {};
	v.fd = (__s32)PT_REGS_PARM1_CORE_SYSCALL(regs);
	fill_peer(&v);
	bpf_map_update_elem(&tyrosec_fdmap, &key, &v, BPF_NOEXIST);
	return 0;
}

/* connection end: SSL pointers are reused (the key holds the caller's own tgid: it can only remove its own entries) */
SEC("uprobe/SSL_free")
int BPF_KPROBE(tyrosec_ssl_free, void *ssl)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct tyr_skey key = { .tgid = (__u32)skey_tgid(id), .pad = 0, .ssl = (__u64)ssl };
	bpf_map_delete_elem(&tyrosec_fdmap, &key);
	bpf_map_delete_elem(&tyrosec_rate_conn, &key);
	return 0;
}

/* a process that ends leaves the lists at once (kernel pids: only in the root pid namespace mode): its number may be given to
 * another process within seconds (pid wrap, a fork loop) and must not be trusted by the old scan (review F9) */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(tyrosec_exit, struct task_struct *p)
{
	if (!pid_strict) return 0;
	__u32 tgid = BPF_CORE_READ(p, tgid);
	if (BPF_CORE_READ(p, pid) != tgid) return 0; /* a thread, not the process */
	bpf_map_delete_elem(&tyrosec_pids, &tgid);
	bpf_map_delete_elem(&tyrosec_gpids, &tgid);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
