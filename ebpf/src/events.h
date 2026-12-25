/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Layout of the events in the ring buffer. The agent parses them bounded (crates/ebpf/src/events.rs) - keep both in
 * step; the first 8 bytes (kind, size) let the reader skip unknown kinds. Everything that comes from a process
 * (comm, file names, argv, module names) is attacker controlled and only ever treated as data. */
#ifndef TYROSD_EVENTS_H
#define TYROSD_EVENTS_H

#include <linux/types.h>

#define EV_EXEC 1
#define EV_EXIT 2
#define EV_NET 3     /* TCP connect attempt / accept */
#define EV_UDP 4     /* UDP send (aggregated) */
#define EV_MODULE 5  /* init_module / finit_module / delete_module */
#define EV_BPF 6     /* bpf(2) program/map/link creation */
#define EV_MEMFD 7   /* memfd_create */

/* sensor groups (rate limit and counters are kept per group) */
#define G_EXEC 0
#define G_NET 1
#define G_UDP 2
#define G_INTEG 3
#define N_GROUPS 4
#define EXIT_SLOT (N_GROUPS * 4) /* counter of ended processes (no event) */

#define ARGV_MAX 1023
#define FILE_MAX 160
#define NAME_MAX_K 64

struct hdr {
	__u32 kind;
	__u32 size; /* bytes used in the ring buffer for this event */
	__u64 ts_ns;
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 flags;
	__u64 cgroup;
	char comm[16];
	char pcomm[16]; /* comm of the parent (known even when the parent has already exited) */
}; /* 72 */

struct ev_exec {
	struct hdr h;
	char file[FILE_MAX];
	__u32 argv_len;
	__u32 pad;
	char argv[ARGV_MAX + 1]; /* NUL separated, argv_len used */
};
#define EXEC_FIXED ((__u32)__builtin_offsetof(struct ev_exec, argv))

struct ev_exit {
	struct hdr h;
	__s32 exit_code;
	__u32 pad;
};

#define NET_CONNECT 0
#define NET_ACCEPT 1

struct ev_net {
	struct hdr h;
	__u8 dir;
	__u8 proto; /* 6 tcp, 17 udp */
	__u8 family; /* 2 / 10 */
	__u8 pad;
	__u16 sport;
	__u16 dport; /* network byte order */
	__u32 count; /* calls since the last event of this flow */
	__u32 pad2;
	__u8 saddr[16];
	__u8 daddr[16];
};

struct ev_sys {
	struct hdr h;
	__s64 arg0;
	__s64 arg1;
	__u32 cmd;
	__u32 pad;
	char name[NAME_MAX_K]; /* module / memfd name */
};

#define F_ARGV_TRUNC 1

/* the Rust parser (crates/ebpf/src/events.rs) uses these offsets */
_Static_assert(sizeof(struct hdr) == 72, "hdr");
_Static_assert(__builtin_offsetof(struct ev_exec, argv_len) == 232, "ev_exec.argv_len");
_Static_assert(EXEC_FIXED == 240, "EXEC_FIXED");
_Static_assert(sizeof(struct ev_exit) == 80, "ev_exit");
_Static_assert(sizeof(struct ev_net) == 120, "ev_net");
_Static_assert(__builtin_offsetof(struct ev_net, daddr) == 104, "ev_net.daddr");
_Static_assert(sizeof(struct ev_sys) == 160, "ev_sys");
_Static_assert(__builtin_offsetof(struct ev_sys, name) == 96, "ev_sys.name");

#endif
