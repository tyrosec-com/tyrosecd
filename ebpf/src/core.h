/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Minimal kernel type definitions for CO-RE (instead of a 3-5 MB vmlinux.h per architecture).
 * Only the fields the sensors read are declared; the loader relocates them by NAME against the BTF of the running
 * kernel, so layout differences between kernels do not matter. Reproducible: no generated file, no build host kernel. */
#ifndef TYROSD_CORE_H
#define TYROSD_CORE_H

/* tells bpf_tracing.h to use the kernel names of the registers (di, si, ...) of the struct pt_regs declared below */
#define __VMLINUX_H__
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define CORE __attribute__((preserve_access_index))

struct mm_struct {
	unsigned long arg_start;
	unsigned long arg_end;
} CORE;

struct task_struct {
	int pid;
	int tgid;
	int exit_code;
	struct task_struct *real_parent;
	struct mm_struct *mm;
	char comm[16];
} CORE;

struct linux_binprm {
	const char *filename;
} CORE;

struct sock_common {
	unsigned int skc_daddr;
	unsigned int skc_rcv_saddr;
	unsigned short skc_dport;
	unsigned short skc_num;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} CORE;

struct sock {
	struct sock_common __sk_common;
} CORE;

struct msghdr {
	void *msg_name;
} CORE;

/* pt_regs for kprobes: only used through the BPF_KPROBE macros (argument registers). The offsets in the compiled object are
 * those of this declaration (x86: ax = 48 here, 80 in the kernel); the loader replaces them by the kernel's own offsets
 * (CO-RE relocation by field name, `CORE` = preserve_access_index). Checked 19.12. with a real server: lab/accept.sh. */
#if defined(__TARGET_ARCH_x86)
struct pt_regs {
	unsigned long di, si, dx, cx, r8, r9, ax;
} CORE;
#elif defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
};
struct pt_regs {
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
};
#else
#error "unsupported architecture: define __TARGET_ARCH_x86 or __TARGET_ARCH_arm64"
#endif

/* classic syscall tracepoint context: 8 bytes common header, then syscall number and the arguments */
struct sys_enter_ctx {
	unsigned long long common;
	long id;
	unsigned long args[6];
};

#endif
