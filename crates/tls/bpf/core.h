/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Minimal kernel type definitions for CO-RE instead of a vmlinux.h generated from the build host's kernel (3-5 MB, different on
 * every host: the object would differ from machine to machine and a release could not be checked against a recorded hash).
 * Only the fields the program reads are declared; the loader relocates them by NAME against the BTF of the running kernel, so
 * the layout of any kernel works. Reproducible: no generated file, no build host kernel. Same approach as agent/ebpf/src/core.h. */
#ifndef TYROSEC_TLS_CORE_H
#define TYROSEC_TLS_CORE_H

/* tells bpf_tracing.h to use the kernel names of the registers (di, si, ...) of the struct pt_regs declared below */
#define __VMLINUX_H__
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define CORE __attribute__((preserve_access_index))

struct file {
	void *private_data;
} CORE;

struct fdtable {
	struct file **fd;
} CORE;

struct files_struct {
	struct fdtable *fdt;
} CORE;

struct task_struct {
	int pid;
	int tgid;
	struct task_struct *real_parent;
	struct files_struct *files;
} CORE;

struct sock_common {
	unsigned int skc_daddr;
	unsigned short skc_dport;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
} CORE;

struct socket;
struct sock {
	struct sock_common __sk_common;
	struct socket *sk_socket;
} CORE;

struct socket {
	struct file *file;
	struct sock *sk;
} CORE;

/* pt_regs for the probes: only used through the BPF_KPROBE / PT_REGS macros (argument registers). The offsets in the compiled
 * object are those of this declaration; the loader replaces them by the kernel's own offsets (CO-RE relocation by field name). */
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

#endif
