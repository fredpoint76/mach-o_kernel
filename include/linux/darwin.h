/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_DARWIN_H
#define _LINUX_DARWIN_H

#include <linux/errno.h>
#include <linux/sched.h>
#include <linux/types.h>

struct module;
struct pt_regs;

/*
 * Mach traps have no Linux equivalent. The system call entry only routes them:
 * whoever implements them registers here. The return value goes to the user
 * unchanged, as a kern_return_t or a port name.
 */
struct darwin_mach_ops {
	struct module *owner;
	long (*trap)(unsigned int nr, struct pt_regs *regs);
};

#ifdef CONFIG_DARWIN_SYSCALLS

/*
 * Make the current process use the Darwin system call interface. To be called
 * by a binary loader after begin_new_exec(). The next exec resets it.
 */
int darwin_abi_enable(void);

int darwin_mach_register(const struct darwin_mach_ops *ops);
void darwin_mach_unregister(const struct darwin_mach_ops *ops);

void darwin_syscall_enter(struct pt_regs *regs);

static inline bool darwin_abi_enabled(void)
{
	return test_syscall_work(DARWIN_ABI);
}

static inline void darwin_abi_clear(struct task_struct *tsk)
{
	clear_task_syscall_work(tsk, DARWIN_ABI);
}

#else /* !CONFIG_DARWIN_SYSCALLS */

static inline int darwin_abi_enable(void)
{
	return -ENOSYS;
}

static inline void darwin_syscall_enter(struct pt_regs *regs) { }

static inline bool darwin_abi_enabled(void)
{
	return false;
}

static inline void darwin_abi_clear(struct task_struct *tsk) { }

#endif /* CONFIG_DARWIN_SYSCALLS */
#endif /* _LINUX_DARWIN_H */
