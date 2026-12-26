/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_DARWIN_H
#define _LINUX_DARWIN_H

#include <linux/errno.h>
#include <linux/ktime.h>
#include <linux/sched.h>
#include <linux/types.h>

struct module;
struct pid;
struct pid;
struct wait_queue_entry;
struct pt_regs;

/*
 * Mach traps have no Linux equivalent. The system call entry only routes them:
 * whoever implements them registers here. The return value goes to the user
 * unchanged, as a kern_return_t or a port name.
 *
 * The other callbacks are optional and follow the life of a Darwin process, so
 * that per-process state such as a port name space can be set up and freed.
 * They may sleep. As the implementation can be loaded at any time, they may be
 * called for a process it knows nothing about.
 */
struct darwin_mach_ops {
	struct module *owner;
	long (*trap)(unsigned int nr, struct pt_regs *regs);
	/*
	 * The current process has created @child, which has not run yet. This
	 * cannot fail: a missing state has to be dealt with by the traps.
	 */
	void (*fork)(struct task_struct *child);
	/*
	 * The program of the current process is gone: the last thread exits, or
	 * exec replaces it with one that is not for Darwin. There is no further
	 * call for this process.
	 */
	void (*release)(void);
	/*
	 * Exec replaces the program of the current process with another one for
	 * Darwin, which has not started yet. Without this callback, release()
	 * is called instead.
	 */
	void (*exec)(void);
	/*
	 * Wait on a semaphore of the current process, given by its port name,
	 * for the BSD calls that do it. Unless @signal is 0, that semaphore is
	 * signalled once the wait has begun. @timeout is relative, or NULL.
	 * Returns a kern_return_t.
	 */
	int (*semwait)(u32 wait, u32 signal, const ktime_t *timeout);
	/*
	 * The current thread ends: give up a send right to @port, then signal
	 * the semaphore @sem. Either can be 0.
	 */
	void (*thread_exit)(u32 port, u32 sem);
	/*
	 * The thread that a port of the current process is for, for pthread_kill().
	 * Returns a reference, or NULL.
	 */
	struct pid *(*thread_pid)(u32 port);
	/*
	 * Look at a port set of the current process without receiving from it,
	 * for kevent(). On success, *@set is a reference and @wait is in the
	 * queue of the set: it is woken when there may be a message, or when
	 * the set is gone. Its function is called in atomic context, and must
	 * not call back.
	 *
	 * Returns -ENOENT if there is no such name, and -EOPNOTSUPP if it is
	 * not a port set.
	 */
	int (*set_watch)(u32 name, struct wait_queue_entry *wait, void **set);
	/*
	 * Returns 1 and the name of a member with a message, 0 if there is
	 * none, or -ENOENT if @name is no longer this set.
	 */
	int (*set_ready)(void *set, u32 name, u32 *port);
	/* This can be done by any process, even after the end of the first */
	void (*set_unwatch)(void *set, struct wait_queue_entry *wait);
};

#ifdef CONFIG_DARWIN_SYSCALLS

/*
 * Make the current process use the Darwin system call interface. To be called
 * by a binary loader once the program and its stack are mapped, as this adds the
 * common page of Darwin to the address space. The next exec resets it.
 */
int darwin_abi_enable(void);

int darwin_mach_register(const struct darwin_mach_ops *ops);
void darwin_mach_unregister(const struct darwin_mach_ops *ops);

/*
 * mprotect() on the current process, for vm_protect(). Mapping and unmapping
 * can use vm_mmap() and vm_munmap(). Takes PROT_* flags, returns -errno.
 */
int darwin_mprotect(unsigned long start, size_t len, unsigned long prot);

/*
 * End a thread of the current process, which may be the current one, when it is
 * about to return to user space. This does nothing if it has ended already.
 */
int darwin_thread_terminate(struct pid *thread);

void darwin_syscall_enter(struct pt_regs *regs);
void __darwin_fork(struct task_struct *child);
void __darwin_release(void);
void __darwin_exec(void);

static inline bool darwin_abi_enabled(void)
{
	return test_syscall_work(DARWIN_ABI);
}

/* In the parent, for a new process that has not run yet */
static inline void darwin_fork(struct task_struct *child)
{
	if (test_task_syscall_work(child, DARWIN_ABI))
		__darwin_fork(child);
}

/* The current process, now single-threaded, gets a new program */
static inline void darwin_exec(bool darwin)
{
	if (!darwin_abi_enabled())
		return;
	/* If the new one is for Darwin too, exit still has to call us */
	if (darwin) {
		__darwin_exec();
	} else {
		__darwin_release();
		clear_syscall_work(DARWIN_ABI);
	}
}

/* The last thread of the current process exits */
static inline void darwin_exit(void)
{
	if (darwin_abi_enabled())
		__darwin_release();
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

static inline void darwin_fork(struct task_struct *child) { }
static inline void darwin_exec(bool darwin) { }
static inline void darwin_exit(void) { }

#endif /* CONFIG_DARWIN_SYSCALLS */
#endif /* _LINUX_DARWIN_H */
