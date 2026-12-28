/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_DARWIN_H
#define _LINUX_DARWIN_H

#include <linux/errno.h>
#include <linux/ktime.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/types.h>

struct file;
struct mm_struct;
struct module;
struct signal_struct;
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
	 * Suspend the current thread, given by its port, as thread_suspend() does.
	 * It stops when it is about to return to user space. Returns -errno.
	 */
	int (*thread_suspend)(u32 port);
	/*
	 * Look at a port set of the current process without receiving from it,
	 * for kevent(). With CONFIG_DARWIN_MACOS11, this can be a port as well.
	 * On success, *@set is a reference and @wait is in the queue of the
	 * set: it is woken when there may be a message, or when the set is
	 * gone. Its function is called in atomic context, and must not call
	 * back.
	 *
	 * Returns -ENOENT if there is no such name, and -EOPNOTSUPP if it is
	 * not a port set.
	 */
	int (*set_watch)(u32 name, struct wait_queue_entry *wait, void **set);
	/*
	 * Returns 1 with the name of a member that has a message and the size
	 * of that one, 0 if there is none, or -ENOENT if @name is no longer
	 * this set.
	 */
	int (*set_ready)(void *set, u32 name, u32 *port, u32 *size);
	/* This can be done by any process, even after the end of the first */
	void (*set_unwatch)(void *set, struct wait_queue_entry *wait);
	/*
	 * Give the current process a send right to the port of an audit session,
	 * which is the same one for all those who ask. Returns -errno.
	 */
	int (*session_port)(s32 asid, u32 *name);
	/* The session that a port of the current process is for, or -EINVAL */
	int (*port_session)(u32 name, s32 *asid);
	/*
	 * Give the current process a send right to a new port that keeps @file
	 * open until its last right is gone. Returns -errno.
	 */
	int (*file_port)(struct file *file, u32 *name);
	/* A reference on the file that a port of the current process is for, or NULL */
	struct file *(*port_file)(u32 name);
};

#ifdef CONFIG_DARWIN_SYSCALLS

/*
 * Make the current process use the Darwin system call interface. To be called
 * by a binary loader once the program and its stack are mapped, as this adds the
 * common page of Darwin to the address space. The next exec resets it.
 */
int darwin_abi_enable(void);

/*
 * Note where the dynamic linker of the current process lists the libraries, for
 * TASK_DYLD_INFO. To be called with the memory of the new program; fork keeps it.
 */
static inline void darwin_set_dyld_info(unsigned long address, unsigned long size)
{
	current->mm->darwin_dyld_info = address;
	current->mm->darwin_dyld_info_size = size;
}

#ifdef CONFIG_ARM64
/*
 * Make what signs and checks pointers do nothing in the current process: only
 * return addresses stay signed. Programs for plain arm64 get functions from
 * libraries that sign pointers, but do not know how to use these. The shared
 * cache has no signed pointers either, so this is for arm64e programs too.
 */
void darwin_disable_pointer_auth(void);

/*
 * Choose random addresses for the stack, the dynamic linker and the shared cache
 * of the new program, if the system does. Call it before setup_new_exec().
 */
void darwin_randomize_exec(void);
#endif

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

/*
 * Keep a thread of the current process out of user space, from the next time it
 * would go there. This does not interrupt what it does in the kernel. Returns
 * NULL if it has ended, or -ENOMEM. For something that ends the thread as well,
 * the stop has to be over.
 */
struct darwin_stop;
struct darwin_stop *darwin_thread_stop(struct pid *thread);
void darwin_thread_continue(struct darwin_stop *stop);
/*
 * Wait until a thread that has a stop is in the kernel, where it either sleeps
 * or waits for darwin_thread_continue(). Not for the current thread.
 */
void darwin_thread_wait_stop(struct pid *thread);

/*
 * The registers that a thread has in user space, in a layout that Mach defines.
 * The thread is the current one or has a stop. @count is the size of @state in
 * 32-bit words, and then how many are set. Returns -EINVAL if it is too small or
 * for an unknown layout, and -ESRCH if the thread has ended.
 */
#define DARWIN_THREAD_STATE_MAX	70
int darwin_thread_state(struct pid *thread, u32 flavor, u32 *state, u32 *count);

/*
 * Code that a thread has to start over, at start + recovery, if it was inside when
 * the program calls darwin_restart_threads(). It is not once it is at the end.
 */
struct darwin_restart_range {
	u64	start;
	u16	length;
	u16	recovery;
	u32	flags;		/* 0 */
};

/*
 * Give the ranges of the current process, sorted and apart from each other. This
 * can only be done once, before there are other threads: -EOPNOTSUPP otherwise.
 */
int darwin_set_restart_ranges(const struct darwin_restart_range *ranges, unsigned int count);
/*
 * After this, no other thread runs in one of the ranges with what it had read in
 * memory before. Returns -ENOMEM if it could not be done.
 */
int darwin_restart_threads(void);

/*
 * For a thread of the current process: the address of its data, which it gave to
 * the kernel, and where it has the address of its current dispatch queue.
 */
void darwin_thread_handles(struct task_struct *task, u64 *data, u64 *queue);

/*
 * Whether the current process may take control of @task, as with ptrace(). To be
 * called with the exec_update_lock of @task, as exec can change the answer.
 */
bool darwin_may_control(struct task_struct *task);

/* The audit user of the current process, or -1, and its audit session */
void darwin_audit_ids(u32 *auid, s32 *asid);

/* Goes along with the pid of the process that @task is in. Never 0. */
u32 darwin_pid_version(struct task_struct *task);

/* Memory that can be mapped in any process. The last two have PROT_* flags. */
struct darwin_memory {
	struct file	*file;
	loff_t		offset;
	unsigned long	len;
	unsigned long	prot;		/* What the process it is from can do */
	unsigned long	max_prot;	/* And what it could give itself */
};

/*
 * Get the file behind memory of a process, given in whole pages, and make it
 * shared if it was not. Others who map that file see the same memory. The length
 * is lowered if not all of @len can be shared as one. @prot is what the process
 * has to be allowed to do with it.
 *
 * With @copy the file is a new one with the same data, and has all of @len.
 *
 * For this and the next one, the caller has a reference on @mm and has checked
 * that this is allowed, if it is not the memory of the current process.
 */
int darwin_share_memory(struct mm_struct *mm, unsigned long start, unsigned long len,
			unsigned long prot, bool copy, struct darwin_memory *memory);

/*
 * Map a file, or zeroes if it is NULL, in the memory of another process. This
 * never replaces something: @flags has MAP_FIXED_NOREPLACE for @address, or else
 * it is ignored and @mask has the bits that have to be 0 in the address. Returns
 * the address or -errno.
 */
unsigned long darwin_mmap_remote(struct mm_struct *mm, struct file *file, unsigned long address,
				 unsigned long len, unsigned long mask, unsigned long prot,
				 unsigned long flags, loff_t offset);
/* Unmap whole pages of a process. Returns -errno. */
int darwin_munmap_remote(struct mm_struct *mm, unsigned long start, unsigned long len);

void darwin_syscall_enter(struct pt_regs *regs);
void __darwin_fork(struct task_struct *child);
void __darwin_release(void);
void __darwin_exec(bool darwin);
void __darwin_signal(struct task_struct *task, int sig);
void darwin_login_free(struct signal_struct *sig);

/*
 * What says that a task is from a Darwin program: the entry code tests it with
 * the other reasons to leave the fast path of system calls. A new task inherits
 * it.
 */
#ifdef CONFIG_GENERIC_ENTRY
static inline bool darwin_task_abi_enabled(struct task_struct *task)
{
	return test_task_syscall_work(task, DARWIN_ABI);
}

static inline void darwin_set_abi(bool enable)
{
	if (enable)
		set_syscall_work(DARWIN_ABI);
	else
		clear_syscall_work(DARWIN_ABI);
}
#else
static inline bool darwin_task_abi_enabled(struct task_struct *task)
{
	return test_tsk_thread_flag(task, TIF_DARWIN_ABI);
}

static inline void darwin_set_abi(bool enable)
{
	if (enable)
		set_thread_flag(TIF_DARWIN_ABI);
	else
		clear_thread_flag(TIF_DARWIN_ABI);
}
#endif

static inline bool darwin_abi_enabled(void)
{
	return darwin_task_abi_enabled(current);
}

/* In the parent, for a new process that has not run yet */
static inline void darwin_fork(struct task_struct *child)
{
	if (darwin_task_abi_enabled(child))
		__darwin_fork(child);
}

/* The current process, now single-threaded, gets a new program */
static inline void darwin_exec(bool darwin)
{
	if (!darwin_abi_enabled())
		return;
	__darwin_exec(darwin);
	/* If the new one is for Darwin too, exit still has to call us */
	if (!darwin)
		darwin_set_abi(false);
}

/* The last thread of the current process exits */
static inline void darwin_exit(void)
{
	if (darwin_abi_enabled())
		__darwin_release();
}

/* @task is about to get a signal, or to ignore it. Its siglock is held. */
static inline void darwin_signal(struct task_struct *task, int sig)
{
	if (darwin_task_abi_enabled(task))
		__darwin_signal(task, sig);
}

/* From any context but hard interrupts */
static inline void darwin_free_signal(struct signal_struct *sig)
{
	darwin_login_free(sig);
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
static inline void darwin_signal(struct task_struct *task, int sig) { }
static inline void darwin_free_signal(struct signal_struct *sig) { }

#endif /* CONFIG_DARWIN_SYSCALLS */
#endif /* _LINUX_DARWIN_H */
