// SPDX-License-Identifier: GPL-2.0
/*
 * Mach traps for Darwin processes.
 *
 * A trap is a system call of the Mach part of XNU. There are few of them, as
 * most of the interface is made of messages sent to ports of the kernel with
 * mach_msg(): see service.c.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/compat.h>
#include <linux/darwin.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/uaccess.h>

#include <asm/syscall.h>

#include "internal.h"

enum {
	TRAP_MACH_REPLY_PORT		= 26,
	TRAP_THREAD_SELF		= 27,
	TRAP_TASK_SELF			= 28,
	TRAP_HOST_SELF			= 29,
	TRAP_MACH_MSG			= 31,
	TRAP_MACH_MSG_OVERWRITE		= 32,
	TRAP_SEMAPHORE_SIGNAL		= 33,
	TRAP_SEMAPHORE_SIGNAL_ALL	= 34,
	TRAP_SEMAPHORE_WAIT		= 36,
	TRAP_SEMAPHORE_WAIT_SIGNAL	= 37,
	TRAP_SEMAPHORE_TIMEDWAIT	= 38,
	TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL	= 39,
	TRAP_MACH_TIMEBASE_INFO		= 89,
};

static const u8 trap_nr_args[] = {
	[TRAP_MACH_MSG]				= 7,
	[TRAP_MACH_MSG_OVERWRITE]		= 8,
	[TRAP_SEMAPHORE_SIGNAL]			= 1,
	[TRAP_SEMAPHORE_SIGNAL_ALL]		= 1,
	[TRAP_SEMAPHORE_WAIT]			= 1,
	[TRAP_SEMAPHORE_WAIT_SIGNAL]		= 2,
	[TRAP_SEMAPHORE_TIMEDWAIT]		= 3,
	[TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL]	= 4,
	[TRAP_MACH_TIMEBASE_INFO]		= 1,
};

/* A name for one more right on a port that the kernel hands out */
static u32 self_trap(struct mach_space *space, unsigned int nr)
{
	struct mach_right right;
	struct mach_port *port;
	u32 name;

	switch (nr) {
	case TRAP_THREAD_SELF:
		port = mach_thread_port(space);
		break;
	case TRAP_TASK_SELF:
		port = space->task;
		break;
	default:
		port = mach_host_port;
		break;
	}
	if (!port)
		return MACH_PORT_NULL;
	right = mach_make_send(port);
	if (mach_right_insert(space, &right, &name)) {
		mach_right_drop(&right);
		return MACH_PORT_NULL;
	}
	return name;
}

static int timedwait(struct mach_space *space, u32 name, const u32 *signal,
		     u32 sec, u32 nsec)
{
	ktime_t timeout;

	if (nsec >= NSEC_PER_SEC)
		return KERN_INVALID_VALUE;
	timeout = ktime_set(sec, nsec);
	return mach_semaphore_wait(space, name, signal, &timeout);
}

/* mach_absolute_time() is in nanoseconds */
static int timebase_info(u32 address)
{
	static const u32 info[2] = { 1, 1 };

	if (copy_to_user(compat_ptr(address), info, sizeof(info)))
		return KERN_FAILURE;
	return KERN_SUCCESS;
}

static long mach_trap(unsigned int nr, struct pt_regs *regs)
{
	unsigned int nr_args = nr < ARRAY_SIZE(trap_nr_args) ? trap_nr_args[nr] : 0;
	struct mach_space *space;
	u32 args[8] = {}, name;

	/* The structures of 64-bit programs are not known here */
	if (!in_ia32_syscall()) {
		pr_warn_once("%s[%d]: only 32-bit programs are supported\n",
			     current->comm, task_pid_nr(current));
		return KERN_NOT_SUPPORTED;
	}

	/* The arguments follow a return address */
	if (copy_from_user(args, compat_ptr((u32)regs->sp + 4), nr_args * sizeof(u32)))
		return KERN_INVALID_ARGUMENT;

	/* It stays: only the last thread of the process can free it */
	mach_lock();
	space = mach_space_current();
	mach_unlock();
	if (!space)
		return nr >= TRAP_MACH_REPLY_PORT && nr <= TRAP_HOST_SELF ?
			MACH_PORT_NULL : KERN_RESOURCE_SHORTAGE;

	switch (nr) {
	case TRAP_MACH_REPLY_PORT:
		mach_lock();
		if (mach_port_allocate(space, MACH_PORT_RIGHT_RECEIVE, &name))
			name = MACH_PORT_NULL;
		mach_unlock();
		return name;
	case TRAP_THREAD_SELF:
	case TRAP_TASK_SELF:
	case TRAP_HOST_SELF:
		mach_lock();
		name = self_trap(space, nr);
		mach_unlock();
		return name;
	case TRAP_MACH_MSG:
		args[7] = 0;
		fallthrough;
	case TRAP_MACH_MSG_OVERWRITE:
		/* args[6] is for notifications that no longer exist */
		return mach_msg(space, compat_ptr(args[0]), args[1], args[2], args[3],
				args[4], args[5], compat_ptr(args[7] ?: args[0]));
	case TRAP_SEMAPHORE_SIGNAL:
	case TRAP_SEMAPHORE_SIGNAL_ALL:
		return mach_semaphore_signal(space, args[0], nr == TRAP_SEMAPHORE_SIGNAL_ALL);
	case TRAP_SEMAPHORE_WAIT:
		return mach_semaphore_wait(space, args[0], NULL, NULL);
	case TRAP_SEMAPHORE_WAIT_SIGNAL:
		return mach_semaphore_wait(space, args[0], &args[1], NULL);
	case TRAP_SEMAPHORE_TIMEDWAIT:
		return timedwait(space, args[0], NULL, args[1], args[2]);
	case TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL:
		return timedwait(space, args[0], &args[1], args[2], args[3]);
	case TRAP_MACH_TIMEBASE_INFO:
		return timebase_info(args[0]);
	}

	pr_info_ratelimited("%s[%d]: trap %u is not implemented\n",
			    current->comm, task_pid_nr(current), nr);
	return KERN_INVALID_ARGUMENT;
}

/* Of its rights, a new process only gets those kept in the task */
static void mach_fork(struct task_struct *child)
{
	struct mach_space *parent, *space = NULL;
	bool inherits;
	unsigned int i;

	mach_lock();
	parent = mach_space_find(current->signal);
	inherits = parent && mach_right_valid(&parent->bootstrap);
	for (i = 0; parent && i < TASK_PORT_REGISTER_MAX; i++)
		inherits |= mach_right_valid(&parent->registered[i]);
	if (inherits)
		space = mach_space_create(child->signal);
	if (space) {
		if (mach_right_valid(&parent->bootstrap))
			space->bootstrap = mach_make_send(parent->bootstrap.port);
		for (i = 0; i < TASK_PORT_REGISTER_MAX; i++)
			if (mach_right_valid(&parent->registered[i]))
				space->registered[i] = mach_make_send(parent->registered[i].port);
	}
	mach_unlock();
}

static void mach_release(void)
{
	struct mach_space *space;

	mach_lock();
	space = mach_space_find(current->signal);
	if (space)
		mach_space_free(space);
	mach_unlock();
}

/* The 32-bit names are all it takes: this works for 64-bit programs too */
static int mach_semwait(u32 wait, u32 signal, const ktime_t *timeout)
{
	struct mach_space *space;

	mach_lock();
	space = mach_space_current();
	mach_unlock();
	if (!space)
		return KERN_RESOURCE_SHORTAGE;
	return mach_semaphore_wait(space, wait, signal ? &signal : NULL, timeout);
}

static const struct darwin_mach_ops mach_ops = {
	.owner		= THIS_MODULE,
	.trap		= mach_trap,
	.fork		= mach_fork,
	.release	= mach_release,
	.semwait	= mach_semwait,
};

static int __init mach_init(void)
{
	int ret = mach_port_init();

	if (ret)
		return ret;
	ret = darwin_mach_register(&mach_ops);
	if (ret)
		mach_port_exit();
	return ret;
}
module_init(mach_init);

static void __exit mach_exit(void)
{
	/* No callback is in progress: each holds a reference on the module */
	darwin_mach_unregister(&mach_ops);
	mach_port_exit();
}
module_exit(mach_exit);

MODULE_DESCRIPTION("Mach traps for Darwin processes");
MODULE_LICENSE("GPL");
