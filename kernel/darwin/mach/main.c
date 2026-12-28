// SPDX-License-Identifier: GPL-2.0
/*
 * Mach traps for Darwin processes.
 *
 * A trap is a system call of the Mach part of XNU. There are few of them, as
 * most of the interface is made of messages sent to ports of the kernel with
 * mach_msg(): see service.c.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/uaccess.h>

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
	TRAP_TASK_NAME_FOR_PID		= 44,
	TRAP_TASK_FOR_PID		= 45,
	TRAP_PID_FOR_TASK		= 46,
	TRAP_MACH_MSG2			= 47,
	TRAP_SWTCH_PRI			= 59,
	TRAP_SWTCH			= 60,
	TRAP_THREAD_SWITCH		= 61,
	TRAP_MACH_TIMEBASE_INFO		= 89,
	TRAP_MACH_WAIT_UNTIL		= 90,
	TRAP_MK_TIMER_CREATE		= 91,
	TRAP_MK_TIMER_DESTROY		= 92,
	TRAP_MK_TIMER_ARM		= 93,
	TRAP_MK_TIMER_CANCEL		= 94,
};

static const u8 trap_nr_args[] = {
	[TRAP_VM_ALLOCATE]			= 4,
	[TRAP_VM_PURGABLE_CONTROL]		= 4,
	[TRAP_VM_DEALLOCATE]			= 3,
	[TRAP_DYLD_NOTIFY_GET]			= 2,
	[TRAP_VM_PROTECT]			= 5,
	[TRAP_VM_MAP]				= 6,
	[TRAP_PORT_ALLOCATE]			= 3,
	[TRAP_PORT_DEALLOCATE]			= 2,
	[TRAP_PORT_MOD_REFS]			= 4,
	[TRAP_PORT_MOVE_MEMBER]			= 3,
	[TRAP_PORT_INSERT_RIGHT]		= 4,
	[TRAP_PORT_INSERT_MEMBER]		= 3,
	[TRAP_PORT_EXTRACT_MEMBER]		= 3,
	[TRAP_PORT_CONSTRUCT]			= 4,
	[TRAP_PORT_DESTRUCT]			= 4,
	[TRAP_PORT_GET_ATTRIBUTES]		= 5,
	[TRAP_PORT_GUARD]			= 4,
	[TRAP_PORT_UNGUARD]			= 3,
	[TRAP_GENERATE_ACTIVITY_ID]		= 3,
	[TRAP_HOST_CREATE_VOUCHER]		= 4,
	[TRAP_VOUCHER_EXTRACT_RECIPE]		= 4,
	[TRAP_PORT_TYPE]			= 3,
	[TRAP_PORT_REQUEST_NOTIFICATION]	= 7,
	[TRAP_MK_TIMER_ARM_LEEWAY]		= 4,
	[TRAP_MACH_MSG]				= 7,
	[TRAP_MACH_MSG_OVERWRITE]		= 8,
	[TRAP_MACH_MSG2]			= 8,
	[TRAP_SEMAPHORE_SIGNAL]			= 1,
	[TRAP_SEMAPHORE_SIGNAL_ALL]		= 1,
	[TRAP_SEMAPHORE_WAIT]			= 1,
	[TRAP_SEMAPHORE_WAIT_SIGNAL]		= 2,
	[TRAP_SEMAPHORE_TIMEDWAIT]		= 3,
	[TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL]	= 4,
	[TRAP_TASK_NAME_FOR_PID]		= 3,
	[TRAP_TASK_FOR_PID]			= 3,
	[TRAP_PID_FOR_TASK]			= 2,
	[TRAP_THREAD_SWITCH]			= 3,
	[TRAP_MACH_TIMEBASE_INFO]		= 1,
	/* A time takes two arguments in 32-bit programs */
	[TRAP_MACH_WAIT_UNTIL]			= 2,
	[TRAP_MK_TIMER_DESTROY]			= 1,
	[TRAP_MK_TIMER_ARM]			= 3,
	[TRAP_MK_TIMER_CANCEL]			= 2,
};

static u32 self_trap(struct mach_space *space, unsigned int nr)
{
	struct mach_port *port;

	switch (nr) {
	case TRAP_THREAD_SELF:
		port = mach_thread_port(space, task_pid(current));
		break;
	case TRAP_TASK_SELF:
		port = space->task;
		break;
	default:
		port = mach_host_port;
		break;
	}
	return port ? mach_give_send(space, port) : MACH_PORT_NULL;
}

struct mach_space *mach_task_space(struct mach_space *space, u32 name)
{
	struct mach_entry *entry = mach_entry_find(space, name);

	if (!entry || !entry->port || entry->port->kind != MACH_PORT_TASK)
		return NULL;
	return entry->port->space;
}

/*
 * Exec can change the credentials, or end the life of the space. The check of the
 * access needs the memory of the task.
 */
bool mach_control_begin(struct task_struct *task)
{
	struct signal_struct *signal = task->signal;

	if (down_read_killable(&signal->exec_update_lock))
		return false;
	if (same_thread_group(task, current) ||
	    (!(READ_ONCE(task->flags) & PF_EXITING) && darwin_may_control(task)))
		return true;
	up_read(&signal->exec_update_lock);
	return false;
}

void mach_control_end(struct task_struct *task)
{
	up_read(&task->signal->exec_update_lock);
}

/* With the exec_update_lock of @task, as exec can end the life of its space */
static u32 give_task_port(struct mach_space *space, struct task_struct *task, bool name_only)
{
	struct signal_struct *signal = task->signal;
	struct mach_space *target = NULL;
	struct mach_port *port = NULL;
	u32 name = MACH_PORT_NULL;

	mach_lock();
	/* A process with a live thread has yet to call mach_release() */
	if (test_task_syscall_work(task, DARWIN_ABI) && atomic_read(&signal->live))
		target = mach_space_find(signal) ?: mach_space_create(signal);
	if (target && name_only) {
		if (!target->task_name)
			target->task_name = mach_object_create(target, MACH_PORT_TASK_NAME);
		port = target->task_name;
	} else if (target) {
		port = target->task;
	}
	if (port)
		name = mach_give_send(space, port);
	mach_unlock();
	return name;
}

/*
 * The port of another process only tells which one it is. Still, it is only given
 * to those who could trace that process, because in Darwin it gives full control.
 * The few requests that act on another process check again: the port outlives this
 * check, and exec of a set-user-ID program keeps it.
 */
static u32 task_port_of(struct mach_space *space, struct task_struct *task)
{
	u32 name;

	if (!mach_control_begin(task))
		return MACH_PORT_NULL;
	name = give_task_port(space, task, false);
	mach_control_end(task);
	return name;
}

/*
 * The other port of a task gives no control. It is mostly for the notification
 * when the process ends. Root gets it, and others for their own processes.
 */
static bool may_get_name(struct task_struct *task)
{
	const struct cred *cred = current_cred();
	bool same;

	rcu_read_lock();
	same = uid_eq(cred->euid, __task_cred(task)->euid) &&
	       uid_eq(cred->uid, __task_cred(task)->uid);
	rcu_read_unlock();
	return same || capable(CAP_SYS_PTRACE);
}

static u32 task_name_port_of(struct mach_space *space, struct task_struct *task)
{
	struct signal_struct *signal = task->signal;
	u32 name = MACH_PORT_NULL;

	if (down_read_killable(&signal->exec_update_lock))
		return MACH_PORT_NULL;
	if (same_thread_group(task, current) || may_get_name(task))
		name = give_task_port(space, task, true);
	up_read(&signal->exec_update_lock);
	return name;
}

static int task_for_pid(struct mach_space *space, u32 self, pid_t nr, u32 __user *to,
			bool name_only)
{
	struct task_struct *task = NULL;
	u32 name = MACH_PORT_NULL;
	struct pid *pid;
	bool valid;

	mach_lock();
	valid = mach_task_space(space, self);
	mach_unlock();
	if (valid && nr > 0) {
		pid = find_get_pid(nr);
		task = get_pid_task(pid, PIDTYPE_TGID);
		put_pid(pid);
	}
	if (task) {
		name = name_only ? task_name_port_of(space, task) : task_port_of(space, task);
		put_task_struct(task);
	}
	if (put_user(name, to))
		return KERN_FAILURE;
	return name ? KERN_SUCCESS : KERN_FAILURE;
}

static int pid_for_task(struct mach_space *space, u32 name, s32 __user *to)
{
	struct mach_space *target;
	s32 pid = 0;

	mach_lock();
	target = mach_task_space(space, name);
	/* The process has not been reaped, as it still has its space */
	if (target)
		pid = pid_vnr(target->key->pids[PIDTYPE_TGID]);
	mach_unlock();
	if (put_user(pid ?: -1, to))
		return KERN_FAILURE;
	return pid ? KERN_SUCCESS : KERN_FAILURE;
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
static int timebase_info(void __user *to)
{
	static const u32 info[2] = { 1, 1 };

	return copy_to_user(to, info, sizeof(info)) ? KERN_FAILURE : KERN_SUCCESS;
}

static u64 time_arg(const unsigned long *arg)
{
	return mach_is_64bit() ? arg[0] : arg[0] | (u64)arg[1] << 32;
}

/* Let others run. The thread to switch to is only a hint, and is ignored. */
static int thread_switch(u32 option, u32 ms)
{
	switch (option) {
	case SWITCH_OPTION_WAIT:
		if (ms) {
			/* Only a signal ends it early, and the caller is not told */
			mach_wait_until(ktime_get_ns() + (u64)ms * NSEC_PER_MSEC);
			return KERN_SUCCESS;
		}
		fallthrough;
	case SWITCH_OPTION_NONE:
	case SWITCH_OPTION_DEPRESS:
		yield();
		return KERN_SUCCESS;
	}
	return KERN_INVALID_ARGUMENT;
}

/*
 * What is not there. If the trap is newer than Mac OS X 10.7, the libraries may
 * have a request to send instead: this is how they know.
 */
static u32 no_trap(unsigned int nr)
{
	pr_info_ratelimited("%s[%d]: trap %u is not implemented\n",
			    current->comm, task_pid_nr(current), nr);
	if (!mach_is_64bit())
		return KERN_INVALID_ARGUMENT;
	switch (nr) {
	case 35:		/* semaphore_signal_thread */
	case 48 ... 49:		/* macx_swapon... */
	case 51 ... 53:
	case 58:		/* pfz_exit */
	case 62:		/* clock_sleep */
	case 100:		/* iokit_user_client */
		return KERN_INVALID_ARGUMENT;
	}
	return MACH_SEND_INVALID_DEST;
}

static long mach_trap(unsigned int nr, struct pt_regs *regs)
{
	unsigned int nr_args = nr < ARRAY_SIZE(trap_nr_args) ? trap_nr_args[nr] : 0;
	unsigned long args[MACH_TRAP_ARGS_MAX] = {};
	struct mach_space *space;
	u32 name, signal;

	if (!mach_trap_args(regs, args, nr_args))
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
		return mach_msg(space, args);
	case TRAP_MACH_MSG2:
		if (mach_is_64bit())
			return mach_msg2(space, args);
		break;
	case TRAP_SEMAPHORE_SIGNAL:
	case TRAP_SEMAPHORE_SIGNAL_ALL:
		return mach_semaphore_signal(space, args[0], nr == TRAP_SEMAPHORE_SIGNAL_ALL);
	case TRAP_SEMAPHORE_WAIT:
		return mach_semaphore_wait(space, args[0], NULL, NULL);
	case TRAP_SEMAPHORE_WAIT_SIGNAL:
		signal = args[1];
		return mach_semaphore_wait(space, args[0], &signal, NULL);
	case TRAP_SEMAPHORE_TIMEDWAIT:
		return timedwait(space, args[0], NULL, args[1], args[2]);
	case TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL:
		signal = args[1];
		return timedwait(space, args[0], &signal, args[2], args[3]);
	case TRAP_MACH_TIMEBASE_INFO:
		return timebase_info((void __user *)args[0]);
	case TRAP_TASK_NAME_FOR_PID:
	case TRAP_TASK_FOR_PID:
		return task_for_pid(space, args[0], args[1], (void __user *)args[2],
				    nr == TRAP_TASK_NAME_FOR_PID);
	case TRAP_PID_FOR_TASK:
		return pid_for_task(space, args[0], (void __user *)args[1]);
	case TRAP_SWTCH_PRI:
	case TRAP_SWTCH:
		yield();
		return 0;
	case TRAP_THREAD_SWITCH:
		return thread_switch(args[1], args[2]);
	case TRAP_MACH_WAIT_UNTIL:
		return mach_wait_until(time_arg(args));
	case TRAP_MK_TIMER_CREATE:
		return mach_timer_create(space);
	case TRAP_MK_TIMER_DESTROY:
		return mach_timer_destroy(space, args[0]);
	case TRAP_MK_TIMER_ARM:
		return mach_timer_arm(space, args[0], time_arg(&args[1]));
	case TRAP_MK_TIMER_CANCEL:
		return mach_timer_cancel(space, args[0], (void __user *)args[1]);
	case TRAP_VM_ALLOCATE ... TRAP_DYLD_NOTIFY_GET:
	case TRAP_VM_PROTECT ... TRAP_PORT_ALLOCATE:
	case TRAP_PORT_DEALLOCATE ... TRAP_PORT_DESTRUCT:
	case TRAP_PORT_GET_ATTRIBUTES ... TRAP_GENERATE_ACTIVITY_ID:
	case TRAP_THREAD_GET_SPECIAL_REPLY_PORT:
	case TRAP_HOST_CREATE_VOUCHER:
	case TRAP_VOUCHER_EXTRACT_RECIPE:
	case TRAP_EXCLAVES_CTL:
	case TRAP_PORT_TYPE ... TRAP_PORT_REQUEST_NOTIFICATION:
	case TRAP_MK_TIMER_ARM_LEEWAY:
		/* The 32-bit programs that are supported are older than these */
		if (mach_is_64bit())
			return mach_fast_trap(space, nr, args);
		break;
	}
	return no_trap(nr);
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
	for (i = 0; parent && i < NR_TASK_SPECIAL_PORTS; i++)
		inherits |= mach_right_valid(&parent->special[i]);
	if (inherits)
		/* Another thread may have asked for the port of the child already */
		space = mach_space_find(child->signal) ?: mach_space_create(child->signal);
	if (space) {
		if (mach_right_valid(&parent->bootstrap))
			space->bootstrap = mach_make_send(parent->bootstrap.port);
		for (i = 0; i < TASK_PORT_REGISTER_MAX; i++)
			if (mach_right_valid(&parent->registered[i]))
				space->registered[i] = mach_make_send(parent->registered[i].port);
		for (i = 0; i < NR_TASK_SPECIAL_PORTS; i++)
			if (mach_right_valid(&parent->special[i]) &&
			    i != TASK_RESOURCE_NOTIFY_PORT - TASK_ACCESS_PORT)
				space->special[i] = mach_make_send(parent->special[i].port);
	}
	mach_unlock();
}

/* The new program only gets the ports that a child would inherit */
static void mach_exec(void)
{
	struct mach_space *space;

	mach_lock();
	space = mach_space_find(current->signal);
	if (space)
		mach_space_clean(space);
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

static struct mach_space *current_space(void)
{
	struct mach_space *space;

	mach_lock();
	space = mach_space_find(current->signal);
	mach_unlock();
	return space;
}

static void mach_thread_exit(u32 port, u32 sem)
{
	struct mach_space *space = current_space();

	if (!space)
		return;
	if (port) {
		mach_lock();
		mach_port_deallocate(space, port);
		mach_unlock();
	}
	if (sem)
		mach_semaphore_signal(space, sem, false);
}

static struct pid *mach_thread_pid(u32 name)
{
	struct mach_space *space;
	struct mach_entry *entry;
	struct pid *pid = NULL;

	mach_lock();
	space = mach_space_find(current->signal);
	entry = space ? mach_entry_find(space, name) : NULL;
	if (entry && !IS_ERR_OR_NULL(entry->port) && entry->port->kind == MACH_PORT_THREAD)
		pid = get_pid(entry->port->thread);
	mach_unlock();
	return pid;
}

/* For a thread that starts */
static int mach_suspend_self(u32 name)
{
	struct mach_space *space;
	struct mach_entry *entry;
	int ret = -EINVAL;

	mach_lock();
	space = mach_space_find(current->signal);
	entry = space ? mach_entry_find(space, name) : NULL;
	if (entry && !IS_ERR_OR_NULL(entry->port) && entry->port->kind == MACH_PORT_THREAD &&
	    entry->port->thread == task_pid(current))
		ret = mach_thread_suspend(entry->port) ? -ENOMEM : 0;
	mach_unlock();
	return ret;
}

/* What a program can receive from, among what kevent() knows */
static int find_watched(struct mach_space *space, u32 name, struct mach_port **port)
{
	int err = mach_set_find(space, name, port);

	if (IS_ENABLED(CONFIG_DARWIN_MACOS11) && err == KERN_INVALID_RIGHT)
		*port = mach_port_find_receive(space, name, &err);
	return err;
}

static int mach_set_watch(u32 name, struct wait_queue_entry *wait, void **ret)
{
	struct mach_space *space;
	struct mach_port *set;
	int err;

	mach_lock();
	space = mach_space_find(current->signal);
	err = space ? find_watched(space, name, &set) : KERN_INVALID_NAME;
	if (!err) {
		mach_port_get(set);
		add_wait_queue(&set->receivers, wait);
		*ret = set;
	}
	mach_unlock();
	if (err)
		return err == KERN_INVALID_NAME ? -ENOENT : -EOPNOTSUPP;
	return 0;
}

static int mach_set_ready(void *watched, u32 name, u32 *ret, u32 *size)
{
	struct mach_port *set, *port;
	struct mach_space *space;
	int ready = -ENOENT;

	mach_lock();
	space = mach_space_find(current->signal);
	/* The name can have been used again */
	if (space && !find_watched(space, name, &set) && set == watched) {
		port = set->kind == MACH_PORT_SET ? mach_set_next(set) : set;
		ready = port && !list_empty(&port->messages);
		if (ready) {
			*ret = mach_port_name(space, port);
			*size = mach_message_size(list_first_entry(&port->messages,
								   struct mach_message, node));
		}
	}
	mach_unlock();
	return ready;
}

static void mach_set_unwatch(void *watched, struct wait_queue_entry *wait)
{
	struct mach_port *set = watched;

	remove_wait_queue(&set->receivers, wait);
	mach_port_put(set);
}

static int mach_session_port_name(s32 session, u32 *name)
{
	struct mach_space *space;
	struct mach_right right;
	struct mach_port *port;
	int ret = -ENOMEM;

	mach_lock();
	space = mach_space_current();
	port = space ? mach_session_port(session) : NULL;
	if (port) {
		right = mach_make_send(port);
		if (!mach_right_insert(space, &right, name))
			ret = 0;
		else
			mach_right_drop(&right);
	}
	mach_unlock();
	return ret;
}

static int mach_port_session(u32 name, s32 *session)
{
	struct mach_space *space;
	struct mach_entry *entry;
	int ret = -EINVAL;

	mach_lock();
	space = mach_space_find(current->signal);
	entry = space ? mach_entry_find(space, name) : NULL;
	if (entry && entry->port && entry->port->kind == MACH_PORT_SESSION) {
		*session = entry->port->session;
		ret = 0;
	}
	mach_unlock();
	return ret;
}

static int mach_file_port(struct file *file, u32 *name)
{
	struct mach_port *port = NULL;
	struct mach_space *space;
	int ret = -EAGAIN;

	mach_lock();
	space = mach_space_current();
	if (space)
		port = mach_port_alloc(MACH_PORT_FILE);
	if (port) {
		port->file = get_file(file);
		*name = mach_give_send(space, port);
		ret = *name ? 0 : -EINVAL;
		mach_port_put(port);
	}
	mach_unlock();
	return ret;
}

static struct file *mach_port_file(u32 name)
{
	struct mach_space *space;
	struct mach_entry *entry;
	struct file *file = NULL;

	mach_lock();
	space = mach_space_find(current->signal);
	entry = space ? mach_entry_find(space, name) : NULL;
	if (entry && entry->port && entry->port->kind == MACH_PORT_FILE)
		file = get_file(entry->port->file);
	mach_unlock();
	return file;
}

static const struct darwin_mach_ops mach_ops = {
	.owner		= THIS_MODULE,
	.trap		= mach_trap,
	.fork		= mach_fork,
	.release	= mach_release,
	.exec		= mach_exec,
	.semwait	= mach_semwait,
	.session_port	= mach_session_port_name,
	.port_session	= mach_port_session,
	.file_port	= mach_file_port,
	.port_file	= mach_port_file,
	.thread_exit	= mach_thread_exit,
	.thread_pid	= mach_thread_pid,
	.thread_suspend	= mach_suspend_self,
	.set_watch	= mach_set_watch,
	.set_ready	= mach_set_ready,
	.set_unwatch	= mach_set_unwatch,
};

static int __init mach_init(void)
{
	int ret = mach_timer_init();

	if (ret)
		return ret;
	ret = mach_port_init();
	if (ret)
		goto exit_timer;
	ret = darwin_mach_register(&mach_ops);
	if (ret)
		goto exit_port;
	return 0;

exit_port:
	mach_port_exit();
exit_timer:
	mach_timer_exit();
	return ret;
}
module_init(mach_init);

static void __exit mach_exit(void)
{
	/* No callback is in progress: each holds a reference on the module */
	darwin_mach_unregister(&mach_ops);
	mach_port_exit();
	mach_timer_exit();
}
module_exit(mach_exit);

MODULE_DESCRIPTION("Mach traps for Darwin processes");
MODULE_LICENSE("GPL");
