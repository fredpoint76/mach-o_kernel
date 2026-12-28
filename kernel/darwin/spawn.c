// SPDX-License-Identifier: GPL-2.0
/*
 * posix_spawn(): create a process that runs another program, or replace the
 * program of the current one, after some actions.
 *
 * Differences with XNU:
 *  - Mach ports cannot be given to the new program.
 *  - The preferred architecture of a universal binary is ignored, and so is what
 *    to do when memory is short.
 */
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/personality.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include <uapi/linux/close_range.h>
#include <uapi/linux/wait.h>

#include <asm/darwin.h>

#include "internal.h"

#define SPAWN_RESETIDS		0x0001
#define SPAWN_SETPGROUP		0x0002
#define SPAWN_SETSIGDEF		0x0004
#define SPAWN_SETSIGMASK	0x0008
#define SPAWN_SETEXEC		0x0040
#define SPAWN_START_SUSPENDED	0x0080
#define SPAWN_DISABLE_ASLR	0x0100
#define SPAWN_SETSID		0x0400	/* since macOS 10.15 */
#define SPAWN_CLOEXEC_DEFAULT	0x4000

enum { ACTION_OPEN, ACTION_CLOSE, ACTION_DUP2, ACTION_INHERIT };

#define DARWIN_NR_open		5
#define DARWIN_NR_close		6
#define DARWIN_NR_dup2		90
#define DARWIN_NR_fcntl		92

/* The start of the attributes. Pointers come later. */
struct darwin_spawnattr {
	s16	flags;
	u32	sigdefault;
	u32	sigmask;
	s32	pgroup;
};

struct darwin_spawn_action {
	s32	type;
	s32	fd;
	s32	oflag;			/* the new descriptor for dup2() */
	u16	mode;
	char	path[1024];
};
static_assert(sizeof(struct darwin_spawn_action) == 1040);

struct darwin_spawn_actions {
	s32	alloc;
	s32	count;
	struct darwin_spawn_action action[];
};

/* Sizes, each followed by an address */
struct darwin_spawn_desc {
	u64	attr_size;
	u64	attr;
	u64	actions_size;
	u64	actions;
	u64	ports_size;
	u64	ports;
};

struct spawn {
	refcount_t		ref;	/* a killed parent does not wait */
	bool			abi32;
	u64			path;
	u64			argv;
	u64			envp;
	u64			actions;	/* in user space */
	int			nr_actions;
	struct darwin_spawnattr	attr;
	int			ret;
};

static void __user *user_ptr(u64 arg)
{
	return (void __user *)(unsigned long)arg;
}

static void spawn_put(struct spawn *spawn)
{
	if (refcount_dec_and_test(&spawn->ref))
		kfree(spawn);
}

static s64 darwin_syscall(struct spawn *spawn, unsigned int nr, u64 a, u64 b, u64 c)
{
	struct darwin_call call = {
		.nr	= nr,
		.abi32	= spawn->abi32,
		.args	= { a, b, c },
	};

	return darwin_sysent_lookup(nr)->fn(&call);
}

#define LINUX_SYSCALL(spawn, name32, name64, ...)				\
	darwin_linux_syscall((spawn)->abi32,					\
			     (spawn)->abi32 ? DARWIN_NR32(name32) : DARWIN_NR64(name64), \
			     (const u64[DARWIN_MAX_ARGS]) { __VA_ARGS__ })

static u64 action_addr(struct spawn *spawn, int i)
{
	return spawn->actions + offsetof(struct darwin_spawn_actions, action[i]);
}

/* The path stays in user memory, which a new process still shares */
static int get_action(struct spawn *spawn, int i, struct darwin_spawn_action *action)
{
	return copy_from_user(action, user_ptr(action_addr(spawn, i)),
			      offsetof(struct darwin_spawn_action, path)) ? -EFAULT : 0;
}

static int spawn_open(struct spawn *spawn, int i, const struct darwin_spawn_action *action)
{
	u64 path = action_addr(spawn, i) + offsetof(struct darwin_spawn_action, path);
	s64 fd = darwin_syscall(spawn, DARWIN_NR_open, path, action->oflag, action->mode & 0777);
	s64 ret;

	if (fd < 0 || fd == action->fd)
		return min(fd, 0);
	ret = darwin_syscall(spawn, DARWIN_NR_dup2, fd, action->fd, 0);
	darwin_syscall(spawn, DARWIN_NR_close, fd, 0, 0);
	return min(ret, 0);
}

static int spawn_inherit(struct spawn *spawn, int fd)
{
	return min(darwin_syscall(spawn, DARWIN_NR_fcntl, fd, DARWIN_F_SETFD, 0), 0);
}

static int spawn_file_actions(struct spawn *spawn)
{
	struct darwin_spawn_action action = {};
	int ret;

	for (int i = 0; i < spawn->nr_actions; i++) {
		ret = get_action(spawn, i, &action);
		if (ret)
			return ret;
		switch (action.type) {
		case ACTION_OPEN:
			ret = spawn_open(spawn, i, &action);
			break;
		case ACTION_CLOSE:
			ret = darwin_syscall(spawn, DARWIN_NR_close, action.fd, 0, 0);
			break;
		case ACTION_DUP2:
			ret = darwin_syscall(spawn, DARWIN_NR_dup2, action.fd, action.oflag, 0);
			break;
		case ACTION_INHERIT:
			ret = spawn_inherit(spawn, action.fd);
			break;
		default:
			ret = -EINVAL;
		}
		if (ret < 0)
			return ret;
	}
	if (!(spawn->attr.flags & SPAWN_CLOEXEC_DEFAULT))
		return 0;

	/* Only the descriptors that were named remain */
	ret = LINUX_SYSCALL(spawn, close_range, close_range, 0, UINT_MAX, CLOSE_RANGE_CLOEXEC);
	for (int i = 0; !ret && i < spawn->nr_actions; i++) {
		ret = get_action(spawn, i, &action);
		if (ret || action.type == ACTION_CLOSE)
			continue;
		/* One that a later action has closed does not matter */
		spawn_inherit(spawn, action.type == ACTION_DUP2 ? action.oflag : action.fd);
	}
	return ret;
}

static int spawn_reset_ids(struct spawn *spawn)
{
	u32 gid = from_kgid_munged(current_user_ns(), current_gid());
	u32 uid = from_kuid_munged(current_user_ns(), current_uid());
	int ret = LINUX_SYSCALL(spawn, setresgid32, setresgid, gid, gid, gid);

	return ret ?: LINUX_SYSCALL(spawn, setresuid32, setresuid, uid, uid, uid);
}

static void spawn_signals(const struct darwin_spawnattr *attr)
{
	sigset_t set;

	if (attr->flags & SPAWN_SETSIGMASK) {
		darwin_to_linux_sigset(&set, attr->sigmask);
		set_current_blocked(&set);
	}
	if (attr->flags & SPAWN_SETSIGDEF) {
		darwin_to_linux_sigset(&set, attr->sigdefault);
		guard(spinlock_irq)(&current->sighand->siglock);
		/* exec has already dealt with those that had a handler */
		for (int sig = 1; sig <= _NSIG; sig++)
			if (sigismember(&set, sig))
				current->sighand->action[sig - 1].sa.sa_handler = SIG_DFL;
	}
}

/* In the process that gets the new program */
static int spawn_exec(struct spawn *spawn)
{
	const struct darwin_spawnattr attr = spawn->attr;
	int ret;

	ret = spawn_file_actions(spawn);
	if (!ret && (attr.flags & SPAWN_SETPGROUP))
		ret = LINUX_SYSCALL(spawn, setpgid, setpgid, 0, attr.pgroup);
	if (!ret && DARWIN_MACOS11 && (attr.flags & SPAWN_SETSID))
		ret = min(ksys_setsid(), 0);
	if (!ret && (attr.flags & SPAWN_RESETIDS))
		ret = spawn_reset_ids(spawn);
	if (ret)
		return ret;
	if (attr.flags & SPAWN_DISABLE_ASLR)
		current->personality |= ADDR_NO_RANDOMIZE;

	ret = LINUX_SYSCALL(spawn, execve, execve, spawn->path, spawn->argv, spawn->envp);
	if (ret)
		return ret;

	spawn_signals(&attr);
	if (attr.flags & SPAWN_START_SUSPENDED)
		send_sig(SIGSTOP, current, 1);
	return 0;
}

static int spawn_child(void *data)
{
	struct spawn *spawn = data;
	int ret = spawn_exec(spawn);

	/* The parent waits until this has a program or exits */
	if (ret)
		WRITE_ONCE(spawn->ret, ret);
	spawn_put(spawn);
	if (ret)
		do_group_exit(127 << 8);
	return 0;
}

/* Returns the process, once it has its program */
static s64 spawn_process(struct spawn *spawn)
{
	/*
	 * As for vfork(). exec sets the exit signal: until then no one is told of
	 * the process, nor can wait() find it, so that it can fail in silence.
	 */
	struct kernel_clone_args args = {
		.flags	= CLONE_VM | CLONE_VFORK,
		.fn	= spawn_child,
		.fn_arg	= spawn,
	};
	pid_t pid;
	int ret;

	refcount_inc(&spawn->ref);
	pid = kernel_clone(&args);
	if (pid < 0) {
		spawn_put(spawn);
		return pid;
	}
	ret = READ_ONCE(spawn->ret);
	if (ret) {
		kernel_wait4(pid, NULL, __WALL, NULL);
		return ret;
	}
	return pid;
}

static int get_desc(struct darwin_spawn_desc *desc, u64 uaddr, bool abi32)
{
	u32 desc32[6];

	if (!uaddr)
		return 0;
	if (!abi32)
		return copy_from_user(desc, user_ptr(uaddr), sizeof(*desc)) ? -EFAULT : 0;
	if (copy_from_user(desc32, user_ptr(uaddr), sizeof(desc32)))
		return -EFAULT;
	*desc = (struct darwin_spawn_desc) {
		.attr_size	= desc32[0],
		.attr		= desc32[1],
		.actions_size	= desc32[2],
		.actions	= desc32[3],
		.ports_size	= desc32[4],
		.ports		= desc32[5],
	};
	return 0;
}

static int get_attributes(struct spawn *spawn, u64 uaddr)
{
	struct darwin_spawn_desc desc = {};
	struct darwin_spawn_actions head;
	int ret = get_desc(&desc, uaddr, spawn->abi32);

	if (ret)
		return ret;
	if (desc.attr_size &&
	    copy_from_user(&spawn->attr, user_ptr(desc.attr), sizeof(spawn->attr)))
		return -EFAULT;
	if (desc.actions_size) {
		if (desc.actions_size < struct_size(&head, action, 1))
			return -EINVAL;
		if (copy_from_user(&head, user_ptr(desc.actions), sizeof(head)))
			return -EFAULT;
		if (head.count < 0 || head.count > rlimit(RLIMIT_NOFILE) ||
		    desc.actions_size < struct_size(&head, action, head.count))
			return -EINVAL;
		spawn->actions = desc.actions;
		spawn->nr_actions = head.count;
	}
	if (desc.ports_size) {
		pr_debug_ratelimited("%s[%d]: ports given to posix_spawn()\n",
				     current->comm, task_pid_nr(current));
		return -EOPNOTSUPP;
	}
	return 0;
}

/* posix_spawn(int *pid, const char *path, const struct desc *, char **argv, char **envp) */
s64 darwin_posix_spawn(struct darwin_call *call)
{
	struct spawn *spawn = kzalloc_obj(*spawn, GFP_KERNEL_ACCOUNT);
	s64 ret;

	if (!spawn)
		return -ENOMEM;
	refcount_set(&spawn->ref, 1);
	spawn->abi32 = call->abi32;
	spawn->path = call->args[1];
	spawn->argv = call->args[3];
	spawn->envp = call->args[4];

	ret = get_attributes(spawn, call->args[2]);
	if (!ret && (spawn->attr.flags & SPAWN_SETEXEC)) {
		ret = spawn_exec(spawn);
		/* On success the registers belong to the new program */
		call->keep_regs = !ret;
	} else if (!ret) {
		ret = spawn_process(spawn);
		if (ret > 0) {
			/* As on XNU, a wrong address is not an error */
			if (call->args[0] &&
			    put_user((s32)ret, (s32 __user *)user_ptr(call->args[0])))
				pr_debug_ratelimited("posix_spawn(): no place for the process\n");
			ret = 0;
		}
	}
	spawn_put(spawn);
	return ret;
}
