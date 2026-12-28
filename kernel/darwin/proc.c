// SPDX-License-Identifier: GPL-2.0
/* proc_info(): what Darwin programs ask about processes, through libproc. */
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/string.h>
#include <linux/time.h>
#include <linux/timekeeping.h>
#include <linux/tty.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include <asm/darwin.h>

#include "internal.h"

#define PROC_INFO_PIDINFO	2
#define PROC_INFO_SETCONTROL	5

/* Of the latter */
#define PROC_SELFSET_PCONTROL	1	/* what to do when memory is short */
#define PROC_SELFSET_THREADNAME	2
#define PCONTROL_MAX		3
#define DARWIN_MAXTHREADNAMESIZE 64

#define PROC_PIDTBSDINFO	3
#define PROC_PIDPATHINFO	11
#define PROC_PIDT_SHORTBSDINFO	13
#define PROC_PIDUNIQIDENTIFIERINFO 17

#define PROC_FLAG_SYSTEM	0x0001
#define PROC_FLAG_TRACED	0x0002
#define PROC_FLAG_INEXIT	0x0004
#define PROC_FLAG_PPWAIT	0x0008
#define PROC_FLAG_LP64		0x0010
#define PROC_FLAG_SLEADER	0x0020
#define PROC_FLAG_CTTY		0x0040
#define PROC_FLAG_CONTROLT	0x0080
#define PROC_FLAG_EXEC		0x4000

/* A process that runs or sleeps is SRUN: only its threads tell more */
#define SRUN			2
#define SSTOP			4
#define SZOMB			5

struct proc_bsdinfo {
	u32	flags;
	u32	status;
	u32	xstatus;
	u32	pid;
	u32	ppid;
	u32	uid;
	u32	gid;
	u32	ruid;
	u32	rgid;
	u32	svuid;
	u32	svgid;
	u32	reserved;
	char	comm[16];
	char	name[32];
	u32	nfiles;
	u32	pgid;
	u32	pjobc;
	u32	tdev;
	u32	tpgid;
	s32	nice;
	u64	start_sec;
	u64	start_usec;
};
static_assert(sizeof(struct proc_bsdinfo) == 136);

struct proc_bsdshortinfo {
	u32	pid;
	u32	ppid;
	u32	pgid;
	u32	status;
	char	comm[16];
	u32	flags;
	u32	uid;
	u32	gid;
	u32	ruid;
	u32	rgid;
	u32	svuid;
	u32	svgid;
	u32	reserved;
};
static_assert(sizeof(struct proc_bsdshortinfo) == 64);

/* The identifiers are those that the caller sees in its namespaces */
static void fill_credentials(struct proc_bsdinfo *info, const struct cred *cred)
{
	struct user_namespace *ns = current_user_ns();

	info->uid = from_kuid_munged(ns, cred->euid);
	info->gid = from_kgid_munged(ns, cred->egid);
	info->ruid = from_kuid_munged(ns, cred->uid);
	info->rgid = from_kgid_munged(ns, cred->gid);
	info->svuid = from_kuid_munged(ns, cred->suid);
	info->svgid = from_kgid_munged(ns, cred->sgid);
}

static void fill_terminal(struct proc_bsdinfo *info, struct task_struct *task)
{
	struct signal_struct *sig = task->signal;
	unsigned long flags;

	if (!lock_task_sighand(task, &flags))
		return;
	if (sig->leader)
		info->flags |= PROC_FLAG_SLEADER;
	if (sig->tty) {
		struct pid *pgrp = tty_get_pgrp(sig->tty);

		info->flags |= PROC_FLAG_CTTY | PROC_FLAG_CONTROLT;
		info->tdev = darwin_dev(tty_devnum(sig->tty));
		info->tpgid = pid_vnr(pgrp);
		put_pid(pgrp);
	}
	unlock_task_sighand(task, &flags);
}

static void fill_bsdinfo(struct proc_bsdinfo *info, struct task_struct *task)
{
	struct timespec64 start;

	info->pid = task_tgid_vnr(task);
	scoped_guard(rcu) {
		info->ppid = task_tgid_vnr(rcu_dereference(task->real_parent));
		info->pgid = task_pgrp_vnr(task);
		fill_credentials(info, __task_cred(task));
	}

	info->status = SRUN;
	if (READ_ONCE(task->exit_state)) {
		info->status = SZOMB;
		info->xstatus = linux_to_darwin_wait_status(task->exit_code);
	} else if (task_is_stopped_or_traced(task)) {
		info->status = SSTOP;
	}

	if (task->flags & PF_KTHREAD)
		info->flags |= PROC_FLAG_SYSTEM;
	else if (darwin_task_is_64bit(task))
		info->flags |= PROC_FLAG_LP64;
	if (task->ptrace)
		info->flags |= PROC_FLAG_TRACED;
	if (task->flags & PF_EXITING)
		info->flags |= PROC_FLAG_INEXIT;
	if (!(task->flags & PF_FORKNOEXEC))
		info->flags |= PROC_FLAG_EXEC;

	scoped_guard(task_lock, task) {
		if (task->vfork_done)
			info->flags |= PROC_FLAG_PPWAIT;
		if (task->files) {
			guard(rcu)();
			info->nfiles = files_fdtable(task->files)->max_fds;
		}
	}
	fill_terminal(info, task);

	/* Darwin has two names: the second one is only longer */
	get_task_comm(info->comm, task);
	strscpy(info->name, info->comm);
	info->nice = task_nice(task);

	getboottime64(&start);
	start = timespec64_add(start, ns_to_timespec64(task->start_boottime));
	info->start_sec = start.tv_sec;
	info->start_usec = start.tv_nsec / NSEC_PER_USEC;
}

/* As XNU does. /proc tells the same to anyone. */
static bool may_get_bsdinfo(struct task_struct *task)
{
	guard(rcu)();
	return uid_eq(current_euid(), __task_cred(task)->euid) || capable(CAP_SYS_PTRACE);
}

static s64 get_bsdinfo(struct darwin_call *call, struct task_struct *task)
{
	void __user *buf = (void __user *)(unsigned long)call->args[4];
	struct proc_bsdinfo info = {};
	struct proc_bsdshortinfo brief = {};

	/* Unless asked for, a process that has exited is not one */
	if (!call->args[3] && READ_ONCE(task->exit_state))
		return -ESRCH;

	if (call->args[2] == PROC_PIDTBSDINFO) {
		if (!may_get_bsdinfo(task))
			return -EPERM;
		fill_bsdinfo(&info, task);
		return copy_to_user(buf, &info, sizeof(info)) ? -EFAULT : sizeof(info);
	}

	fill_bsdinfo(&info, task);
	brief.pid = info.pid;
	brief.ppid = info.ppid;
	brief.pgid = info.pgid;
	brief.status = info.status;
	strscpy(brief.comm, info.comm);
	/* These two are only in the other one */
	brief.flags = info.flags & ~(PROC_FLAG_SLEADER | PROC_FLAG_CTTY);
	brief.uid = info.uid;
	brief.gid = info.gid;
	brief.ruid = info.ruid;
	brief.rgid = info.rgid;
	brief.svuid = info.svuid;
	brief.svgid = info.svgid;
	return copy_to_user(buf, &brief, sizeof(brief)) ? -EFAULT : sizeof(brief);
}

/* What tells a process from another one that had the same pid */
struct proc_uniqidentifierinfo {
	u8	uuid[16];		/* of the program, unknown here */
	u64	id;
	u64	parent_id;
	s32	version;
	u32	reserved1;
	u64	reserved2;
	u64	reserved3;
};

static_assert(sizeof(struct proc_uniqidentifierinfo) == 56);

static s64 get_unique_ids(struct darwin_call *call, struct task_struct *task)
{
	struct proc_uniqidentifierinfo info = {};
	struct pid *pid;

	scoped_guard(rcu) {
		pid = task_tgid(task);
		if (!pid)
			return -ESRCH;
		info.id = pid->ino;
		info.version = darwin_pid_version(task);
		pid = task_tgid(rcu_dereference(task->real_parent));
		if (pid)
			info.parent_id = pid->ino;
	}
	return copy_to_user((void __user *)(unsigned long)call->args[4], &info, sizeof(info)) ?
		-EFAULT : sizeof(info);
}

/* The path of the program */
static s64 get_program_path(struct darwin_call *call, struct task_struct *task)
{
	struct file *exe;
	s64 ret;

	/* As for /proc/<pid>/exe */
	if (!ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS))
		return -EPERM;
	exe = get_task_exe_file(task);
	if (!exe)
		return -ESRCH;
	ret = darwin_put_path(&exe->f_path, call->args[4]);
	fput(exe);
	return ret;
}

static s64 set_control(struct darwin_call *call)
{
	/* Cut to what Linux has room for. User space has it all. */
	char name[TASK_COMM_LEN] = {};
	u32 size = call->args[5];

	if ((pid_t)call->args[1] != task_tgid_vnr(current))
		return -EINVAL;
	switch ((int)call->args[2]) {
	case PROC_SELFSET_PCONTROL:
		return (u32)call->args[3] > PCONTROL_MAX ? -EINVAL : 0;
	case PROC_SELFSET_THREADNAME:
		if (size >= DARWIN_MAXTHREADNAMESIZE)
			return -ENAMETOOLONG;
		if (copy_from_user(name, (void __user *)(unsigned long)call->args[4],
				   min(size, sizeof(name) - 1)))
			return -EFAULT;
		set_task_comm(current, name);
		return 0;
	}
	return -EINVAL;
}

/* proc_info(int call, int pid, int flavor, u64 arg, void *buf, int size) */
s64 darwin_proc_info(struct darwin_call *call)
{
	int flavor = call->args[2], size = call->args[5], min;
	struct task_struct *task;
	s64 ret;

	if ((int)call->args[0] == PROC_INFO_SETCONTROL)
		return set_control(call);
	if ((int)call->args[0] != PROC_INFO_PIDINFO)
		return -EINVAL;
	switch (flavor) {
	case PROC_PIDTBSDINFO:
		min = sizeof(struct proc_bsdinfo);
		break;
	case PROC_PIDPATHINFO:
		min = DARWIN_MAXPATHLEN;
		break;
	case PROC_PIDT_SHORTBSDINFO:
		min = sizeof(struct proc_bsdshortinfo);
		break;
	case PROC_PIDUNIQIDENTIFIERINFO:
		min = sizeof(struct proc_uniqidentifierinfo);
		break;
	default:
		return -EINVAL;
	}
	if (size < min)
		return -ENOMEM;
	if (flavor == PROC_PIDPATHINFO && size > 4 * DARWIN_MAXPATHLEN)
		return -EOVERFLOW;

	task = find_get_task_by_vpid(call->args[1]);
	if (!task)
		return -ESRCH;
	if (!thread_group_leader(task))
		ret = -ESRCH;
	else if (flavor == PROC_PIDPATHINFO)
		ret = get_program_path(call, task);
	else if (flavor == PROC_PIDUNIQIDENTIFIERINFO)
		ret = get_unique_ids(call, task);
	else
		ret = get_bsdinfo(call, task);
	put_task_struct(task);
	return ret;
}
