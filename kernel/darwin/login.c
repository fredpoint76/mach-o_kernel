// SPDX-License-Identifier: GPL-2.0
/*
 * Who has logged in: the name of getlogin(), and the audit sessions, which group
 * the processes of a login. Nothing is audited.
 *
 * Child processes and new programs inherit both. A structure does not change once
 * it is in use: a process that sets something gets its own.
 *
 * Differences with XNU:
 *  - setlogin() is for the process and its future children, not for all those of
 *    the session of setsid().
 *  - setaudit_addr() with the number of an existing session changes what the
 *    current process says of it, not the other processes.
 */
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/hash.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "internal.h"

#define DARWIN_MAXLOGNAME	255

#define DARWIN_AU_IPv4		4
#define DARWIN_AU_IPv6		16
#define DARWIN_AU_DEFAUDITSID	0
#define DARWIN_AU_ASSIGN_ASID	(-1)
/* Above any process number */
#define DARWIN_ASID_MIN		100000

struct darwin_auditinfo_addr {
	u32	auid;
	u32	mask[2];		/* success, failure */
	s32	port;
	u32	type;
	u32	addr[4];
	s32	asid;
	u64	flags;
};
static_assert(sizeof(struct darwin_auditinfo_addr) == 48);

struct darwin_auditinfo {
	u32	auid;
	u32	mask[2];
	s32	port;
	u32	addr;
	s32	asid;
};

struct darwin_login {
	refcount_t			ref;
	struct list_head		link;
	struct darwin_auditinfo_addr	audit;
	char				name[DARWIN_MAXLOGNAME + 1];
};

/* Protects the list, the numbers, and the pointer of each process */
static DEFINE_SPINLOCK(login_lock);
static LIST_HEAD(logins);
static u32 next_asid = DARWIN_ASID_MIN;

static void __user *user_ptr(u64 arg)
{
	return (void __user *)(unsigned long)arg;
}

static void login_put_locked(struct darwin_login *login)
{
	if (login && refcount_dec_and_test(&login->ref)) {
		list_del(&login->link);
		kfree(login);
	}
}

void darwin_login_fork(struct task_struct *child)
{
	guard(spinlock_irq)(&login_lock);
	child->signal->darwin_login = current->signal->darwin_login;
	if (child->signal->darwin_login)
		refcount_inc(&child->signal->darwin_login->ref);
}

/* Can be called from softirq context, once nothing uses @sig */
void darwin_login_free(struct signal_struct *sig)
{
	if (!sig->darwin_login)
		return;
	guard(spinlock_irqsave)(&login_lock);
	login_put_locked(sig->darwin_login);
}

static void login_copy(struct darwin_login *to)
{
	const struct darwin_login *from = current->signal->darwin_login;

	if (from) {
		to->audit = from->audit;
		memcpy(to->name, from->name, sizeof(to->name));
	} else {
		to->audit = (struct darwin_auditinfo_addr) {
			.auid = -1,
			.type = DARWIN_AU_IPv4,
			.asid = DARWIN_AU_DEFAUDITSID,
		};
	}
}

static struct darwin_login *login_alloc(void)
{
	struct darwin_login *login = kzalloc_obj(*login, GFP_KERNEL_ACCOUNT);

	if (login)
		refcount_set(&login->ref, 1);
	return login;
}

/* The most recent audit information comes first: @renamed if it is not new */
static void login_set_locked(struct darwin_login *login, bool renamed)
{
	struct darwin_login *old = current->signal->darwin_login;

	list_add(&login->link, renamed && old ? &old->link : &logins);
	login_put_locked(old);
	current->signal->darwin_login = login;
}

/* getlogin(char *name, unsigned int size) */
s64 darwin_getlogin(struct darwin_call *call)
{
	u32 size = min_t(u32, call->args[1], DARWIN_MAXLOGNAME);
	char name[DARWIN_MAXLOGNAME + 1] = {};

	scoped_guard(spinlock_irq, &login_lock) {
		if (current->signal->darwin_login)
			memcpy(name, current->signal->darwin_login->name, sizeof(name));
	}
	return copy_to_user(user_ptr(call->args[0]), name, size) ? -EFAULT : 0;
}

s64 darwin_setlogin(struct darwin_call *call)
{
	char name[DARWIN_MAXLOGNAME + 1] = {};
	struct darwin_login *login;
	long len;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	len = strncpy_from_user(name, user_ptr(call->args[0]), DARWIN_MAXLOGNAME - 1);
	if (len < 0)
		return len;
	if (len == DARWIN_MAXLOGNAME - 1)
		return -EINVAL;

	login = login_alloc();
	if (!login)
		return -ENOMEM;
	guard(spinlock_irq)(&login_lock);
	login_copy(login);
	strscpy_pad(login->name, name);
	login_set_locked(login, true);
	return 0;
}

/* Only for those who can set it */
static void hide_mask(struct darwin_auditinfo_addr *audit)
{
	if (!capable(CAP_AUDIT_CONTROL))
		audit->mask[0] = audit->mask[1] = ~0;
}

static void get_audit(struct darwin_auditinfo_addr *audit)
{
	struct darwin_login login;

	scoped_guard(spinlock_irq, &login_lock)
		login_copy(&login);
	*audit = login.audit;
	hide_mask(audit);
}

void darwin_audit_ids(u32 *auid, s32 *asid)
{
	const struct darwin_login *login;

	guard(spinlock_irq)(&login_lock);
	login = current->signal->darwin_login;
	*auid = login ? login->audit.auid : -1;
	*asid = login ? login->audit.asid : DARWIN_AU_DEFAUDITSID;
}
EXPORT_SYMBOL_GPL(darwin_audit_ids);

/*
 * Like the start time, this tells apart processes that had the same pid one after
 * the other. Like self_exec_id, it changes with the program. libxpc stops the
 * program if it is negative.
 */
u32 darwin_pid_version(struct task_struct *task)
{
	const struct task_struct *leader;

	guard(rcu)();
	leader = task->group_leader;

	return ((hash_64(leader->start_time, 32) + (u32)READ_ONCE(leader->self_exec_id)) &
		S32_MAX) ?: 1;
}
EXPORT_SYMBOL_GPL(darwin_pid_version);

/* A number of -1 or 0 is for a new session, and is replaced */
static int set_audit(struct darwin_auditinfo_addr *audit)
{
	struct darwin_login *login;

	if (!capable(CAP_AUDIT_CONTROL))
		return -EPERM;
	login = login_alloc();
	if (!login)
		return -ENOMEM;

	guard(spinlock_irq)(&login_lock);
	if (audit->asid == DARWIN_AU_ASSIGN_ASID || audit->asid == DARWIN_AU_DEFAUDITSID) {
		audit->asid = next_asid++;
		if (next_asid == (u32)DARWIN_AU_ASSIGN_ASID)
			next_asid = DARWIN_ASID_MIN;
	}
	login_copy(login);
	login->audit = *audit;
	login_set_locked(login, false);
	return 0;
}

s64 darwin_getauid(struct darwin_call *call)
{
	struct darwin_auditinfo_addr audit;

	get_audit(&audit);
	return put_user(audit.auid, (u32 __user *)user_ptr(call->args[0]));
}

s64 darwin_setauid(struct darwin_call *call)
{
	struct darwin_auditinfo_addr audit;
	u32 auid;

	if (get_user(auid, (u32 __user *)user_ptr(call->args[0])))
		return -EFAULT;
	get_audit(&audit);
	audit.auid = auid;
	return set_audit(&audit);
}

s64 darwin_getaudit(struct darwin_call *call)
{
	struct darwin_auditinfo_addr audit;
	struct darwin_auditinfo info;

	get_audit(&audit);
	if (audit.type == DARWIN_AU_IPv6)
		return -ERANGE;
	info = (struct darwin_auditinfo) {
		.auid = audit.auid,
		.mask = { audit.mask[0], audit.mask[1] },
		.port = audit.port,
		.addr = audit.addr[0],
		.asid = audit.asid,
	};
	return copy_to_user(user_ptr(call->args[0]), &info, sizeof(info)) ? -EFAULT : 0;
}

s64 darwin_setaudit(struct darwin_call *call)
{
	struct darwin_auditinfo_addr audit;
	struct darwin_auditinfo info;
	bool assign;
	int ret;

	if (copy_from_user(&info, user_ptr(call->args[0]), sizeof(info)))
		return -EFAULT;
	get_audit(&audit);
	audit = (struct darwin_auditinfo_addr) {
		.auid = info.auid,
		.mask = { info.mask[0], info.mask[1] },
		.port = info.port,
		.type = DARWIN_AU_IPv4,
		.addr = { info.addr },
		.asid = info.asid,
		.flags = audit.flags,
	};
	assign = info.asid == DARWIN_AU_ASSIGN_ASID || info.asid == DARWIN_AU_DEFAUDITSID;
	ret = set_audit(&audit);
	if (ret || !assign)
		return ret;
	info.asid = audit.asid;
	return copy_to_user(user_ptr(call->args[0]), &info, sizeof(info)) ? -EFAULT : 0;
}

s64 darwin_getaudit_addr(struct darwin_call *call)
{
	struct darwin_auditinfo_addr audit;
	size_t size = min_t(u32, call->args[1], sizeof(audit));

	get_audit(&audit);
	return copy_to_user(user_ptr(call->args[0]), &audit, size) ? -EFAULT : 0;
}

s64 darwin_setaudit_addr(struct darwin_call *call)
{
	struct darwin_auditinfo_addr audit = {};
	size_t size = min_t(u32, call->args[1], sizeof(audit));
	bool assign;
	int ret;

	if (copy_from_user(&audit, user_ptr(call->args[0]), size))
		return -EFAULT;
	if (audit.type != DARWIN_AU_IPv4 && audit.type != DARWIN_AU_IPv6)
		return -EINVAL;
	assign = audit.asid == DARWIN_AU_ASSIGN_ASID || audit.asid == DARWIN_AU_DEFAUDITSID;
	ret = set_audit(&audit);
	if (ret || !assign)
		return ret;
	/* The program wants to know its number */
	return copy_to_user(user_ptr(call->args[0]), &audit, size) ? -EFAULT : 0;
}

/*
 * A session can be given as a Mach port. The number of the session is all that
 * the Mach side has to know.
 */
static int session_port(s32 asid, u32 *name)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	int ret = -EOPNOTSUPP;

	if (!ops)
		return ret;
	if (ops->session_port)
		ret = ops->session_port(asid, name);
	module_put(ops->owner);
	return ret;
}

static s32 current_asid(void)
{
	struct darwin_auditinfo_addr audit;

	get_audit(&audit);
	return audit.asid;
}

/* The default session has no port */
s64 darwin_audit_session_self(struct darwin_call *call)
{
	s32 asid = current_asid();
	u32 name;
	int ret;

	if (asid == DARWIN_AU_DEFAUDITSID)
		return -EINVAL;
	ret = session_port(asid, &name);
	return ret ?: name;
}

static struct darwin_login *find_session_locked(s32 asid)
{
	struct darwin_login *login;

	list_for_each_entry(login, &logins, link)
		if (login->audit.asid == asid && asid != DARWIN_AU_DEFAUDITSID)
			return login;
	return NULL;
}

#define AUDITON_GETSINFO_ADDR	32

/*
 * auditon(int cmd, void *data, int length)
 *
 * Only to look up a session by its number, which anyone can do. Processes can
 * say different things of the same session: the last one to have changed it is
 * right.
 */
s64 darwin_auditon(struct darwin_call *call)
{
	void __user *data = user_ptr(call->args[1]);
	struct darwin_auditinfo_addr audit;
	const struct darwin_login *session;

	if (call->args[0] != AUDITON_GETSINFO_ADDR)
		return -ENOSYS;
	if ((int)call->args[2] != sizeof(audit))
		return -EINVAL;
	if (copy_from_user(&audit, data, sizeof(audit)))
		return -EFAULT;
	scoped_guard(spinlock_irq, &login_lock) {
		session = find_session_locked(audit.asid);
		if (!session)
			return -EINVAL;
		audit = session->audit;
	}
	hide_mask(&audit);
	return copy_to_user(data, &audit, sizeof(audit)) ? -EFAULT : 0;
}

/* audit_session_port(int asid, u32 *port), for any session if privileged */
s64 darwin_audit_session_port(struct darwin_call *call)
{
	s32 asid = call->args[0], self = current_asid();
	u32 name;
	int ret;

	if (asid == -1)
		asid = self;
	if (asid != self && !capable(CAP_AUDIT_CONTROL))
		return -EPERM;
	scoped_guard(spinlock_irq, &login_lock) {
		if (!find_session_locked(asid))
			return -EINVAL;
	}
	ret = session_port(asid, &name);
	return ret ?: put_user(name, (u32 __user *)user_ptr(call->args[1]));
}

/* audit_session_join(u32 port): having the port is the permission */
s64 darwin_audit_session_join(struct darwin_call *call)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	const struct darwin_login *session;
	struct darwin_login *login;
	int ret = -EOPNOTSUPP;
	s32 asid;

	if (!ops)
		return ret;
	if (ops->port_session)
		ret = ops->port_session(call->args[0], &asid);
	module_put(ops->owner);
	if (ret)
		return ret;

	login = login_alloc();
	if (!login)
		return -ENOMEM;
	guard(spinlock_irq)(&login_lock);
	session = find_session_locked(asid);
	if (!session) {
		kfree(login);
		return -EINVAL;
	}
	login_copy(login);
	login->audit = session->audit;
	login_set_locked(login, false);
	return (u32)asid;
}

#define IDENTITY_REGISTER	0
#define IDENTITY_RESULT		0x1
#define IDENTITY_WORKER		0x2
#define IDENTITY_DEREGISTER	0x4

#define IDENTITY_RESULT_FATAL	3

static void stop_resolver(struct darwin_process *process)
{
	WRITE_ONCE(process->resolver, false);
	wake_up_all(&process->resolver_wait);
}

/*
 * identitysvc(int opcode, void *message)
 *
 * opendirectoryd registers to tell the kernel of Mac OS X who is behind a UUID,
 * or whether a user is in a group. Linux has no such question: a thread that
 * waits for one does it until there is a signal, or until the process gives up
 * its role.
 */
s64 darwin_identitysvc(struct darwin_call *call)
{
	struct darwin_process *process;
	int opcode = call->args[0];
	u32 message[2];		/* a number, and the result */
	s64 ret = 0;

	if (opcode == IDENTITY_REGISTER && !capable(CAP_SYS_ADMIN))
		return -EPERM;
	process = darwin_process_get();
	if (!process)
		return -ENOMEM;

	if (opcode == IDENTITY_REGISTER) {
		WRITE_ONCE(process->resolver, true);
		goto out;
	}
	if (!READ_ONCE(process->resolver)) {
		ret = -EPERM;
		goto out;
	}

	if (opcode & IDENTITY_DEREGISTER)
		stop_resolver(process);
	if (opcode & IDENTITY_RESULT) {
		if (copy_from_user(message, user_ptr(call->args[1]), sizeof(message))) {
			ret = -EFAULT;
		} else if (message[1] == IDENTITY_RESULT_FATAL) {
			stop_resolver(process);
			ret = -EIO;
		}
	}
	if (!ret && (opcode & IDENTITY_WORKER)) {
		ret = wait_event_interruptible(process->resolver_wait,
					       !READ_ONCE(process->resolver));
		if (!ret)
			ret = -EIO;
	}
out:
	darwin_process_put(process);
	return ret;
}
