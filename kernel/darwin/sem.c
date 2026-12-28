// SPDX-License-Identifier: GPL-2.0
/*
 * Named semaphores: sem_open() and the calls that go with it.
 *
 * A name stays until sem_unlink(), and a semaphore until nobody has it open either.
 * What a program gets is the number of an open file, so a child has it as well. As
 * for shared memory, a name is not a path, and it is local to the IPC namespace.
 *
 * Unlike XNU, sem_unlink() asks for the right to write, instead of nothing at all.
 */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/ipc_namespace.h>
#include <linux/list.h>
#include <linux/lockdep.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include "internal.h"

/* With the null byte */
#define DARWIN_PSEMNAMLEN	31
#define DARWIN_SEM_VALUE_MAX	32767
/* For the whole system, as in XNU */
#define SEM_MAX			10000

struct named_sem {
	struct list_head	link;		/* empty once it has no name */
	refcount_t		users;		/* open files, and the name */
	unsigned int		ns;
	kuid_t			uid;
	kgid_t			gid;
	umode_t			mode;
	atomic_t		value;
	wait_queue_head_t	wait;
	char			name[DARWIN_PSEMNAMLEN + 1];
};

static LIST_HEAD(sems);
static unsigned int nr_sems;
/* For the two above, and the links */
static DEFINE_MUTEX(sems_lock);

static void sem_put(struct named_sem *sem)
{
	if (refcount_dec_and_test(&sem->users))
		kfree(sem);
}

static int sem_release(struct inode *inode, struct file *file)
{
	sem_put(file->private_data);
	return 0;
}

static const struct file_operations sem_fops = {
	.release	= sem_release,
	.llseek		= noop_llseek,
};

static int get_name(char *name, u64 uaddr)
{
	long len = strncpy_from_user(name, (void __user *)(unsigned long)uaddr,
				     DARWIN_PSEMNAMLEN);

	if (len < 0)
		return len;
	return len == DARWIN_PSEMNAMLEN ? -ENAMETOOLONG : 0;
}

static struct named_sem *find_sem(const char *name)
{
	unsigned int ns = current->nsproxy->ipc_ns->ns.inum;
	struct named_sem *sem;

	lockdep_assert_held(&sems_lock);
	list_for_each_entry(sem, &sems, link)
		if (sem->ns == ns && !strcmp(sem->name, name))
			return sem;
	return NULL;
}

static int check_access(const struct named_sem *sem, umode_t want)
{
	umode_t mode = sem->mode;

	if (uid_eq(current_fsuid(), sem->uid))
		mode >>= 6;
	else if (in_group_p(sem->gid))
		mode >>= 3;
	if (!(want & ~mode) || ns_capable(current->nsproxy->ipc_ns->user_ns, CAP_IPC_OWNER))
		return 0;
	return -EACCES;
}

static struct named_sem *create_sem(const char *name, umode_t mode, int value)
{
	struct named_sem *sem;

	if (nr_sems >= SEM_MAX)
		return ERR_PTR(-ENOSPC);
	sem = kzalloc_obj(*sem, GFP_KERNEL_ACCOUNT);
	if (!sem)
		return ERR_PTR(-ENOMEM);
	refcount_set(&sem->users, 1);
	sem->ns = current->nsproxy->ipc_ns->ns.inum;
	sem->uid = current_uid();
	sem->gid = current_gid();
	sem->mode = mode & S_IALLUGO;
	atomic_set(&sem->value, value);
	init_waitqueue_head(&sem->wait);
	strscpy(sem->name, name);
	list_add(&sem->link, &sems);
	nr_sems++;
	return sem;
}

static void remove_name(struct named_sem *sem)
{
	list_del(&sem->link);
	nr_sems--;
	sem_put(sem);
}

/* sem_open(const char *name, int flags, int mode, int value) */
s64 darwin_sem_open(struct darwin_call *call)
{
	int flags = call->args[1], value = call->args[3], ret;
	/* Each bit is a right once one is added */
	int access = (flags & DARWIN_O_ACCMODE) + 1;
	char name[DARWIN_PSEMNAMLEN + 1];
	struct named_sem *sem;
	bool created = false;
	umode_t want = 0;

	ret = get_name(name, call->args[0]);
	if (ret)
		return ret;
	if ((flags & DARWIN_O_CREAT) && (value < 0 || value > DARWIN_SEM_VALUE_MAX))
		return -EINVAL;
	if (access & 1)
		want |= MAY_READ;
	if (access & 2)
		want |= MAY_WRITE;

	guard(mutex)(&sems_lock);
	sem = find_sem(name);
	if (sem) {
		if ((flags & DARWIN_O_CREAT) && (flags & DARWIN_O_EXCL))
			return -EEXIST;
		ret = check_access(sem, want);
		if (ret)
			return ret;
	} else {
		if (!(flags & DARWIN_O_CREAT))
			return -ENOENT;
		sem = create_sem(name, call->args[2], value);
		if (IS_ERR(sem))
			return PTR_ERR(sem);
		created = true;
	}

	refcount_inc(&sem->users);
	ret = anon_inode_getfd("[darwin-sem]", &sem_fops, sem, O_RDWR);
	if (ret < 0) {
		sem_put(sem);
		if (created)
			remove_name(sem);
	}
	return ret;
}

s64 darwin_sem_unlink(struct darwin_call *call)
{
	char name[DARWIN_PSEMNAMLEN + 1];
	struct named_sem *sem;
	int ret;

	ret = get_name(name, call->args[0]);
	if (ret)
		return ret;

	guard(mutex)(&sems_lock);
	sem = find_sem(name);
	if (!sem)
		return -ENOENT;
	ret = check_access(sem, MAY_WRITE);
	if (!ret)
		remove_name(sem);
	return ret;
}

static struct named_sem *file_sem(struct fd f)
{
	if (fd_empty(f) || fd_file(f)->f_op != &sem_fops)
		return NULL;
	return fd_file(f)->private_data;
}

s64 darwin_sem_close(struct darwin_call *call)
{
	{
		CLASS(fd, f)(call->args[0]);

		if (!file_sem(f))
			return -EBADF;
	}
	return close_fd(call->args[0]);
}

static bool try_down(struct named_sem *sem)
{
	return atomic_dec_if_positive(&sem->value) >= 0;
}

s64 darwin_sem_wait(struct darwin_call *call)
{
	CLASS(fd, f)(call->args[0]);
	struct named_sem *sem = file_sem(f);

	if (!sem)
		return -EBADF;
	/* Each post wakes one */
	return wait_event_interruptible_exclusive(sem->wait, try_down(sem)) ? -EINTR : 0;
}

s64 darwin_sem_trywait(struct darwin_call *call)
{
	CLASS(fd, f)(call->args[0]);
	struct named_sem *sem = file_sem(f);

	if (!sem)
		return -EBADF;
	return try_down(sem) ? 0 : -EAGAIN;
}

s64 darwin_sem_post(struct darwin_call *call)
{
	CLASS(fd, f)(call->args[0]);
	struct named_sem *sem = file_sem(f);

	if (!sem)
		return -EBADF;
	if (!atomic_add_unless(&sem->value, 1, INT_MAX))
		return -EINVAL;
	wake_up(&sem->wait);
	return 0;
}
