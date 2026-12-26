// SPDX-License-Identifier: GPL-2.0
/* Darwin calls about directories, mounted file systems and file times. */
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/ptrace.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/time.h>
#include <linux/uaccess.h>

#include <asm/darwin.h>

#include "internal.h"

#define DARWIN_MAXPATHLEN	1024

static void __user *user_ptr(u64 arg)
{
	return (void __user *)(unsigned long)arg;
}

/* Directories */

struct readdir_ctx {
	struct dir_context ctx;
	char __user *next;	/* where to put the next entry */
	bool ino64;
	int error;
};

static bool fill_entry(struct dir_context *ctx, const char *name, int namlen,
		       loff_t offset, u64 ino, unsigned int type)
{
	struct readdir_ctx *rd = container_of(ctx, struct readdir_ctx, ctx);
	union {
		struct darwin_dirent32 d32;
		struct darwin_dirent64 d64;
	} entry = {};
	int header, reclen;

	if (rd->ino64) {
		header = offsetof(struct darwin_dirent64, d_name);
		reclen = ALIGN(header + namlen + 1, 8);
		entry.d64.d_ino = ino;
		entry.d64.d_seekoff = offset;
		entry.d64.d_reclen = reclen;
		entry.d64.d_namlen = namlen;
		entry.d64.d_type = type & S_DT_MASK;
	} else {
		header = offsetof(struct darwin_dirent32, d_name);
		reclen = ALIGN(header + namlen + 1, 4);
		entry.d32.d_ino = ino;
		entry.d32.d_reclen = reclen;
		entry.d32.d_namlen = namlen;
		entry.d32.d_type = type & S_DT_MASK;
	}

	rd->error = -EINVAL;
	if (reclen > ctx->count || (!rd->ino64 && namlen > U8_MAX))
		return false;

	rd->error = -EFAULT;
	if (copy_to_user(rd->next, &entry, header) ||
	    copy_to_user(rd->next + header, name, namlen) ||
	    clear_user(rd->next + header + namlen, reclen - header - namlen))
		return false;

	rd->error = 0;
	rd->next += reclen;
	ctx->count -= reclen;
	return true;
}

static s64 read_entries(struct darwin_call *call, bool ino64)
{
	struct readdir_ctx rd = {
		.ctx.actor	= fill_entry,
		.ctx.count	= min_t(u64, call->args[2], INT_MAX),
		.next		= user_ptr(call->args[1]),
		.ino64		= ino64,
	};
	size_t base_size = ino64 || !call->abi32 ? sizeof(s64) : sizeof(s32);
	s64 base;
	int ret;

	CLASS(fd_pos, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;

	base = fd_file(f)->f_pos;
	ret = iterate_dir(fd_file(f), &rd.ctx);
	/* What XNU says about something that is not a directory */
	if (ret == -ENOTDIR)
		ret = -EINVAL;
	if (ret < 0)
		return ret;
	/* Entries that do not fit are for the next call, if there are others */
	if (rd.error == -EFAULT ||
	    (rd.error && rd.next == user_ptr(call->args[1])))
		return rd.error;

	/* Little endian: the low half is what i386 wants */
	if (call->args[3] &&
	    copy_to_user(user_ptr(call->args[3]), &base, base_size))
		return -EFAULT;
	return rd.next - (char __user *)user_ptr(call->args[1]);
}

/* getdirentries(int fd, char *buf, u_int count, long *base) */
s64 darwin_getdirentries(struct darwin_call *call)
{
	return read_entries(call, false);
}

/* getdirentries64(int fd, void *buf, size_t size, off_t *position) */
s64 darwin_getdirentries64(struct darwin_call *call)
{
	return read_entries(call, true);
}

/* Mounted file systems */

static u32 mount_flags(const struct path *path, const char *mountpoint)
{
	const struct super_block *sb = path->mnt->mnt_sb;
	int mnt = READ_ONCE(path->mnt->mnt_flags);
	u32 flags = 0;

	if (sb_rdonly(sb) || (mnt & MNT_READONLY))
		flags |= DARWIN_MNT_RDONLY;
	if (mnt & MNT_NOEXEC)
		flags |= DARWIN_MNT_NOEXEC;
	if (mnt & MNT_NOSUID)
		flags |= DARWIN_MNT_NOSUID;
	if (mnt & MNT_NODEV)
		flags |= DARWIN_MNT_NODEV;
	if (mnt & MNT_NOATIME)
		flags |= DARWIN_MNT_NOATIME;
	if (sb->s_type->fs_flags & FS_REQUIRES_DEV)
		flags |= DARWIN_MNT_LOCAL;
	if (!strcmp(mountpoint, "/"))
		flags |= DARWIN_MNT_ROOTFS;
	return flags;
}

/* @out is full of zeroes */
int darwin_fill_statfs(struct darwin_statfs64 *out, const struct path *path)
{
	const struct super_block *sb = path->mnt->mnt_sb;
	const struct path root = {
		.mnt	= path->mnt,
		.dentry	= path->mnt->mnt_root,
	};
	struct kstatfs st;
	char *buf, *name;
	int ret;

	ret = vfs_statfs(path, &st);
	if (ret)
		return ret;

	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	name = d_path(&root, buf, PATH_MAX);
	if (!IS_ERR(name))
		strscpy(out->f_mntonname, name);
	kfree(buf);
	if (IS_ERR(name))
		return PTR_ERR(name);

	out->f_bsize = st.f_frsize ?: st.f_bsize;
	out->f_iosize = st.f_bsize;
	out->f_blocks = st.f_blocks;
	out->f_bfree = st.f_bfree;
	out->f_bavail = st.f_bavail;
	out->f_files = st.f_files;
	out->f_ffree = st.f_ffree;
	/* As XNU does, start with the device that stat() returns */
	out->f_fsid[0] = darwin_dev(sb->s_dev);
	out->f_fsid[1] = st.f_type;
	out->f_flags = mount_flags(path, out->f_mntonname);
	strscpy(out->f_fstypename, sb->s_type->name);
	snprintf(out->f_mntfromname, sizeof(out->f_mntfromname), "%s%s",
		 sb->s_type->fs_flags & FS_REQUIRES_DEV ? "/dev/" : "", sb->s_id);
	return 0;
}

#define FILL_STATFS(dst, src, shift, max) do {				\
	(dst).f_bsize = (src).f_bsize << (shift);			\
	(dst).f_iosize = (src).f_iosize;				\
	(dst).f_blocks = (src).f_blocks >> (shift);			\
	(dst).f_bfree = (src).f_bfree >> (shift);			\
	(dst).f_bavail = (src).f_bavail >> (shift);			\
	(dst).f_files = min_t(u64, (src).f_files, max);			\
	(dst).f_ffree = min_t(u64, (src).f_ffree, max);			\
	memcpy((dst).f_fsid, (src).f_fsid, sizeof((dst).f_fsid));	\
	(dst).f_flags = (src).f_flags;					\
	(dst).f_oflags = (src).f_flags;					\
	strscpy((dst).f_fstypename, (src).f_fstypename);		\
	strscpy((dst).f_mntonname, (src).f_mntonname);			\
	strscpy((dst).f_mntfromname, (src).f_mntfromname);		\
} while (0)

/* The structure of before Mac OS X 10.5, or without 64-bit inode numbers */
static int put_statfs(const struct darwin_statfs64 *st, u64 uaddr, bool abi32)
{
	union {
		struct darwin_statfs_i386 st32;
		struct darwin_statfs_x86_64 st64;
	} out = {};
	int shift = 0;

	if (!abi32) {
		FILL_STATFS(out.st64, *st, 0, S64_MAX);
		return copy_to_user(user_ptr(uaddr), &out.st64, sizeof(out.st64)) ? -EFAULT : 0;
	}

	/* The fields are too small for large disks: count in larger blocks */
	while (st->f_blocks >> shift > S32_MAX)
		shift++;
	FILL_STATFS(out.st32, *st, shift, S32_MAX);
	return copy_to_user(user_ptr(uaddr), &out.st32, sizeof(out.st32)) ? -EFAULT : 0;
}

static s64 do_statfs(struct darwin_call *call, const struct path *path, u64 uaddr, bool wide)
{
	/* More than 2 KB, because of the names */
	struct darwin_statfs64 *st = kzalloc(sizeof(*st), GFP_KERNEL);
	int ret;

	if (!st)
		return -ENOMEM;
	ret = darwin_fill_statfs(st, path);
	if (!ret && wide)
		ret = copy_to_user(user_ptr(uaddr), st, sizeof(*st)) ? -EFAULT : 0;
	else if (!ret)
		ret = put_statfs(st, uaddr, call->abi32);
	kfree(st);
	return ret;
}

static s64 statfs_path(struct darwin_call *call, bool wide)
{
	struct path path;
	s64 ret;

	ret = user_path_at(AT_FDCWD, user_ptr(call->args[0]), LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	ret = do_statfs(call, &path, call->args[1], wide);
	path_put(&path);
	return ret;
}

static s64 statfs_fd(struct darwin_call *call, bool wide)
{
	CLASS(fd_raw, f)(call->args[0]);

	if (fd_empty(f))
		return -EBADF;
	return do_statfs(call, &fd_file(f)->f_path, call->args[1], wide);
}

s64 darwin_statfs(struct darwin_call *call)
{
	return statfs_path(call, false);
}

s64 darwin_fstatfs(struct darwin_call *call)
{
	return statfs_fd(call, false);
}

s64 darwin_statfs64(struct darwin_call *call)
{
	return statfs_path(call, true);
}

s64 darwin_fstatfs64(struct darwin_call *call)
{
	return statfs_fd(call, true);
}

/*
 * getfsstat(struct statfs *buf, int size, int flags)
 *
 * What is mounted, starting with the root of the process. Without a buffer, only
 * their number.
 */
static s64 getfsstat(struct darwin_call *call, bool wide)
{
	size_t size = wide ? sizeof(struct darwin_statfs64) :
		      call->abi32 ? sizeof(struct darwin_statfs_i386) :
				    sizeof(struct darwin_statfs_x86_64);
	int max = max_t(int, call->args[1], 0) / size;
	const struct path *paths;
	struct path root;
	s64 count = 0;

	get_fs_root(current->fs, &root);
	paths = collect_paths(&root, NULL, 0);
	path_put(&root);
	if (IS_ERR(paths))
		return PTR_ERR(paths);

	for (const struct path *path = paths; path->mnt; path++) {
		s64 ret = 0;

		if (call->args[0]) {
			if (count == max)
				break;
			ret = do_statfs(call, path, call->args[0] + count * size, wide);
		}
		if (ret == -EFAULT || ret == -ENOMEM) {
			count = ret;
			break;
		}
		/* Leave out one that does not answer */
		if (!ret)
			count++;
	}
	drop_collected_paths(paths, NULL);
	return count;
}

s64 darwin_getfsstat(struct darwin_call *call)
{
	return getfsstat(call, false);
}

s64 darwin_getfsstat64(struct darwin_call *call)
{
	return getfsstat(call, true);
}

static int put_path(const struct path *path, u64 uaddr)
{
	char *buf, *name;
	size_t size;
	int ret = 0;

	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	name = d_path(path, buf, PATH_MAX);
	if (IS_ERR(name)) {
		ret = PTR_ERR(name);
	} else if (*name != '/') {
		/* A pipe, a socket... */
		ret = -EBADF;
	} else if (d_unlinked(path->dentry)) {
		ret = -ENOENT;
	} else {
		size = strlen(name) + 1;
		if (size > DARWIN_MAXPATHLEN)
			ret = -ENOSPC;
		else if (copy_to_user(user_ptr(uaddr), name, size))
			ret = -EFAULT;
	}
	kfree(buf);
	return ret;
}

/* fcntl(F_GETPATH): getcwd() is built on it */
int darwin_get_path(int fd, u64 uaddr)
{
	CLASS(fd_raw, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	return put_path(&fd_file(f)->f_path, uaddr);
}

#define DARWIN_PROC_INFO_PIDINFO	2
#define DARWIN_PROC_PIDPATHINFO		11

/*
 * proc_info(int call, int pid, int flavor, u64 arg, void *buf, int size)
 *
 * Only the path of the program of a process, for proc_pidpath().
 */
s64 darwin_proc_info(struct darwin_call *call)
{
	struct task_struct *task;
	int size = call->args[5];
	struct file *exe = NULL;
	int ret;

	if ((int)call->args[0] != DARWIN_PROC_INFO_PIDINFO ||
	    (int)call->args[2] != DARWIN_PROC_PIDPATHINFO)
		return -EINVAL;
	if (size < DARWIN_MAXPATHLEN)
		return -ENOMEM;
	if (size > 4 * DARWIN_MAXPATHLEN)
		return -EOVERFLOW;

	task = find_get_task_by_vpid(call->args[1]);
	if (!task)
		return -ESRCH;
	/* As for /proc/<pid>/exe */
	ret = ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS) ? 0 : -EPERM;
	if (!ret) {
		exe = get_task_exe_file(task);
		if (!exe)
			ret = -ESRCH;
	}
	put_task_struct(task);
	if (ret)
		return ret;

	ret = put_path(&exe->f_path, call->args[4]);
	fput(exe);
	return ret;
}

/* mkfifo(const char *path, int mode) */
s64 darwin_mkfifo(struct darwin_call *call)
{
	call->args[1] = (call->args[1] & S_IALLUGO) | S_IFIFO;
	call->args[2] = 0;
	if (call->abi32)
		return darwin_linux_syscall(true, DARWIN_NR32(mknod), call->args);
	return darwin_linux_syscall(false, DARWIN_NR64(mknod), call->args);
}

static int get_times(struct darwin_call *call, struct timespec64 *times)
{
	struct darwin_timeval32 tv32[2];
	struct darwin_timeval64 tv64[2];

	if (call->abi32) {
		if (copy_from_user(tv32, user_ptr(call->args[1]), sizeof(tv32)))
			return -EFAULT;
	} else if (copy_from_user(tv64, user_ptr(call->args[1]), sizeof(tv64))) {
		return -EFAULT;
	}

	for (int i = 0; i < 2; i++) {
		s32 usec = call->abi32 ? tv32[i].tv_usec : tv64[i].tv_usec;

		if (usec < 0 || usec >= USEC_PER_SEC)
			return -EINVAL;
		times[i].tv_sec = call->abi32 ? tv32[i].tv_sec : tv64[i].tv_sec;
		times[i].tv_nsec = usec * NSEC_PER_USEC;
	}
	return 0;
}

/* utimes(const char *path, const struct timeval *times) */
s64 darwin_utimes(struct darwin_call *call)
{
	struct timespec64 times[2];
	int ret;

	if (!call->args[1])
		return do_utimes(AT_FDCWD, user_ptr(call->args[0]), NULL, 0);
	ret = get_times(call, times);
	return ret ?: do_utimes(AT_FDCWD, user_ptr(call->args[0]), times, 0);
}

/* futimes(int fd, const struct timeval *times) */
s64 darwin_futimes(struct darwin_call *call)
{
	struct timespec64 times[2];
	int ret;

	if ((int)call->args[0] < 0)
		return -EBADF;
	if (!call->args[1])
		return do_utimes(call->args[0], NULL, NULL, 0);
	ret = get_times(call, times);
	return ret ?: do_utimes(call->args[0], NULL, times, 0);
}
