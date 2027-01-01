// SPDX-License-Identifier: GPL-2.0
/* Darwin calls about directories, mounted file systems and file times. */
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/time.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include <asm/darwin.h>

#include "internal.h"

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

/* Whether something else is mounted at the same place, on top of it */
static bool is_covered(const struct path *mounted)
{
	struct path path = *mounted;
	bool covered;

	path_get(&path);
	covered = follow_down_one(&path);
	path_put(&path);
	return covered;
}

/*
 * Whether one of the mounts before this one shows the same file system: there is
 * no such thing as a bind mount on macOS, where libCarbonCore stops the program
 * if two volumes have the same device number.
 */
static bool is_shown(const struct path *paths, const struct path *mounted)
{
	for (; paths != mounted; paths++)
		if (paths->mnt->mnt_sb->s_dev == mounted->mnt->mnt_sb->s_dev &&
		    !is_covered(paths))
			return true;
	return false;
}

/*
 * getfsstat(struct statfs *buf, int size, int flags)
 *
 * What is mounted, starting with the root of the process. Without a buffer, only
 * their number. Programs do not expect to find the same place or the same file
 * system twice.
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

		if (is_covered(path) || is_shown(paths, path))
			continue;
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

/* The absolute path, in a buffer of DARWIN_MAXPATHLEN */
int darwin_put_path(const struct path *path, u64 uaddr)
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
	return darwin_put_path(&fd_file(f)->f_path, uaddr);
}

#define DARWIN_ID_NONE		((u32)~0 - 100)

#define FILESEC_MAGIC		0x012cc16d
#define FILESEC_NOACL		((u32)~0)

struct darwin_filesec {
	u32	magic;
	u8	owner[16];
	u8	group[16];
	u32	entrycount;
	u32	flags;
};

/*
 * There are no access control lists, so there is none to remove. What asks for
 * one has to know that it has not been set.
 */
static int check_filesec(struct darwin_call *call)
{
	struct darwin_filesec sec;
	u64 uaddr = call->args[4];

	/* "None" and "the same as before", in several ways */
	if (!uaddr || uaddr == 1 || (s32)uaddr == -1)
		return 0;
	if (copy_from_user(&sec, user_ptr(uaddr), sizeof(sec)))
		return -EFAULT;
	if (sec.magic != FILESEC_MAGIC)
		return -EINVAL;
	return sec.entrycount && sec.entrycount != FILESEC_NOACL ? -EOPNOTSUPP : 0;
}

/* The Linux calls that do it */
struct chmod_calls {
	int chown, chmod, check;
	u64 check_arg;
};

static s64 chmod_extended(struct darwin_call *call, const struct chmod_calls *nr)
{
	u32 uid = call->args[1], gid = call->args[2], mode = call->args[3];
	u64 args[DARWIN_MAX_ARGS] = { call->args[0] };
	s64 ret;

	ret = check_filesec(call);
	if (ret)
		return ret;

	/* First, as it takes the set-user-ID bit away */
	if (uid != DARWIN_ID_NONE || gid != DARWIN_ID_NONE) {
		args[1] = uid == DARWIN_ID_NONE ? (u32)-1 : uid;
		args[2] = gid == DARWIN_ID_NONE ? (u32)-1 : gid;
		ret = darwin_linux_syscall(call->abi32, nr->chown, args);
		if (ret)
			return ret;
	}
	if (mode != (u32)-1) {
		args[1] = mode & S_IALLUGO;
		return darwin_linux_syscall(call->abi32, nr->chmod, args);
	}
	/* Only tell whether there is a file */
	args[1] = nr->check_arg;
	ret = darwin_linux_syscall(call->abi32, nr->check, args);
	return min(ret, 0);
}

/* chmod_extended(char *path, uid_t uid, gid_t gid, int mode, struct kauth_filesec *sec) */
s64 darwin_chmod_extended(struct darwin_call *call)
{
	static const struct chmod_calls nr32 = {
		.chown	= DARWIN_NR32(chown32),
		.chmod	= DARWIN_NR32(chmod),
		.check	= DARWIN_NR32(access),	/* F_OK */
	}, nr64 = {
		.chown	= DARWIN_NR64(chown),
		.chmod	= DARWIN_NR64(chmod),
		.check	= DARWIN_NR64(access),
	};

	return chmod_extended(call, call->abi32 ? &nr32 : &nr64);
}

/* The same, with a file descriptor */
s64 darwin_fchmod_extended(struct darwin_call *call)
{
	static const struct chmod_calls nr32 = {
		.chown		= DARWIN_NR32(fchown32),
		.chmod		= DARWIN_NR32(fchmod),
		.check		= DARWIN_NR32(fcntl64),
		.check_arg	= F_GETFD,
	}, nr64 = {
		.chown		= DARWIN_NR64(fchown),
		.chmod		= DARWIN_NR64(fchmod),
		.check		= DARWIN_NR64(fcntl),
		.check_arg	= F_GETFD,
	};

	return chmod_extended(call, call->abi32 ? &nr32 : &nr64);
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

/* mknod(const char *path, int mode, int device). There is no way to make a device. */
s64 darwin_mknod(struct darwin_call *call)
{
	u32 type = call->args[1] & S_IFMT;

	if (type != S_IFIFO)
		return type == S_IFCHR || type == S_IFBLK || !capable(CAP_MKNOD) ?
			-EPERM : -EINVAL;
	return darwin_mkfifo(call);
}

/*
 * pathconf()
 */

enum {
	PC_LINK_MAX		= 1,
	PC_MAX_CANON,
	PC_MAX_INPUT,
	PC_NAME_MAX,
	PC_PATH_MAX,
	PC_PIPE_BUF,
	PC_CHOWN_RESTRICTED,
	PC_NO_TRUNC,
	PC_VDISABLE,
	PC_NAME_CHARS_MAX,
	PC_CASE_SENSITIVE,
	PC_CASE_PRESERVING,
	PC_EXTENDED_SECURITY,
	PC_AUTH_OPAQUE,
	PC_2_SYMLINKS,
	PC_ALLOC_SIZE_MIN,
	PC_ASYNC_IO,
	PC_FILESIZEBITS,
	PC_PRIO_IO,
	PC_REC_INCR_XFER_SIZE,
	PC_REC_MAX_XFER_SIZE,
	PC_REC_MIN_XFER_SIZE,
	PC_REC_XFER_ALIGN,
	PC_SYMLINK_MAX,
	PC_SYNC_IO,
	PC_XATTR_SIZE_BITS,
	PC_MIN_HOLE_SIZE,
};

#define DARWIN_PIPE_BUF		512
#define DARWIN_LINK_MAX		32767
#define DARWIN_MAX_CANON	1024
#define POSIX_VERSION		200112

static s64 path_conf(const struct path *path, int name)
{
	umode_t mode = d_inode(path->dentry)->i_mode;
	struct kstatfs fs;
	int ret;

	switch (name) {
	case PC_MAX_CANON:
	case PC_MAX_INPUT:
		return S_ISCHR(mode) ? DARWIN_MAX_CANON : -EINVAL;
	case PC_VDISABLE:
		return S_ISCHR(mode) ? 0xff : -EINVAL;
	case PC_LINK_MAX:
		return DARWIN_LINK_MAX;
	case PC_PATH_MAX:
		return DARWIN_MAXPATHLEN;
	case PC_PIPE_BUF:
		return DARWIN_PIPE_BUF;
	case PC_CHOWN_RESTRICTED:
	case PC_NO_TRUNC:
		return POSIX_VERSION;
	case PC_CASE_SENSITIVE:
	case PC_CASE_PRESERVING:
	case PC_2_SYMLINKS:
	case PC_ALLOC_SIZE_MIN:
	case PC_ASYNC_IO:
		return 1;
	case PC_EXTENDED_SECURITY:
	case PC_AUTH_OPAQUE:
	case PC_PRIO_IO:
	case PC_SYNC_IO:
		return 0;
	case PC_FILESIZEBITS:
		return 64;
	case PC_REC_INCR_XFER_SIZE:
	case PC_REC_MIN_XFER_SIZE:
	case PC_REC_XFER_ALIGN:
		return SZ_4K;
	case PC_REC_MAX_XFER_SIZE:
		return SZ_64K;
	case PC_SYMLINK_MAX:
		return 255;
	case PC_XATTR_SIZE_BITS:
		return ilog2(XATTR_SIZE_MAX) + 1;
	case PC_NAME_MAX:
	case PC_NAME_CHARS_MAX:
	case PC_MIN_HOLE_SIZE:
		ret = vfs_statfs(path, &fs);
		if (ret)
			return ret;
		return name == PC_MIN_HOLE_SIZE ? fs.f_bsize : fs.f_namelen;
	}
	return -EINVAL;
}

/* pathconf(const char *path, int name) */
s64 darwin_pathconf(struct darwin_call *call)
{
	struct path path;
	s64 ret = user_path_at(AT_FDCWD, user_ptr(call->args[0]), LOOKUP_FOLLOW, &path);

	if (ret)
		return ret;
	ret = path_conf(&path, call->args[1]);
	path_put(&path);
	return ret;
}

s64 darwin_fpathconf(struct darwin_call *call)
{
	CLASS(fd_raw, f)(call->args[0]);

	if (fd_empty(f))
		return -EBADF;
	/* Pipes and sockets */
	if (fd_file(f)->f_path.mnt->mnt_sb->s_flags & SB_NOUSER)
		return (int)call->args[1] == PC_PIPE_BUF ? DARWIN_PIPE_BUF : -EINVAL;
	return path_conf(&fd_file(f)->f_path, call->args[1]);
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

/* unlink(path) */
s64 darwin_unlink(struct darwin_call *call)
{
	int nr = call->abi32 ? DARWIN_NR32(unlink) : DARWIN_NR64(unlink);
	s64 ret = darwin_linux_syscall(call->abi32, nr, call->args);

	/* This is what POSIX wants for a directory */
	return ret == -EISDIR ? -EPERM : ret;
}

/*
 * delete(path): unlink() for Carbon, which does not remove a file in use.
 *
 * Linux knows if a file is open for writing or runs, not if it is only read.
 */
s64 darwin_delete(struct darwin_call *call)
{
	struct inode *inode;
	struct path path;
	bool busy;
	int ret;

	ret = user_path_at(AT_FDCWD, user_ptr(call->args[0]), 0, &path);
	if (ret)
		return ret;
	inode = d_inode(path.dentry);
	busy = S_ISREG(inode->i_mode) && atomic_read(&inode->i_writecount);
	path_put(&path);
	return busy ? -EBUSY : darwin_unlink(call);
}

/* The command of quotactl() is in the high bits, above the kind of quota */
#define QUOTA_KIND(cmd)		((cmd) & 0xff)
#define QUOTA_KINDS		2
#define DARWIN_Q_QUOTAON	0x0100
#define DARWIN_Q_QUOTAOFF	0x0200
#define DARWIN_Q_GETQUOTA	0x0300
#define DARWIN_Q_SETQUOTA	0x0400
#define DARWIN_Q_SETUSE		0x0500
#define DARWIN_Q_SYNC		0x0600
#define DARWIN_Q_QUOTASTAT	0x0700

/*
 * quotactl(path, cmd, uid, arg)
 *
 * The answers of an HFS+ volume without quotas. Those of Linux are not shown.
 */
s64 darwin_quotactl(struct darwin_call *call)
{
	int cmd = (int)call->args[1] >> 8;
	uid_t uid = call->args[2], euid = from_kuid(current_user_ns(), current_euid());
	struct path path;
	int ret;

	ret = user_path_at(AT_FDCWD, user_ptr(call->args[0]), LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	path_put(&path);

	/* Users can only ask about themselves */
	if (cmd != DARWIN_Q_SYNC && cmd != DARWIN_Q_QUOTASTAT &&
	    !(cmd == DARWIN_Q_GETQUOTA && (uid == (uid_t)-1 || uid == euid)) &&
	    !capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (QUOTA_KIND(call->args[1]) >= QUOTA_KINDS)
		return -EINVAL;

	switch (cmd) {
	case DARWIN_Q_SYNC:
		return 0;
	case DARWIN_Q_QUOTASTAT:
		return put_user(0, (int __user *)user_ptr(call->args[3]));
	case DARWIN_Q_QUOTAON:
	case DARWIN_Q_QUOTAOFF:
	case DARWIN_Q_SETQUOTA:
	case DARWIN_Q_SETUSE:
		return -EOPNOTSUPP;
	default:
		/* DARWIN_Q_GETQUOTA too: quotas are off */
		return -EINVAL;
	}
}

/*
 * A Mach port can stand for an open file, so that a message can carry it. The
 * port holds the file, but no file holds a port: they can't keep each other.
 */

/* Files, sockets, pipes and shared memory, but not kqueues */
static bool can_have_port(struct file *file)
{
	struct inode *inode = file_inode(file);

	if (IS_ANON_FILE(inode))
		return false;
	return S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode) || S_ISCHR(inode->i_mode) ||
	       S_ISBLK(inode->i_mode) || S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode);
}

/* fileport_makeport(int fd, u32 *port) */
s64 darwin_fileport_makeport(struct darwin_call *call)
{
	const struct darwin_mach_ops *ops;
	int ret = -EAGAIN;
	u32 name;

	CLASS(fd, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	if (!can_have_port(fd_file(f)))
		return -EINVAL;

	ops = darwin_mach_ops_get();
	if (!ops)
		return ret;
	if (ops->file_port)
		ret = ops->file_port(fd_file(f), &name);
	module_put(ops->owner);
	if (ret)
		return ret;
	if (put_user(name, (u32 __user *)user_ptr(call->args[1]))) {
		/* This gives up the right */
		darwin_mach_thread_exit(name, 0);
		return -EFAULT;
	}
	return 0;
}

/* fileport_makefd(u32 port): exec closes it */
s64 darwin_fileport_makefd(struct darwin_call *call)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	struct file *file = NULL;
	int ret;

	if (!ops)
		return -EINVAL;
	if (ops->port_file)
		file = ops->port_file(call->args[0]);
	module_put(ops->owner);
	if (!file)
		return -EINVAL;
	ret = receive_fd(file, NULL, O_CLOEXEC);
	fput(file);
	return ret;
}

/* Several questions about what the process can do with files */

struct access_entry {
	u32	name;		/* From the start of the entries, 0 for the same file */
	u32	flags;
	u32	pad[2];
};

#define ACCESS_MAX_SIZE		SZ_16K
#define ACCESS_MAX_ENTRIES	100

/* Either the flags of access() or these ones */
#define ACCESS_READ		BIT(9)
#define ACCESS_WRITE		BIT(10)
#define ACCESS_EXECUTE		BIT(11)
#define ACCESS_DELETE		BIT(12)
#define ACCESS_APPEND		BIT(13)
#define ACCESS_REMOVE_FILE	BIT(14)
#define ACCESS_READ_ATTRS	BIT(15)
#define ACCESS_WRITE_ATTRS	BIT(16)
#define ACCESS_READ_XATTRS	BIT(17)
#define ACCESS_WRITE_XATTRS	BIT(18)
#define ACCESS_READ_PERMS	BIT(19)
#define ACCESS_WRITE_PERMS	BIT(20)
#define ACCESS_CHOWN		BIT(21)
#define ACCESS_EXTENDED		GENMASK(21, 9)

/* As for access(), what counts is who started the program */
static const struct cred *use_real_ids(void)
{
	struct cred *cred = prepare_creds();

	if (!cred)
		return NULL;
	cred->fsuid = cred->uid;
	cred->fsgid = cred->gid;
	if (uid_eq(cred->uid, make_kuid(cred->user_ns, 0)))
		cred->cap_effective = cred->cap_permitted;
	else
		cap_clear(cred->cap_effective);
	return override_creds(cred);
}

static int may_delete_path(const struct path *path)
{
	const struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *parent;
	int ret;

	if (path->dentry == path->mnt->mnt_root)
		return -EBUSY;
	parent = dget_parent(path->dentry);
	ret = inode_permission(idmap, d_inode(parent), MAY_WRITE | MAY_EXEC);
	if (!ret && check_sticky(idmap, d_inode(parent), d_inode(path->dentry)))
		ret = -EPERM;
	dput(parent);
	return ret;
}

static int check_access(const struct path *path, u32 flags)
{
	struct inode *inode = d_inode(path->dentry);
	int mask = 0, ret;

	if (!(flags & ACCESS_EXTENDED)) {
		mask = flags & (MAY_READ | MAY_WRITE | MAY_EXEC);
	} else {
		if (flags & (ACCESS_READ | ACCESS_READ_XATTRS))
			mask |= MAY_READ;
		if (flags & (ACCESS_WRITE | ACCESS_APPEND | ACCESS_REMOVE_FILE |
			     ACCESS_WRITE_XATTRS))
			mask |= MAY_WRITE;
		if (flags & ACCESS_EXECUTE)
			mask |= MAY_EXEC;
	}
	if (mask & MAY_EXEC && S_ISREG(inode->i_mode) && path_noexec(path))
		return -EACCES;
	if (mask) {
		ret = path_permission(path, mask | MAY_ACCESS);
		if (ret)
			return ret;
	}
	if (!(flags & ACCESS_EXTENDED))
		flags = 0;
	if (flags & (ACCESS_WRITE_ATTRS | ACCESS_WRITE_PERMS) &&
	    !inode_owner_or_capable(mnt_idmap(path->mnt), inode))
		return -EPERM;
	if (flags & ACCESS_CHOWN &&
	    !capable_wrt_inode_uidgid(mnt_idmap(path->mnt), inode, CAP_CHOWN))
		return -EPERM;
	if (flags & ACCESS_DELETE) {
		ret = may_delete_path(path);
		if (ret)
			return ret;
	}
	if ((mask & MAY_WRITE && !special_file(inode->i_mode)) ||
	    flags & (ACCESS_WRITE_ATTRS | ACCESS_WRITE_PERMS | ACCESS_CHOWN | ACCESS_DELETE))
		if (__mnt_is_readonly(path->mnt))
			return -EROFS;
	return 0;
}

/* The names follow the entries, in any order. Returns the number of entries. */
static int count_entries(const struct access_entry *entries, size_t size)
{
	size_t max = (size - 2) / sizeof(*entries), count = max;

	for (size_t i = 0; i < count; i++) {
		size_t end = entries[i].name / sizeof(*entries);

		if (!end && i)
			continue;
		if (end <= i || end > max || entries[i].name >= size)
			return -EINVAL;
		count = min(count, end);
	}
	return count > ACCESS_MAX_ENTRIES ? -ENOMEM : count;
}

/* Whether the error is an answer, and not one of the whole call */
static bool is_answer(int err)
{
	return !err || err == -ENOENT || err == -EACCES || err == -EPERM || err == -ENOTDIR;
}

/*
 * access_extended(struct accessx_descriptor *entries, size_t size, int *results,
 *		   uid_t unused)
 *
 * What accessx_np() calls, with one error for each entry.
 */
s64 darwin_access_extended(struct darwin_call *call)
{
	struct access_entry *entries __free(kfree) = NULL;
	s32 results[ACCESS_MAX_ENTRIES];
	u64 size = call->args[1];
	const struct cred *old;
	struct path path = {};
	int count, err, ret = 0;

	if (size > ACCESS_MAX_SIZE)
		return -ENOMEM;
	if (size < sizeof(*entries) + 2)
		return -EINVAL;
	entries = memdup_user_nul(user_ptr(call->args[0]), size - 1);
	if (IS_ERR(entries))
		return PTR_ERR(no_free_ptr(entries));
	count = count_entries(entries, size);
	if (count < 0)
		return count;

	old = use_real_ids();
	if (!old)
		return -ENOMEM;
	for (int i = 0; i < count; i++) {
		if (entries[i].name) {
			path_put(&path);
			path = (struct path){};
			ret = kern_path((char *)entries + entries[i].name, LOOKUP_FOLLOW, &path);
			if (!is_answer(ret))
				break;
		}
		err = ret ?: check_access(&path, entries[i].flags);
		results[i] = err ? darwin_errno(-err) : 0;
	}
	path_put(&path);
	put_cred(revert_creds(old));
	if (!is_answer(ret))
		return ret;
	return copy_to_user(user_ptr(call->args[2]), results, count * sizeof(*results)) ?
		-EFAULT : 0;
}
