// SPDX-License-Identifier: GPL-2.0
/*
 * System calls that Mac OS X 10.7 does not have, or not in the same way, and that
 * macOS 11 has. They only exist for 64-bit programs.
 */
#include <linux/array_size.h>
#include <linux/dcache.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/nospec.h>
#include <linux/poll.h>
#include <linux/printk.h>
#include <linux/ratelimit.h>
#include <linux/sched.h>
#include <linux/sched/coredump.h>
#include <linux/sched/cputime.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/unistd.h>

#include <asm/darwin.h>

#include "internal.h"

#define LINUX_CALL(name, ...)						\
	darwin_linux_syscall(false, DARWIN_NR64(name),			\
			     (const u64 [DARWIN_MAX_ARGS]) { __VA_ARGS__ })

/*
 * Commands of fcntl()
 */

#define DARWIN_F_BARRIERFSYNC		85
#define DARWIN_F_ADDFILESIGS_RETURN	97
#define DARWIN_F_CHECK_LV		98
#define DARWIN_F_SPECULATIVE_READ	101
#define DARWIN_F_GETPATH_NOFIRMLINK	102

struct darwin_signatures {
	s64	file_start;		/* then, the end of what is signed */
	u64	blob_start;		/* offset in the file */
	u64	blob_size;
};

s64 darwin_macos11_fcntl(struct darwin_call *call)
{
	struct darwin_signatures __user *usigs = u64_to_user_ptr(call->args[2]);
	int fd = call->args[0];
	u64 end;
	s64 ret;

	switch ((int)call->args[1]) {
	case DARWIN_F_BARRIERFSYNC:
		return LINUX_CALL(fsync, fd);
	case DARWIN_F_GETPATH_NOFIRMLINK:
		return darwin_get_path(fd, call->args[2]);
	case DARWIN_F_ADDFILESIGS_RETURN:
	case DARWIN_F_CHECK_LV:
	case DARWIN_F_SPECULATIVE_READ:
		/* No signature is checked, and any library can be loaded */
		ret = LINUX_CALL(fcntl, fd, F_GETFD);
		if (ret < 0)
			return ret;
		break;
	default:
		return -EINVAL;
	}
	/* The signature is after what it signs: dyld checks that this is all of it */
	if (call->args[1] == DARWIN_F_ADDFILESIGS_RETURN &&
	    (get_user(end, &usigs->blob_start) || put_user(end, &usigs->file_start)))
		return -EFAULT;
	return 0;
}

/*
 * Files next to a directory
 */

#define DARWIN_AT_FDCWD			(-2)
#define DARWIN_AT_EACCESS		0x0010
#define DARWIN_AT_SYMLINK_NOFOLLOW	0x0020
#define DARWIN_AT_SYMLINK_FOLLOW	0x0040
#define DARWIN_AT_REMOVEDIR		0x0080
#define DARWIN_AT_REMOVEDIR_DATALESS	0x0100
#define DARWIN_AT_REALDEV		0x0200
#define DARWIN_AT_FDONLY		0x0400

#define DARWIN_O_DP_AUTHENTICATE	0x0004

#define DARWIN_RENAME_SWAP		0x2
#define DARWIN_RENAME_EXCL		0x4

static int at_fd(int fd)
{
	return fd == DARWIN_AT_FDCWD ? AT_FDCWD : fd == AT_FDCWD ? -1 : fd;
}

/* Returns the Linux flags, or an error if one is not in @valid */
static int at_flags(u32 flags, u32 valid)
{
	int ret = 0;

	if (flags & ~valid)
		return -EINVAL;
	if (flags & DARWIN_AT_EACCESS)
		ret |= AT_EACCESS;
	if (flags & DARWIN_AT_SYMLINK_NOFOLLOW)
		ret |= AT_SYMLINK_NOFOLLOW;
	if (flags & DARWIN_AT_SYMLINK_FOLLOW)
		ret |= AT_SYMLINK_FOLLOW;
	if (flags & (DARWIN_AT_REMOVEDIR | DARWIN_AT_REMOVEDIR_DATALESS))
		ret |= AT_REMOVEDIR;
	return ret;
}

static s64 darwin_openat(struct darwin_call *call)
{
	return darwin_open_at(call, at_fd(call->args[0]), call->args[1], call->args[2],
			      call->args[3]);
}

/* A class of data protection comes third, and its flags. Nothing is encrypted. */
static s64 darwin_open_dprotected(struct darwin_call *call)
{
	return darwin_open_at(call, AT_FDCWD, call->args[0], call->args[1], call->args[4]);
}

/* The same next to a directory, and with a descriptor that says who may open it */
static s64 darwin_openat_dprotected(struct darwin_call *call)
{
	if (call->args[4] & DARWIN_O_DP_AUTHENTICATE)
		return -EOPNOTSUPP;
	return darwin_open_at(call, at_fd(call->args[0]), call->args[1], call->args[2],
			      call->args[5]);
}

static s64 darwin_renameatx(struct darwin_call *call)
{
	u32 dflags = call->args[4], flags = 0;

	if (dflags & ~(DARWIN_RENAME_SWAP | DARWIN_RENAME_EXCL))
		return -EINVAL;
	if (dflags & DARWIN_RENAME_SWAP)
		flags |= RENAME_EXCHANGE;
	if (dflags & DARWIN_RENAME_EXCL)
		flags |= RENAME_NOREPLACE;
	return LINUX_CALL(renameat2, at_fd(call->args[0]), call->args[1],
			  at_fd(call->args[2]), call->args[3], flags);
}

static s64 darwin_faccessat(struct darwin_call *call)
{
	int flags = at_flags(call->args[3], DARWIN_AT_EACCESS | DARWIN_AT_SYMLINK_NOFOLLOW);

	if (flags < 0)
		return flags;
	return LINUX_CALL(faccessat2, at_fd(call->args[0]), call->args[1], call->args[2], flags);
}

static s64 darwin_fchmodat(struct darwin_call *call)
{
	int flags = at_flags(call->args[3], DARWIN_AT_SYMLINK_NOFOLLOW);

	if (flags < 0)
		return flags;
	return LINUX_CALL(fchmodat2, at_fd(call->args[0]), call->args[1], call->args[2], flags);
}

static s64 darwin_fchownat(struct darwin_call *call)
{
	int flags = at_flags(call->args[4], DARWIN_AT_SYMLINK_NOFOLLOW);

	if (flags < 0)
		return flags;
	return LINUX_CALL(fchownat, at_fd(call->args[0]), call->args[1], call->args[2],
			  call->args[3], flags);
}

static s64 fstatat(struct darwin_call *call, bool ino64)
{
	int flags = at_flags(call->args[3], DARWIN_AT_SYMLINK_NOFOLLOW | DARWIN_AT_REALDEV |
					    DARWIN_AT_FDONLY);
	struct kstat stat;
	int ret;

	if (flags < 0)
		return flags;
	if (call->args[3] & DARWIN_AT_FDONLY)
		ret = darwin_get_fstat(call->args[0], &stat);
	else
		ret = vfs_fstatat(at_fd(call->args[0]), u64_to_user_ptr(call->args[1]), &stat,
				  flags);
	return ret ?: darwin_put_stat(call, &stat, call->args[2], ino64);
}

static s64 darwin_fstatat(struct darwin_call *call)
{
	return fstatat(call, false);
}

static s64 darwin_fstatat64(struct darwin_call *call)
{
	return fstatat(call, true);
}

static s64 darwin_linkat(struct darwin_call *call)
{
	int flags = at_flags(call->args[4], DARWIN_AT_SYMLINK_FOLLOW);

	if (flags < 0)
		return flags;
	return LINUX_CALL(linkat, at_fd(call->args[0]), call->args[1], at_fd(call->args[2]),
			  call->args[3], flags);
}

static s64 darwin_unlinkat(struct darwin_call *call)
{
	int flags = at_flags(call->args[2], DARWIN_AT_REMOVEDIR | DARWIN_AT_REMOVEDIR_DATALESS);
	s64 ret;

	if (flags < 0)
		return flags;
	ret = LINUX_CALL(unlinkat, at_fd(call->args[0]), call->args[1], flags);
	/* As for unlink() */
	return ret == -EISDIR ? -EPERM : ret;
}

static s64 darwin_readlinkat(struct darwin_call *call)
{
	return LINUX_CALL(readlinkat, at_fd(call->args[0]), call->args[1], call->args[2],
			  min(call->args[3], INT_MAX));
}

static s64 darwin_symlinkat(struct darwin_call *call)
{
	return LINUX_CALL(symlinkat, call->args[0], at_fd(call->args[1]), call->args[2]);
}

static s64 darwin_mkdirat(struct darwin_call *call)
{
	return LINUX_CALL(mkdirat, at_fd(call->args[0]), call->args[1], call->args[2]);
}

/* With the access control list, that no file has here. Its size is only asked with it. */
static s64 no_acl(struct darwin_call *call, s64 ret)
{
	if (!ret && call->args[2])
		ret = put_user(0, (u64 __user *)u64_to_user_ptr(call->args[3]));
	return ret;
}

static s64 darwin_stat64_extended(struct darwin_call *call)
{
	return no_acl(call, darwin_stat64(call));
}

static s64 darwin_lstat64_extended(struct darwin_call *call)
{
	return no_acl(call, darwin_lstat64(call));
}

static s64 darwin_fstat64_extended(struct darwin_call *call)
{
	return no_acl(call, darwin_fstat64(call));
}

static s64 darwin_mkfifoat(struct darwin_call *call)
{
	return LINUX_CALL(mknodat, at_fd(call->args[0]), call->args[1],
			  (call->args[2] & S_IALLUGO) | S_IFIFO, 0);
}

static s64 darwin_mknodat(struct darwin_call *call)
{
	u32 type = call->args[2] & S_IFMT;

	/* There is no way to make a device from here */
	if (type != S_IFIFO)
		return type == S_IFCHR || type == S_IFBLK ? -EPERM : -EINVAL;
	return darwin_mkfifoat(call);
}

/* The file is a link, that was opened with O_SYMLINK */
static s64 darwin_freadlink(struct darwin_call *call)
{
	CLASS(fd_raw, f)(call->args[0]);
	struct dentry *dentry;
	int ret;

	if (fd_empty(f))
		return -EBADF;
	dentry = fd_file(f)->f_path.dentry;
	if (!d_is_symlink(dentry))
		return -EINVAL;
	ret = security_inode_readlink(dentry);
	if (ret)
		return ret;
	return vfs_readlink(dentry, u64_to_user_ptr(call->args[1]),
			    min(call->args[2], INT_MAX));
}

/*
 * fsgetpath(char *buf, size_t size, const fsid_t *fsid, uint64_t file_id)
 *
 * Nothing finds any file from its number here. But this is what dyld asks about its
 * own file, that of the program and those of the shared cache, all of which the
 * process has mapped.
 */
static s64 darwin_fsgetpath(struct darwin_call *call)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct file *file = NULL;
	struct inode *inode;
	char *buf, *name;
	size_t size;
	u32 fsid[2];
	s64 ret;

	VMA_ITERATOR(vmi, mm, 0);

	if (copy_from_user(fsid, u64_to_user_ptr(call->args[2]), sizeof(fsid)))
		return -EFAULT;
	if (!call->args[1])
		return -EINVAL;

	if (mmap_read_lock_killable(mm))
		return -EINTR;
	for_each_vma(vmi, vma) {
		if (!vma->vm_file)
			continue;
		inode = file_inode(vma->vm_file);
		if (darwin_dev(inode->i_sb->s_dev) != fsid[0] || inode->i_ino != call->args[3])
			continue;
		file = get_file(vma->vm_file);
		break;
	}
	mmap_read_unlock(mm);
	if (!file)
		return -ENOENT;

	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf) {
		ret = -ENOMEM;
		goto out;
	}
	name = d_path(&file->f_path, buf, PATH_MAX);
	if (IS_ERR(name)) {
		ret = PTR_ERR(name);
	} else if (d_unlinked(file->f_path.dentry)) {
		ret = -ENOENT;
	} else {
		size = strlen(name) + 1;
		if (size > call->args[1])
			ret = -ENOSPC;
		else if (copy_to_user(u64_to_user_ptr(call->args[0]), name, size))
			ret = -EFAULT;
		else
			ret = size;
	}
	kfree(buf);
out:
	fput(file);
	return ret;
}

static s64 darwin_setattrlistat(struct darwin_call *call)
{
	int dfd = at_fd(call->args[0]);

	/* What follows is the same as for setattrlist() */
	memmove(call->args, call->args + 1, 5 * sizeof(*call->args));
	return darwin_setattrlist_at(call, dfd);
}

static s64 darwin_getattrlistat(struct darwin_call *call)
{
	int dfd = at_fd(call->args[0]);

	/* What follows is the same as for getattrlist() */
	memmove(call->args, call->args + 1, 5 * sizeof(*call->args));
	return darwin_getattrlist_at(call, dfd);
}

/* Libc copies the file itself then. It has flags for when that is not wanted. */
static s64 darwin_clonefile(struct darwin_call *call)
{
	return -EOPNOTSUPP;
}

/*
 * Guarded descriptors. A program puts a guard on its own descriptors to be ended
 * if another part of it closes them by mistake. Here nothing happens then: these
 * only do what the calls without a guard do.
 */

#define GUARD_CLOSE		0x01
#define GUARD_DUP		0x02
#define GUARD_SOCKET_IPC	0x04
#define GUARD_FILEPORT		0x08
#define GUARD_WRITE		0x10
#define GUARD_ALL		0x1f

static int check_guard(u64 uaddr, u32 flags)
{
	u64 guard;

	if (!(flags & GUARD_DUP) || (flags & ~GUARD_ALL))
		return -EINVAL;
	if (get_user(guard, (u64 __user *)u64_to_user_ptr(uaddr)))
		return -EFAULT;
	return guard ? 0 : -EINVAL;
}

/* guarded_open_np(const char *path, const guardid_t *guard, u_int guardflags, int flags, int mode) */
static s64 darwin_guarded_open(struct darwin_call *call)
{
	int ret = check_guard(call->args[1], call->args[2]);

	if (!(call->args[3] & DARWIN_O_CLOEXEC))
		return -EINVAL;
	return ret ?: darwin_open_at(call, AT_FDCWD, call->args[0], call->args[3], call->args[4]);
}

/* Followed by the class of data protection and its flags, then the mode */
static s64 darwin_guarded_open_dprotected(struct darwin_call *call)
{
	call->args[4] = call->args[6];
	return darwin_guarded_open(call);
}

static s64 darwin_guarded_kqueue(struct darwin_call *call)
{
	return check_guard(call->args[0], call->args[1]) ?: darwin_kqueue(call);
}

/*
 * change_fdguard_np(int fd, const guardid_t *guard, u_int guardflags,
 *		     const guardid_t *new, u_int newflags, int *fdflags)
 *
 * A guarded descriptor is closed by exec. When the guard goes away, the caller
 * gives the flags back that it got.
 */
static s64 darwin_change_fdguard(struct darwin_call *call)
{
	int __user *uflags = u64_to_user_ptr(call->args[5]);
	int fd = call->args[0], wanted = 0, ret;
	s64 old;

	if (uflags && get_user(wanted, uflags))
		return -EFAULT;
	old = LINUX_CALL(fcntl, fd, F_GETFD);
	if (old < 0)
		return old;
	if (uflags && put_user((int)old & FD_CLOEXEC, uflags))
		return -EFAULT;

	if (call->args[3]) {
		ret = check_guard(call->args[3], call->args[4]);
		if (ret)
			return ret;
		wanted = FD_CLOEXEC;
	} else if (!uflags) {
		return 0;
	}
	return LINUX_CALL(fcntl, fd, F_SETFD, wanted & FD_CLOEXEC);
}

static s64 darwin_guarded_write(struct darwin_call *call)
{
	return LINUX_CALL(write, call->args[0], call->args[2], call->args[3]);
}

static s64 darwin_guarded_pwrite(struct darwin_call *call)
{
	return LINUX_CALL(pwrite64, call->args[0], call->args[2], call->args[3], call->args[4]);
}

static s64 darwin_guarded_writev(struct darwin_call *call)
{
	return LINUX_CALL(writev, call->args[0], call->args[2], call->args[3]);
}

/*
 * The end of a program that has a reason to tell
 */

/* The namespace of the reason, its code, data with its size, then some text */
static void log_reason(const u64 *args)
{
	char text[128] = "";

	if (args[4] && strncpy_from_user(text, u64_to_user_ptr(args[4]), sizeof(text) - 1) < 0)
		text[0] = '\0';
	pr_info_ratelimited("%s[%d]: Darwin reason %llu, code %#llx: %*pE\n", current->comm,
			    task_pid_nr(current), args[0], args[1], (int)strlen(text), text);
}

static s64 darwin_abort_with_payload(struct darwin_call *call)
{
	log_reason(call->args);
	/* If this one does not end it, Libc uses the next call */
	return LINUX_CALL(tgkill, task_tgid_vnr(current), task_pid_vnr(current), SIGABRT);
}

/* The process comes first */
static s64 darwin_terminate_with_payload(struct darwin_call *call)
{
	if ((int)call->args[0] <= 0)
		return -EINVAL;
	log_reason(call->args + 1);
	return LINUX_CALL(kill, call->args[0], SIGKILL);
}

/* Only a report: the program goes on */
static s64 darwin_os_fault_with_payload(struct darwin_call *call)
{
	log_reason(call->args);
	return 0;
}

/*
 * What dyld is allowed to do
 */

#define AMFI_CHECK_DYLD_POLICY		0x5a

/* What it says about the program */
#define DYLD_HAS_RESTRICT		0x02	/* its __RESTRICT segment */

/* What the user of the program may choose, and what the program itself may */
#define DYLD_ALLOW_AT_PATH		0x01	/* paths from where the program is */
#define DYLD_ALLOW_PATH_VARS		0x02
#define DYLD_ALLOW_OTHER_CACHE		0x04
#define DYLD_ALLOW_FALLBACK_PATHS	0x08
#define DYLD_ALLOW_PRINT_VARS		0x10
#define DYLD_ALLOW_INTERPOSING		0x40
#define DYLD_ALLOW_EMBEDDED_VARS	0x80

/*
 * A program that got rights from its file is not for the user to change, nor one
 * that the user may not even read.
 */
static bool has_file_rights(struct darwin_call *call)
{
	return darwin_issetugid(call) ||
	       task_exec_state_get_dumpable(current) != TASK_DUMPABLE_OWNER;
}

/*
 * The call of AppleMobileFileIntegrity from dyld. There is no public source for it:
 * the first word has the flags for the program, the second one is where the answer
 * goes. When there is none, as with an older kernel, dyld decides as here.
 */
s64 darwin_amfi(struct darwin_call *call)
{
	u64 args[2], allowed = DYLD_ALLOW_INTERPOSING;

	if (call->args[1] != AMFI_CHECK_DYLD_POLICY)
		return -ENOSYS;
	if (copy_from_user(args, u64_to_user_ptr(call->args[2]), sizeof(args)))
		return -EFAULT;
	if (!has_file_rights(call) && !(args[0] & DYLD_HAS_RESTRICT))
		allowed |= DYLD_ALLOW_AT_PATH | DYLD_ALLOW_PATH_VARS |
			   DYLD_ALLOW_OTHER_CACHE | DYLD_ALLOW_FALLBACK_PATHS |
			   DYLD_ALLOW_PRINT_VARS | DYLD_ALLOW_EMBEDDED_VARS;
	return put_user(allowed, (u64 __user *)u64_to_user_ptr(args[1]));
}

/*
 * Others
 */

/* The user that only this thread acts for. There is none. */
static s64 darwin_gettid(struct darwin_call *call)
{
	return -ESRCH;
}

/* For what translates programs of another processor. There is none. */
static s64 darwin_crossarch_trap(struct darwin_call *call)
{
	return call->args[0] ? -EINVAL : -EOPNOTSUPP;
}

/* The third argument is where mach_absolute_time() goes, for the same moment */
static s64 darwin_gettimeofday3(struct darwin_call *call)
{
	s64 ret = darwin_gettimeofday(call);

	if (ret >= 0 && call->args[2] &&
	    put_user(ktime_get_ns(), (u64 __user *)u64_to_user_ptr(call->args[2])))
		return -EFAULT;
	return ret;
}

static s64 darwin_pselect(struct darwin_call *call)
{
	void __user *umask = u64_to_user_ptr(call->args[5]);
	void __user *uts = u64_to_user_ptr(call->args[4]);
	struct darwin_timespec64 ts;
	struct timespec64 end;
	sigset_t set;
	u32 mask;
	s64 ret;

	if (uts) {
		if (copy_from_user(&ts, uts, sizeof(ts)))
			return -EFAULT;
		if (poll_select_set_timeout(&end, ts.tv_sec, ts.tv_nsec))
			return -EINVAL;
	}
	if (umask) {
		if (get_user(mask, (u32 __user *)umask))
			return -EFAULT;
		darwin_to_linux_sigset(&set, mask);
		set_restore_sigmask();
		current->saved_sigmask = current->blocked;
		set_current_blocked(&set);
	}
	ret = core_sys_select(call->args[0], u64_to_user_ptr(call->args[1]),
			      u64_to_user_ptr(call->args[2]), u64_to_user_ptr(call->args[3]),
			      uts ? &end : NULL);
	restore_saved_sigmask_unless(ret == -ERESTARTNOHAND);
	/* A handler that asks for a restart does not get one */
	return ret == -ERESTARTNOHAND ? -EINTR : ret;
}

#define GETENTROPY_MAX	256

static s64 darwin_getentropy(struct darwin_call *call)
{
	s64 ret;

	if (call->args[1] > GETENTROPY_MAX)
		return -EINVAL;
	ret = LINUX_CALL(getrandom, call->args[0], call->args[1], 0);
	return ret < 0 ? ret : 0;
}

/*
 * What the owner of the machine lets programs do, against the system itself. As if
 * all of this had been turned off, but not as if this were a machine of Apple.
 */
#define CSR_CHECK		0
#define CSR_GET_CONFIG		1
#define CSR_CONFIG		0x6f

static s64 darwin_csrctl(struct darwin_call *call)
{
	u32 __user *uconfig = u64_to_user_ptr(call->args[1]);
	u32 mask;

	if ((u32)call->args[0] > CSR_GET_CONFIG)
		return -ENOSYS;
	if (!uconfig || call->args[2] != sizeof(*uconfig))
		return -EINVAL;
	if (call->args[0] == CSR_GET_CONFIG)
		return put_user(CSR_CONFIG, uconfig);
	if (get_user(mask, uconfig))
		return -EFAULT;
	return mask & CSR_CONFIG ? 0 : -EPERM;
}

/* In the unit of mach_absolute_time() */
static s64 darwin_thread_selfusage(struct darwin_call *call)
{
	return task_sched_runtime(current);
}

/* Traces for a tool of Apple. They cost nothing as long as nobody asks for them. */
static s64 darwin_kdebug_trace(struct darwin_call *call)
{
	return 0;
}

/* The same as proc_info(), unless there are flags about a process that ends */
static s64 darwin_proc_info_extended_id(struct darwin_call *call)
{
	if (call->args[3])
		return -EINVAL;
	/* The identity of the process is not checked, as there are no flags */
	call->args[3] = call->args[5];
	call->args[4] = call->args[6];
	call->args[5] = call->args[7];
	return darwin_proc_info(call);
}

static const struct darwin_sysent sysent[] = {
	[38]	= HANDLER("i", darwin_crossarch_trap),
	[116]	= HANDLER("ppp", darwin_gettimeofday3),
	[170]	= HANDLER("iipp", darwin_csops),
	[178]	= HANDLER("", darwin_kdebug_trace),
	[179]	= HANDLER("", darwin_kdebug_trace),
	[180]	= HANDLER("", darwin_kdebug_trace),
	[216]	= HANDLER("piiii", darwin_open_dprotected),
	[218]	= HANDLER("ipiiiii", darwin_openat_dprotected),
	[274]	= HANDLER("pppppp", darwin_sysctlbyname),
	[286]	= HANDLER("pp", darwin_gettid),
	[341]	= HANDLER("pppp", darwin_stat64_extended),
	[342]	= HANDLER("pppp", darwin_lstat64_extended),
	[343]	= HANDLER("ippp", darwin_fstat64_extended),
	[294]	= HANDLER("p", darwin_shared_region_check),
	[369]	= HANDLER("ipipiip", darwin_kevent64),
	[374]	= HANDLER("ipipippi", darwin_kevent_qos),
	[375]	= HANDLER("qpipippi", darwin_kevent_id),
	[394]	= HANDLER("ippppp", darwin_pselect),
	[395]	= HANDLER("ippppp", darwin_pselect),
	[427]	= HANDLER("pppq", darwin_fsgetpath),
	[441]	= HANDLER("ppiii", darwin_guarded_open),
	[442]	= HANDLER("ip", darwin_close),
	[443]	= HANDLER("pi", darwin_guarded_kqueue),
	[444]	= HANDLER("ipipip", darwin_change_fdguard),
	[461]	= HANDLER("ipppq", darwin_getattrlistbulk),
	[462]	= HANDLER("ipipi", darwin_clonefile),
	[463]	= HANDLER("ipii", darwin_openat),
	[464]	= HANDLER("ipii", darwin_openat),
	[465]	= HANDLER("ipip", darwin_renameatx),
	[466]	= HANDLER("ipii", darwin_faccessat),
	[467]	= HANDLER("ipii", darwin_fchmodat),
	[468]	= HANDLER("ipiii", darwin_fchownat),
	[469]	= HANDLER("ippi", darwin_fstatat),
	[470]	= HANDLER("ippi", darwin_fstatat64),
	[471]	= HANDLER("ipipi", darwin_linkat),
	[472]	= HANDLER("ipi", darwin_unlinkat),
	[473]	= HANDLER("ippp", darwin_readlinkat),
	[474]	= HANDLER("pip", darwin_symlinkat),
	[475]	= HANDLER("ipi", darwin_mkdirat),
	[476]	= HANDLER("ippppp", darwin_getattrlistat),
	[478]	= HANDLER("pppp", darwin_bsdthread_ctl),
	[482]	= HANDLER("", darwin_thread_selfusage),
	[483]	= HANDLER("ipp", darwin_csrctl),
	[484]	= HANDLER("ppiiiii", darwin_guarded_open_dprotected),
	[485]	= HANDLER("ippp", darwin_guarded_write),
	[486]	= HANDLER("ipppq", darwin_guarded_pwrite),
	[487]	= HANDLER("ippi", darwin_guarded_writev),
	[488]	= HANDLER("ipipi", darwin_renameatx),
	[500]	= HANDLER("pp", darwin_getentropy),
	[515]	= HANDLER("ipqi", darwin_ulock_wait),
	[516]	= HANDLER("ipq", darwin_ulock_wake),
	[517]	= HANDLER("iipi", darwin_clonefile),
	[520]	= HANDLER("iiqpipq", darwin_terminate_with_payload),
	[521]	= HANDLER("iqpipq", darwin_abort_with_payload),
	[524]	= HANDLER("ippppp", darwin_setattrlistat),
	[529]	= HANDLER("iqpipq", darwin_os_fault_with_payload),
	[536]	= HANDLER("ipip", darwin_shared_region_map),
	[540]	= LINUX("ipiq", preadv),
	[541]	= LINUX("ipiq", pwritev),
	[542]	= LINUX("ipiq", preadv),
	[543]	= LINUX("ipiq", pwritev),
	[544]	= HANDLER("ipqqq", darwin_ulock_wait2),
	[545]	= HANDLER("iiiiqqpi", darwin_proc_info_extended_id),
	[551]	= HANDLER("ipp", darwin_freadlink),
	[553]	= HANDLER("ipi", darwin_mkfifoat),
	[554]	= HANDLER("ipii", darwin_mknodat),
};

const struct darwin_sysent *darwin_macos11_lookup(unsigned int nr)
{
	if (nr >= ARRAY_SIZE(sysent))
		return NULL;
	nr = array_index_nospec(nr, ARRAY_SIZE(sysent));
	return sysent[nr].args ? &sysent[nr] : NULL;
}
