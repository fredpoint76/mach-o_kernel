// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin BSD system calls on top of the Linux ones.
 *
 * Calls that only differ by their number go straight to the Linux system call
 * of the same ABI, compat layer included. The others have a handler here.
 */
#include <linux/array_size.h>
#include <linux/compat.h>
#include <linux/darwin.h>
#include <linux/export.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/nospec.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/posix-timers.h>
#include <linux/ptrace.h>
#include <linux/resource.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/seccomp.h>
#include <linux/signal.h>
#include <linux/stat.h>
#include <linux/syscalls.h>
#include <linux/time64.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <uapi/linux/magic.h>
#include <uapi/linux/wait.h>

#include <asm/darwin.h>

#include "../exit.h"
#include "internal.h"

static void __user *user_ptr(u64 arg)
{
	return (void __user *)(unsigned long)arg;
}

#define LINUX_CALL(call, name) \
	darwin_linux_syscall((call)->abi32, \
			     (call)->abi32 ? DARWIN_NR32(name) : DARWIN_NR64(name), \
			     (call)->args)

static s64 darwin_sys_fork(struct darwin_call *call)
{
	return darwin_arch_fork(false);
}

static s64 darwin_sys_vfork(struct darwin_call *call)
{
	return darwin_arch_fork(true);
}

/* Newer architectures of Linux do not have this one */
static s64 darwin_getpgrp(struct darwin_call *call)
{
	return task_pgrp_vnr(current);
}

static s64 darwin_execve(struct darwin_call *call)
{
	s64 ret = LINUX_CALL(call, execve);

	/* On success the registers belong to the new program */
	call->keep_regs = !ret;
	return ret;
}

/* The lock comes first: another process may still use the contents */
static int lock_and_truncate(struct darwin_call *call, int fd, int dflags)
{
	const u64 args[DARWIN_MAX_ARGS] = {
		fd,
		(dflags & DARWIN_O_EXLOCK ? LOCK_EX : LOCK_SH) |
		(dflags & DARWIN_O_NONBLOCK ? LOCK_NB : 0),
	};
	int ret;

	ret = darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(flock) :
							      DARWIN_NR64(flock), args);
	if (ret || !(dflags & DARWIN_O_TRUNC))
		return ret;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	if (!S_ISREG(file_inode(fd_file(f))->i_mode))
		return 0;
	return ksys_ftruncate(fd, 0, 0);
}

s64 darwin_open_at(struct darwin_call *call, int dfd, u64 upath, int dflags, umode_t mode)
{
	const char __user *path = user_ptr(upath);
	int flags = darwin_to_linux_open_flags(dflags);
	bool lock = dflags & (DARWIN_O_SHLOCK | DARWIN_O_EXLOCK);
	s64 fd, ret;

	if (flags < 0)
		return flags;
	/* Only to watch it, or to have its attributes */
	if (dflags & DARWIN_O_EVTONLY)
		flags = O_PATH | (flags & (O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	/* The link itself, if this is one */
	if (dflags & DARWIN_O_SYMLINK)
		flags |= O_NOFOLLOW;
	if (lock)
		flags &= ~O_TRUNC;

	fd = do_sys_open(dfd, path, flags, mode);
	if (fd == -ELOOP && (dflags & DARWIN_O_SYMLINK))
		return do_sys_open(dfd, path, O_PATH | O_NOFOLLOW | (flags & O_CLOEXEC), 0);
	if (fd < 0 || !lock || (flags & O_PATH))
		return fd;

	ret = lock_and_truncate(call, fd, dflags);
	if (ret) {
		close_fd(fd);
		return ret;
	}
	return fd;
}

static s64 darwin_open(struct darwin_call *call)
{
	return darwin_open_at(call, AT_FDCWD, call->args[0], call->args[1], call->args[2]);
}

s64 darwin_close(struct darwin_call *call)
{
	s64 ret = LINUX_CALL(call, close);

	/* The descriptor is gone, even with another error */
	if (ret != -EBADF)
		darwin_kqueue_fd_closed(call->args[0]);
	return ret;
}

static s64 darwin_dup2(struct darwin_call *call)
{
	s64 ret = LINUX_CALL(call, dup2);

	if (ret >= 0)
		darwin_kqueue_fd_closed(ret);
	return ret;
}

static s64 darwin_pipe(struct darwin_call *call)
{
	int fds[2], ret;

	/* The descriptors come back in registers, there is no argument */
	ret = do_pipe_flags(fds, 0);
	if (ret)
		return ret;
	call->rval2 = fds[1];
	return fds[0];
}

static s64 darwin_kill(struct darwin_call *call)
{
	if (call->args[1]) {
		int sig = darwin_to_linux_signal(call->args[1]);

		if (!sig)
			return -EINVAL;
		call->args[1] = sig;
	}
	return LINUX_CALL(call, kill);
}

/* A signal for a thread, given by its port. abort() relies on it. */
static s64 darwin_pthread_kill(struct darwin_call *call)
{
	struct pid *pid;
	int sig = 0;

	if (call->args[1]) {
		sig = darwin_to_linux_signal(call->args[1]);
		if (!sig)
			return -EINVAL;
	}
	pid = darwin_mach_thread_pid(call->args[0]);
	if (!pid)
		return -ESRCH;
	call->args[0] = task_tgid_vnr(current);
	call->args[1] = pid_vnr(pid);
	call->args[2] = sig;
	put_pid(pid);
	/* This also checks that the thread is one of this process */
	return LINUX_CALL(call, tgkill);
}

static int put_rusage(u64 uaddr, const struct rusage *ru, bool abi32)
{
	union {
		struct darwin_rusage32 r32;
		struct darwin_rusage64 r64;
	} out = {};
	/* Same order on both sides, starting with ru_maxrss */
	const __kernel_long_t *longs = &ru->ru_maxrss;
	size_t size;

	if (abi32) {
		FILL_TIMEVAL(out.r32.ru_utime, ru->ru_utime);
		FILL_TIMEVAL(out.r32.ru_stime, ru->ru_stime);
		for (int i = 0; i < ARRAY_SIZE(out.r32.ru_long); i++)
			out.r32.ru_long[i] = longs[i];
		/* Bytes on Darwin, kilobytes on Linux */
		out.r32.ru_long[0] = min_t(u64, (u64)ru->ru_maxrss << 10, S32_MAX);
		size = sizeof(out.r32);
	} else {
		FILL_TIMEVAL(out.r64.ru_utime, ru->ru_utime);
		FILL_TIMEVAL(out.r64.ru_stime, ru->ru_stime);
		for (int i = 0; i < ARRAY_SIZE(out.r64.ru_long); i++)
			out.r64.ru_long[i] = longs[i];
		out.r64.ru_long[0] = (u64)ru->ru_maxrss << 10;
		size = sizeof(out.r64);
	}
	return copy_to_user(user_ptr(uaddr), &out, size) ? -EFAULT : 0;
}

static s64 darwin_wait4(struct darwin_call *call)
{
	int __user *ustatus = user_ptr(call->args[1]);
	int dopts = call->args[2], options = 0, status;
	struct rusage ru = {};
	long pid;

	if (dopts & ~(DARWIN_WNOHANG | DARWIN_WUNTRACED | DARWIN_WCONTINUED))
		return -EINVAL;
	if (dopts & DARWIN_WNOHANG)
		options |= WNOHANG;
	if (dopts & DARWIN_WUNTRACED)
		options |= WUNTRACED;
	if (dopts & DARWIN_WCONTINUED)
		options |= WCONTINUED;

	pid = kernel_wait4(call->args[0], ustatus, options, &ru);
	if (pid <= 0)
		return pid;

	if (ustatus && (get_user(status, ustatus) ||
			put_user(linux_to_darwin_wait_status(status), ustatus)))
		return -EFAULT;
	if (call->args[3] && put_rusage(call->args[3], &ru, call->abi32))
		return -EFAULT;
	return pid;
}

/* waitid(int type, int id, siginfo_t *info, int options) */
static s64 darwin_waitid(struct darwin_call *call)
{
	const u32 states = DARWIN_WEXITED | DARWIN_WSTOPPED | DARWIN_WCONTINUED;
	int which = call->args[0], id = call->args[1], options = 0;
	u32 dopts = call->args[3];
	struct waitid_info wait = {};
	struct kernel_siginfo info;
	union darwin_siginfo out = {};
	size_t size = call->abi32 ? sizeof(out.si32) : sizeof(out.si64);
	long ret;

	/* The types have the same numbers. XNU has no P_PIDFD. */
	if (!(dopts & states) || (dopts & ~(states | DARWIN_WNOHANG | DARWIN_WNOWAIT)) ||
	    which < P_ALL || which > P_PGID)
		return -EINVAL;
	if (dopts & DARWIN_WNOHANG)
		options |= WNOHANG;
	if (dopts & DARWIN_WEXITED)
		options |= WEXITED;
	if (dopts & DARWIN_WSTOPPED)
		options |= WSTOPPED;
	if (dopts & DARWIN_WCONTINUED)
		options |= WCONTINUED;
	if (dopts & DARWIN_WNOWAIT)
		options |= WNOWAIT;

	ret = kernel_waitid(which, id, &wait, options, NULL);
	if (ret < 0)
		return ret;
	if (ret) {
		clear_siginfo(&info);
		info.si_signo = SIGCHLD;
		info.si_code = wait.cause;
		info.si_pid = wait.pid;
		info.si_status = wait.status;
		darwin_fill_siginfo(&out, &info, call->abi32, 0, 0);
	}
	return copy_to_user(user_ptr(call->args[2]), &out, size) ? -EFAULT : 0;
}

/*
 * XNU counts no link for a pipe or a socket, as these have no name. A pipe with a
 * name, which is a FIFO, does have one: programs tell them apart by this.
 */
int darwin_get_fstat(int fd, struct kstat *stat)
{
	CLASS(fd_raw, f)(fd);
	unsigned long magic;
	int ret;

	if (fd_empty(f))
		return -EBADF;
	ret = vfs_getattr(&fd_file(f)->f_path, stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
	if (ret)
		return ret;
	magic = file_inode(fd_file(f))->i_sb->s_magic;
	if (magic == PIPEFS_MAGIC || magic == SOCKFS_MAGIC)
		stat->nlink = 0;
	return 0;
}

s64 darwin_put_stat(struct darwin_call *call, const struct kstat *stat, u64 uaddr, bool ino64)
{
	union darwin_stat_buf buf;
	size_t size = darwin_fill_stat(&buf, stat, call->abi32, ino64);

	return copy_to_user(user_ptr(uaddr), &buf, size) ? -EFAULT : 0;
}

static s64 stat_path(struct darwin_call *call, int flags, bool ino64)
{
	struct kstat stat;
	int error = vfs_fstatat(AT_FDCWD, user_ptr(call->args[0]), &stat, flags);

	return error ?: darwin_put_stat(call, &stat, call->args[1], ino64);
}

static s64 stat_fd(struct darwin_call *call, bool ino64)
{
	struct kstat stat;
	int error = darwin_get_fstat(call->args[0], &stat);

	return error ?: darwin_put_stat(call, &stat, call->args[1], ino64);
}

static s64 darwin_stat(struct darwin_call *call)
{
	return stat_path(call, 0, false);
}

static s64 darwin_lstat(struct darwin_call *call)
{
	return stat_path(call, AT_SYMLINK_NOFOLLOW, false);
}

static s64 darwin_fstat(struct darwin_call *call)
{
	return stat_fd(call, false);
}

s64 darwin_stat64(struct darwin_call *call)
{
	return stat_path(call, 0, true);
}

s64 darwin_lstat64(struct darwin_call *call)
{
	return stat_path(call, AT_SYMLINK_NOFOLLOW, true);
}

s64 darwin_fstat64(struct darwin_call *call)
{
	return stat_fd(call, true);
}

static int fcntl_lock(int fd, int cmd, u64 uaddr)
{
	static const s16 to_linux[] = {
		[DARWIN_F_RDLCK] = F_RDLCK,
		[DARWIN_F_UNLCK] = F_UNLCK,
		[DARWIN_F_WRLCK] = F_WRLCK,
	};
	struct darwin_flock dfl;
#if BITS_PER_LONG == 32
	struct flock64 fl = {};
#else
	struct flock fl = {};
#endif
	int ret;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	if (copy_from_user(&dfl, user_ptr(uaddr), sizeof(dfl)))
		return -EFAULT;
	if (dfl.l_type < DARWIN_F_RDLCK || dfl.l_type > DARWIN_F_WRLCK)
		return -EINVAL;

	fl.l_type = to_linux[dfl.l_type];
	fl.l_whence = dfl.l_whence;
	fl.l_start = dfl.l_start;
	fl.l_len = dfl.l_len;

	ret = security_file_fcntl(fd_file(f), cmd, uaddr);
	if (ret)
		return ret;

#if BITS_PER_LONG == 32
	cmd += F_GETLK64 - F_GETLK;
	if (cmd != F_GETLK64)
		return fcntl_setlk64(fd, fd_file(f), cmd, &fl);
	ret = fcntl_getlk64(fd_file(f), cmd, &fl);
#else
	if (cmd != F_GETLK)
		return fcntl_setlk(fd, fd_file(f), cmd, &fl);
	ret = fcntl_getlk(fd_file(f), cmd, &fl);
#endif
	if (ret)
		return ret;

	for (int i = DARWIN_F_RDLCK; i <= DARWIN_F_WRLCK; i++)
		if (to_linux[i] == fl.l_type)
			dfl.l_type = i;
	if (fl.l_type != F_UNLCK) {
		dfl.l_whence = fl.l_whence;
		dfl.l_start = fl.l_start;
		dfl.l_len = fl.l_len;
		dfl.l_pid = fl.l_pid;
	}
	return copy_to_user(user_ptr(uaddr), &dfl, sizeof(dfl)) ? -EFAULT : 0;
}

static s64 linux_fcntl(struct darwin_call *call, int cmd, u64 arg)
{
	call->args[1] = cmd;
	call->args[2] = arg;
	if (call->abi32)
		return darwin_linux_syscall(true, DARWIN_NR32(fcntl64), call->args);
	return darwin_linux_syscall(false, DARWIN_NR64(fcntl), call->args);
}

static s64 darwin_read(struct darwin_call *call)
{
	s64 ret = LINUX_CALL(call, read);

	return ret == -EIO && darwin_pty_ended(call->args[0]) ? 0 : ret;
}

static s64 darwin_readv(struct darwin_call *call)
{
	s64 ret = LINUX_CALL(call, readv);

	return ret == -EIO && darwin_pty_ended(call->args[0]) ? 0 : ret;
}

/* Whether a write to a pipe without readers only fails, for this open file */
static void assign_no_sigpipe(struct file *file, bool val)
{
	guard(spinlock)(&file->f_lock);
	if (val)
		file->f_iocb_flags |= IOCB_NOSIGNAL;
	else
		file->f_iocb_flags &= ~IOCB_NOSIGNAL;
}

static s64 fcntl_no_sigpipe(int fd, bool set, bool val)
{
	CLASS(fd, f)(fd);
	struct socket *sock;

	if (fd_empty(f))
		return -EBADF;
	/* The same as SO_NOSIGPIPE */
	sock = IS_ENABLED(CONFIG_NET) ? sock_from_file(fd_file(f)) : NULL;
	if (sock && set)
		assign_bit(SOCK_NOSIGPIPE, &sock->flags, val);
	else if (sock)
		return test_bit(SOCK_NOSIGPIPE, &sock->flags);
	else if (set)
		assign_no_sigpipe(fd_file(f), val);
	else
		return !!(fd_file(f)->f_iocb_flags & IOCB_NOSIGNAL);
	return 0;
}

/* Linux computes f_iocb_flags again when the flags change */
static s64 set_file_flags(struct darwin_call *call, int flags)
{
	CLASS(fd, f)(call->args[0]);
	bool no_sigpipe;
	s64 ret;

	if (fd_empty(f))
		return -EBADF;
	no_sigpipe = fd_file(f)->f_iocb_flags & IOCB_NOSIGNAL;
	ret = linux_fcntl(call, F_SETFL, flags);
	if (no_sigpipe)
		assign_no_sigpipe(fd_file(f), true);
	return ret;
}

static s64 darwin_fcntl(struct darwin_call *call)
{
	int fd = call->args[0], flags;
	u64 arg = call->args[2];
	s64 ret;

	switch ((int)call->args[1]) {
	case DARWIN_F_DUPFD:
		return linux_fcntl(call, F_DUPFD, arg);
	case DARWIN_F_DUPFD_CLOEXEC:
		return linux_fcntl(call, F_DUPFD_CLOEXEC, arg);
	case DARWIN_F_GETFD:
		return linux_fcntl(call, F_GETFD, 0);
	case DARWIN_F_SETFD:
		return linux_fcntl(call, F_SETFD, arg);
	case DARWIN_F_GETFL:
		ret = linux_fcntl(call, F_GETFL, 0);
		return ret < 0 ? ret : linux_to_darwin_open_flags(ret);
	case DARWIN_F_SETFL:
		flags = darwin_to_linux_open_flags(arg);
		return flags < 0 ? flags : set_file_flags(call, flags);
	case DARWIN_F_GETOWN:
		return linux_fcntl(call, F_GETOWN, 0);
	case DARWIN_F_SETOWN:
		return linux_fcntl(call, F_SETOWN, arg);
	case DARWIN_F_GETLK:
		return fcntl_lock(fd, F_GETLK, arg);
	case DARWIN_F_SETLK:
		return fcntl_lock(fd, F_SETLK, arg);
	case DARWIN_F_SETLKW:
		return fcntl_lock(fd, F_SETLKW, arg);
	case DARWIN_F_FULLFSYNC:
		return LINUX_CALL(call, fsync);
	case DARWIN_F_GETPATH:
		return darwin_get_path(fd, arg);
	case DARWIN_F_SETNOSIGPIPE:
		return fcntl_no_sigpipe(fd, true, (int)arg);
	case DARWIN_F_GETNOSIGPIPE:
		return fcntl_no_sigpipe(fd, false, false);
	case DARWIN_F_ADDSIGS:
	case DARWIN_F_ADDFILESIGS:
		/* dyld gives the code signatures, which Linux does not check */
	case DARWIN_F_RDADVISE:
	case DARWIN_F_RDAHEAD:
	case DARWIN_F_NOCACHE:
		/* Hints. F_GETFD is only there to check the descriptor. */
		ret = linux_fcntl(call, F_GETFD, 0);
		return ret < 0 ? ret : 0;
	default:
		return DARWIN_MACOS11 ? darwin_macos11_fcntl(call) : -EINVAL;
	}
}

static s64 darwin_mmap(struct darwin_call *call)
{
	int flags = darwin_to_linux_mmap_flags(call->args[3]);
	int fd = call->args[4];
	u64 off = call->args[5];

	/* An anonymous mapping can have a Mach VM tag in place of the fd */
	if (flags & MAP_ANONYMOUS) {
		fd = -1;
		off = 0;
	}
	if (off & ~PAGE_MASK)
		return -EINVAL;
	if (off >> PAGE_SHIFT > ULONG_MAX)
		return -EOVERFLOW;

	/* The PROT_* values are the same */
	return ksys_mmap_pgoff(call->args[0], call->args[1], call->args[2],
			       flags, fd, off >> PAGE_SHIFT);
}

static s64 darwin_msync(struct darwin_call *call)
{
	call->args[2] = darwin_to_linux_msync_flags(call->args[2]);
	return LINUX_CALL(call, msync);
}

static s64 darwin_lseek(struct darwin_call *call)
{
	int whence = call->args[2];

	if (whence == DARWIN_SEEK_HOLE)
		whence = SEEK_HOLE;
	else if (whence == DARWIN_SEEK_DATA)
		whence = SEEK_DATA;
	else if (whence < 0 || whence > SEEK_END)
		return -EINVAL;

	CLASS(fd_pos, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	return vfs_llseek(fd_file(f), call->args[1], whence);
}

static s64 darwin_pread(struct darwin_call *call)
{
	return ksys_pread64(call->args[0], user_ptr(call->args[1]),
			    call->args[2], call->args[3]);
}

static s64 darwin_pwrite(struct darwin_call *call)
{
	return ksys_pwrite64(call->args[0], user_ptr(call->args[1]),
			     call->args[2], call->args[3]);
}

static s64 darwin_truncate(struct darwin_call *call)
{
	return ksys_truncate(user_ptr(call->args[0]), call->args[1]);
}

static s64 darwin_ftruncate(struct darwin_call *call)
{
	return ksys_ftruncate(call->args[0], call->args[1], FTRUNCATE_LFS);
}

/*
 * XNU of the time of Mac OS X 10.4 to 10.6 returns the time in registers, which
 * the libSystem stub stores. Later versions write it. Do both.
 */
s64 darwin_gettimeofday(struct darwin_call *call)
{
	struct timespec64 ts;
	int error = 0;

	ktime_get_real_ts64(&ts);
	if (call->args[0] && call->abi32) {
		struct darwin_timeval32 tv = {
			.tv_sec = ts.tv_sec,
			.tv_usec = ts.tv_nsec / NSEC_PER_USEC,
		};
		error = copy_to_user(user_ptr(call->args[0]), &tv, sizeof(tv));
	} else if (call->args[0]) {
		struct darwin_timeval64 tv = {
			.tv_sec = ts.tv_sec,
			.tv_usec = ts.tv_nsec / NSEC_PER_USEC,
		};
		error = copy_to_user(user_ptr(call->args[0]), &tv, sizeof(tv));
	}
	if (error)
		return -EFAULT;
	if (call->args[1] &&
	    copy_to_user(user_ptr(call->args[1]), &sys_tz, sizeof(sys_tz)))
		return -EFAULT;
	if (!call->args[0])
		return 0;
	call->rval2 = ts.tv_nsec / NSEC_PER_USEC;
	return ts.tv_sec;
}

/*
 * settimeofday(tv, tz)
 *
 * The time zone is only checked: setting that of Linux can move the clock.
 */
static s64 darwin_settimeofday(struct darwin_call *call)
{
	struct darwin_timeval32 tv32;
	struct darwin_timeval64 tv64;
	struct timespec64 ts;
	struct timezone tz;
	time64_t sec = 0;
	s32 usec = 0;

	if (!capable(CAP_SYS_TIME))
		return -EPERM;
	if (call->args[0] && call->abi32) {
		if (copy_from_user(&tv32, user_ptr(call->args[0]), sizeof(tv32)))
			return -EFAULT;
		sec = tv32.tv_sec;
		usec = tv32.tv_usec;
	} else if (call->args[0]) {
		if (copy_from_user(&tv64, user_ptr(call->args[0]), sizeof(tv64)))
			return -EFAULT;
		sec = tv64.tv_sec;
		usec = tv64.tv_usec;
	}
	if (call->args[1] && copy_from_user(&tz, user_ptr(call->args[1]), sizeof(tz)))
		return -EFAULT;
	if (!call->args[0])
		return 0;

	/* XNU has no EINVAL here. Lion borrows a second for the microseconds. */
	if (sec < 0 || sec >= TIME_SETTOD_SEC_MAX || (DARWIN_MACOS11 && usec < 0))
		return -EPERM;
	set_normalized_timespec64(&ts, sec, (s64)usec * NSEC_PER_USEC);
	if (ts.tv_sec < 0)
		return -EPERM;
	return do_sys_settimeofday64(&ts, NULL);
}

static s64 darwin_sigprocmask(struct darwin_call *call)
{
	u32 __user *uset = user_ptr(call->args[1]);
	u32 __user *uoset = user_ptr(call->args[2]);
	sigset_t set, oset;
	int how, ret;
	u32 mask;

	if (uset) {
		switch ((int)call->args[0]) {
		case DARWIN_SIG_BLOCK:
			how = SIG_BLOCK;
			break;
		case DARWIN_SIG_UNBLOCK:
			how = SIG_UNBLOCK;
			break;
		case DARWIN_SIG_SETMASK:
			how = SIG_SETMASK;
			break;
		default:
			return -EINVAL;
		}
		if (get_user(mask, uset))
			return -EFAULT;
		darwin_to_linux_sigset(&set, mask);
		sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
		ret = sigprocmask(how, &set, &oset);
		if (ret)
			return ret;
	} else {
		oset = current->blocked;
	}

	if (uoset && put_user(linux_to_darwin_sigset(&oset), uoset))
		return -EFAULT;
	return 0;
}

/*
 * The kernel does not call the handler itself but the trampoline, which is kept
 * where Linux has the restorer.
 */
static s64 darwin_sigaction(struct darwin_call *call)
{
	static const struct flag_pair {
		u32 darwin;
		unsigned long native;
	} map[] = {
		{ DARWIN_SA_ONSTACK,	SA_ONSTACK },
		{ DARWIN_SA_RESTART,	SA_RESTART },
		{ DARWIN_SA_RESETHAND,	SA_RESETHAND },
		{ DARWIN_SA_NOCLDSTOP,	SA_NOCLDSTOP },
		{ DARWIN_SA_NODEFER,	SA_NODEFER },
		{ DARWIN_SA_NOCLDWAIT,	SA_NOCLDWAIT },
		{ DARWIN_SA_SIGINFO,	SA_SIGINFO },
	};
	int sig = darwin_to_linux_signal(call->args[0]);
	void __user *uact = user_ptr(call->args[1]);
	void __user *uoact = user_ptr(call->args[2]);
	struct darwin_sigaction_in64 in = {};
	struct darwin_sigaction_out64 out = {};
	struct k_sigaction act = {}, oact = {};
	int ret;

	if (!sig)
		return -EINVAL;

	if (uact && call->abi32) {
		struct darwin_sigaction_in32 in32;

		if (copy_from_user(&in32, uact, sizeof(in32)))
			return -EFAULT;
		in.handler = in32.handler;
		in.tramp = in32.tramp;
		in.mask = in32.mask;
		in.flags = in32.flags;
	} else if (uact) {
		if (copy_from_user(&in, uact, sizeof(in)))
			return -EFAULT;
	}

	if (uact) {
		/* SIG_DFL and SIG_IGN have the same values */
		act.sa.sa_handler = (__sighandler_t)(unsigned long)in.handler;
		act.sa.sa_restorer = (__sigrestore_t)(unsigned long)in.tramp;
		darwin_to_linux_sigset(&act.sa.sa_mask, in.mask);
		for (int i = 0; i < ARRAY_SIZE(map); i++)
			if (in.flags & map[i].darwin)
				act.sa.sa_flags |= map[i].native;
	}

	ret = do_sigaction(sig, uact ? &act : NULL, uoact ? &oact : NULL);
	if (ret || !uoact)
		return ret;

	out.handler = (unsigned long)oact.sa.sa_handler;
	out.mask = linux_to_darwin_sigset(&oact.sa.sa_mask);
	for (int i = 0; i < ARRAY_SIZE(map); i++)
		if (oact.sa.sa_flags & map[i].native)
			out.flags |= map[i].darwin;

	if (call->abi32) {
		struct darwin_sigaction_out32 out32 = {
			.handler = out.handler,
			.mask = out.mask,
			.flags = out.flags,
		};
		return copy_to_user(uoact, &out32, sizeof(out32)) ? -EFAULT : 0;
	}
	return copy_to_user(uoact, &out, sizeof(out)) ? -EFAULT : 0;
}

static s64 darwin_sigaltstack(struct darwin_call *call)
{
	void __user *unew = user_ptr(call->args[0]);
	void __user *uold = user_ptr(call->args[1]);
	unsigned long sp = current_user_stack_pointer();
	struct darwin_sigaltstack64 new, old = {
		.sp	= current->sas_ss_sp,
		.size	= current->sas_ss_size,
		.flags	= !current->sas_ss_size ? DARWIN_SS_DISABLE :
			  on_sig_stack(sp) ? DARWIN_SS_ONSTACK : 0,
	};
	struct darwin_sigaltstack32 s32;

	if (unew && call->abi32) {
		if (copy_from_user(&s32, unew, sizeof(s32)))
			return -EFAULT;
		new.sp = s32.sp;
		new.size = s32.size;
		new.flags = s32.flags;
	} else if (unew) {
		if (copy_from_user(&new, unew, sizeof(new)))
			return -EFAULT;
	}

	if (uold && call->abi32) {
		s32.sp = old.sp;
		s32.size = old.size;
		s32.flags = old.flags;
		if (copy_to_user(uold, &s32, sizeof(s32)))
			return -EFAULT;
	} else if (uold) {
		if (copy_to_user(uold, &old, sizeof(old)))
			return -EFAULT;
	}

	if (!unew)
		return 0;
	if (new.flags & ~DARWIN_SS_DISABLE)
		return -EINVAL;
	if (on_sig_stack(sp))
		return new.flags ? -EINVAL : -EPERM;
	if (new.flags)
		new.sp = new.size = 0;
	else if (new.size < DARWIN_MINSIGSTKSZ)
		return -ENOMEM;

	current->sas_ss_sp = new.sp;
	current->sas_ss_size = new.size;
	current->sas_ss_flags = new.flags ? SS_DISABLE : 0;
	return 0;
}

static s64 darwin_sigpending(struct darwin_call *call)
{
	sigset_t set;

	scoped_guard(spinlock_irq, &current->sighand->siglock)
		sigorsets(&set, &current->pending.signal,
			  &current->signal->shared_pending.signal);
	sigandsets(&set, &current->blocked, &set);

	return put_user(linux_to_darwin_sigset(&set), (u32 __user *)user_ptr(call->args[0]));
}

/*
 * __sigwait(const sigset_t *set, int *sig)
 *
 * The signals do not have to be blocked, as Linux wants, and the other ones stay for
 * later while this waits.
 */
static s64 darwin_sigwait(struct darwin_call *call)
{
	sigset_t set, all, old = current->blocked;
	struct kernel_siginfo info;
	u32 mask;
	int sig;

	if (!call->args[0])
		return -EINVAL;
	if (get_user(mask, (u32 __user *)user_ptr(call->args[0])))
		return -EFAULT;
	darwin_to_linux_sigset(&set, mask);
	sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
	if (sigisemptyset(&set))
		return -EINVAL;

	sigfillset(&all);
	do {
		set_current_blocked(&all);
		sig = do_sigtimedwait(&set, &info, NULL);
		set_current_blocked(&old);
	} while (sig < 0 && !signal_pending(current));
	/* To stop, for example */
	if (sig < 0)
		return -ERESTARTNOINTR;
	if (!call->args[1])
		return 0;
	return put_user(linux_to_darwin_signal(sig), (int __user *)user_ptr(call->args[1]));
}

/* The mask is passed by value */
static s64 darwin_sigsuspend(struct darwin_call *call)
{
	sigset_t set;

	darwin_to_linux_sigset(&set, call->args[0]);
	current->saved_sigmask = current->blocked;
	set_current_blocked(&set);

	while (!signal_pending(current)) {
		__set_current_state(TASK_INTERRUPTIBLE);
		schedule();
	}
	set_restore_sigmask();
	return -ERESTARTNOHAND;
}

s64 darwin_issetugid(struct darwin_call *call)
{
	const struct cred *cred = current_cred();

	return !uid_eq(cred->uid, cred->euid) || !gid_eq(cred->gid, cred->egid);
}

static s64 darwin_getdtablesize(struct darwin_call *call)
{
	return min(rlimit(RLIMIT_NOFILE), (unsigned long)INT_MAX);
}

static s64 darwin_madvise(struct darwin_call *call)
{
	int advice = call->args[2];
	s64 ret;

	switch (advice) {
	case DARWIN_MADV_NORMAL ... DARWIN_MADV_WILLNEED:
		/* The same values */
		break;
	case DARWIN_MADV_DONTNEED:
		/* Linux would throw the contents away */
		advice = MADV_COLD;
		break;
	case DARWIN_MADV_FREE:
	case DARWIN_MADV_FREE_REUSABLE:
		advice = MADV_FREE;
		break;
	case DARWIN_MADV_FREE_REUSE:
	case DARWIN_MADV_CAN_REUSE:
		/* Nothing to do for pages that MADV_FREE was used on */
		return 0;
	default:
		return -EINVAL;
	}
	call->args[2] = advice;
	ret = LINUX_CALL(call, madvise);
	/* Linux refuses the last two for some mappings, but these are only hints */
	return ret == -EINVAL && advice >= MADV_FREE &&
	       !(call->args[0] & ~PAGE_MASK) ? 0 : ret;
}

static int linux_rlimit(unsigned int which)
{
	/* Libc adds a flag for programs that want the POSIX behaviour */
	which &= ~DARWIN_RLIMIT_POSIX_FLAG;

	switch (which) {
	case RLIMIT_CPU:
	case RLIMIT_FSIZE:
	case RLIMIT_DATA:
	case RLIMIT_STACK:
	case RLIMIT_CORE:
		return which;
	case DARWIN_RLIMIT_AS:
		return RLIMIT_AS;
	case DARWIN_RLIMIT_MEMLOCK:
		return RLIMIT_MEMLOCK;
	case DARWIN_RLIMIT_NPROC:
		return RLIMIT_NPROC;
	case DARWIN_RLIMIT_NOFILE:
		return RLIMIT_NOFILE;
	}
	return -EINVAL;
}

/* The structure is the one of prlimit64(), with a smaller infinity */
static s64 darwin_getrlimit(struct darwin_call *call)
{
	int which = linux_rlimit(call->args[0]);
	struct rlimit rlim;
	u64 out[2];

	if (which < 0)
		return which;
	scoped_guard(task_lock, current->group_leader)
		rlim = current->signal->rlim[which];
	out[0] = min_t(u64, rlim.rlim_cur, DARWIN_RLIM_INFINITY);
	out[1] = min_t(u64, rlim.rlim_max, DARWIN_RLIM_INFINITY);
	if (BITS_PER_LONG == 32) {
		if (rlim.rlim_cur == RLIM_INFINITY)
			out[0] = DARWIN_RLIM_INFINITY;
		if (rlim.rlim_max == RLIM_INFINITY)
			out[1] = DARWIN_RLIM_INFINITY;
	}
	return copy_to_user(user_ptr(call->args[1]), out, sizeof(out)) ? -EFAULT : 0;
}

static s64 darwin_setrlimit(struct darwin_call *call)
{
	int which = linux_rlimit(call->args[0]);

	if (which < 0)
		return which;
	/* The infinity of Darwin is as good as infinite */
	call->args[2] = call->args[1];
	call->args[0] = 0;
	call->args[1] = which;
	call->args[3] = 0;
	return LINUX_CALL(call, prlimit64);
}

static s64 darwin_getrusage(struct darwin_call *call)
{
	int who = call->args[0];
	struct rusage ru;

	/* The same values */
	if (who != RUSAGE_SELF && who != RUSAGE_CHILDREN)
		return -EINVAL;
	getrusage(current, who, &ru);
	return put_rusage(call->args[1], &ru, call->abi32);
}

static s64 darwin_getpriority(struct darwin_call *call)
{
	s64 ret = LINUX_CALL(call, getpriority);

	/* From 40 to 1, so as not to look like an error. Do that differently. */
	return ret < 0 ? ret : (u32)(20 - (s32)ret);
}

#define IOPOL_CMD_GET		1
#define IOPOL_CMD_SET		2
#define IOPOL_TYPE_DISK		0
#define IOPOL_SCOPE_PROCESS	0
#define IOPOL_SCOPE_THREAD	1

enum { IOPOL_DEFAULT, IOPOL_NORMAL, IOPOL_PASSIVE, IOPOL_THROTTLE, IOPOL_COUNT };

struct darwin_iopol {
	s32	scope;
	s32	type;
	s32	policy;
};

/*
 * iopolicysys(cmd, struct darwin_iopol *)
 *
 * The policy of the disk accesses of a process or of a thread is only
 * remembered, it changes nothing. A new process has the one of its parent, a new
 * thread starts with IOPOL_NORMAL, which is what 0 stands for once stored.
 */
static s64 darwin_iopolicysys(struct darwin_call *call)
{
	void __user *uparam = user_ptr(call->args[1]);
	struct darwin_iopol param;
	bool thread;

	if (copy_from_user(&param, uparam, sizeof(param)))
		return -EFAULT;
	if (param.type != IOPOL_TYPE_DISK)
		return -EINVAL;
	if (param.scope != IOPOL_SCOPE_PROCESS && param.scope != IOPOL_SCOPE_THREAD)
		return -EINVAL;
	thread = param.scope == IOPOL_SCOPE_THREAD;

	switch ((int)call->args[0]) {
	case IOPOL_CMD_GET:
		param.policy = thread ? current->darwin_io_policy :
					READ_ONCE(current->signal->darwin_io_policy);
		param.policy ^= IOPOL_NORMAL;
		return copy_to_user(uparam, &param, sizeof(param)) ? -EFAULT : 0;
	case IOPOL_CMD_SET:
		if (param.policy < 0 || param.policy >= IOPOL_COUNT)
			return -EINVAL;
		if (thread)
			current->darwin_io_policy = param.policy ^ IOPOL_NORMAL;
		else
			WRITE_ONCE(current->signal->darwin_io_policy,
				   param.policy ^ IOPOL_NORMAL);
		return 0;
	default:
		return -EINVAL;
	}
}

/* The other two identities stay */
static void set_effective_id(struct darwin_call *call)
{
	call->args[1] = call->args[0];
	call->args[0] = -1;
	call->args[2] = -1;
}

static s64 darwin_seteuid(struct darwin_call *call)
{
	set_effective_id(call);
	if (call->abi32)
		return darwin_linux_syscall(true, DARWIN_NR32(setresuid32), call->args);
	return darwin_linux_syscall(false, DARWIN_NR64(setresuid), call->args);
}

static s64 darwin_setegid(struct darwin_call *call)
{
	set_effective_id(call);
	if (call->abi32)
		return darwin_linux_syscall(true, DARWIN_NR32(setresgid32), call->args);
	return darwin_linux_syscall(false, DARWIN_NR64(setresgid), call->args);
}

/* Darwin does not write the remaining time, and programs may rely on it */
static s64 darwin_select(struct darwin_call *call)
{
	void __user *utv = user_ptr(call->args[4]);
	struct darwin_timeval32 tv32;
	struct darwin_timeval64 tv64;
	struct timespec64 end;
	s64 ret;

	if (call->abi32) {
		if (utv && copy_from_user(&tv32, utv, sizeof(tv32)))
			return -EFAULT;
		ret = darwin_linux_syscall(true, DARWIN_NR32(_newselect), call->args);
		if (utv && copy_to_user(utv, &tv32, sizeof(tv32)))
			return -EFAULT;
		return ret;
	}

	if (utv) {
		if (copy_from_user(&tv64, utv, sizeof(tv64)))
			return -EFAULT;
		if (tv64.tv_usec < 0 || tv64.tv_usec >= USEC_PER_SEC ||
		    poll_select_set_timeout(&end, tv64.tv_sec,
					    tv64.tv_usec * NSEC_PER_USEC))
			return -EINVAL;
	}
	return core_sys_select(call->args[0], user_ptr(call->args[1]),
			       user_ptr(call->args[2]), user_ptr(call->args[3]),
			       utv ? &end : NULL);
}

#define DARWIN_SANDBOX_SET_PROFILE	0
#define DARWIN_SANDBOX_CHECK		2

/*
 * sandbox_check(): may this process do something, as far as its sandbox is
 * concerned? The answer goes to the address in the first word, 0 to allow it.
 * As no process is confined, all of them may do everything.
 *
 * There is no public source for this. What is known comes from the arguments
 * that 64-bit programs of Mac OS X 10.7 give: the second word is the process,
 * and the others, which are ignored, tell what it wants to do.
 */
static int sandbox_check(u64 uargs, bool abi32)
{
	u64 args[2];

	if (copy_from_user(args, user_ptr(uargs), sizeof(args)))
		return -EFAULT;
	/* These would not be 64-bit words */
	if (upper_32_bits(args[1]) || (abi32 && upper_32_bits(args[0])))
		return -EINVAL;
	scoped_guard(rcu) {
		if (!find_task_by_vpid(args[1]))
			return -ESRCH;
	}
	return put_user(0ULL, (u64 __user *)user_ptr(args[0]));
}

/*
 * __mac_syscall(char *policy, int call, void *arg): call a security module.
 *
 * Only for sandbox_check(), and for sandbox_init(), which confines a process:
 * the daemons of Mac OS X 10.7 stop if it fails. It does nothing. Those who trust
 * the profile of a program have to confine it by other means, so say it in the
 * log.
 */
static s64 darwin_mac_syscall(struct darwin_call *call)
{
	char policy[32];
	long len;

	len = strncpy_from_user(policy, user_ptr(call->args[0]), sizeof(policy));
	if (len < 0)
		return len;
	if (len == sizeof(policy))
		return -ENAMETOOLONG;
	if (DARWIN_MACOS11 && !strcmp(policy, "AMFI"))
		return darwin_amfi(call);
	if (strcmp(policy, "Sandbox"))
		return -ENOSYS;
	if (call->args[1] == DARWIN_SANDBOX_CHECK)
		return sandbox_check(call->args[2], call->abi32);
	if (call->args[1] != DARWIN_SANDBOX_SET_PROFILE)
		return -ENOSYS;
	if (!call->args[2])
		return -EFAULT;

	pr_warn_once("darwin: %s[%d] asked for a sandbox: it is NOT confined\n",
		     current->comm, task_tgid_nr(current));
	return 0;
}

/* Called by a thread that is about to exit */
static s64 darwin_disable_threadsignal(struct darwin_call *call)
{
	sigset_t set;

	if (call->args[0]) {
		sigfillset(&set);
		sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
		set_current_blocked(&set);
	}
	return 0;
}

#define DARWIN_NGROUPS		16

/*
 * initgroups(u_int size, gid_t *groups, int uid): as setgroups(), and gives the
 * user whose groups XNU can ask opendirectoryd for, when it is in more of them
 * than there is room for. Linux only knows those of the list.
 */
static s64 darwin_initgroups(struct darwin_call *call)
{
	if ((u32)call->args[0] > DARWIN_NGROUPS)
		return -EINVAL;
	if (call->abi32)
		return darwin_linux_syscall(true, DARWIN_NR32(setgroups32), call->args);
	return darwin_linux_syscall(false, DARWIN_NR64(setgroups), call->args);
}

/*
 * Set whether the thread can be cancelled (1 or 2), or tell that it is, by not
 * failing (0). There is no way to cancel one yet: Libc only asks for it on
 * threads that it has created.
 */
static s64 darwin_pthread_canceled(struct darwin_call *call)
{
	return call->args[0] == 1 || call->args[0] == 2 ? 0 : -EINVAL;
}

/*
 * Wait on a Mach semaphore, and signal another one unless it is 0. sleep(),
 * nanosleep() and the condition variables of Libc do it since Mac OS X 10.5.
 *
 * The seconds were a time_t in 10.5, so an i386 program passes them in one
 * stack slot, and in two since 10.6. Seconds come from a time_t in both cases:
 * a second slot which is neither 0 nor a sign can only be the nanoseconds of
 * 10.5. When it is 0, a 10.5 program did not pass the third slot, which can hold
 * anything: ignore it unless it is valid. A wait of 10.5 for a whole number of
 * seconds can then last up to one more second.
 */
static s64 darwin_semwait_signal(struct darwin_call *call)
{
	struct timespec64 now, ts = {
		.tv_sec = call->args[4],
		.tv_nsec = (s32)call->args[5],
	};
	ktime_t timeout;
	int ret;

	if (call->abi32) {
		u32 high = upper_32_bits(call->args[4]);

		if (high && high < NSEC_PER_SEC) {
			ts.tv_sec = (s32)call->args[4];
			ts.tv_nsec = high;
		} else if (ts.tv_nsec < 0 || ts.tv_nsec >= NSEC_PER_SEC) {
			ts.tv_nsec = 0;
		}
	}

	if (call->args[2]) {
		if (ts.tv_nsec < 0 || ts.tv_nsec >= NSEC_PER_SEC)
			return -EINVAL;
		if (!call->args[3]) {
			ktime_get_real_ts64(&now);
			if (timespec64_compare(&ts, &now) <= 0)
				ts = (struct timespec64) {};
			else
				ts = timespec64_sub(ts, now);
		}
		if (ts.tv_sec < 0)
			return -EINVAL;
		timeout = timespec64_to_ktime(ts);
	}

	ret = darwin_mach_semwait(call->args[0], call->args[1],
				  call->args[2] ? &timeout : NULL);
	switch (ret) {
	case KERN_SUCCESS:
		return 0;
	case KERN_ABORTED:
		/* Never restarted: Libc computes the time that remains */
		return -EINTR;
	case KERN_OPERATION_TIMED_OUT:
		return -ETIMEDOUT;
	default:
		return -EINVAL;
	}
}

/* Without a new value, this only reads the timer */
static s64 darwin_setitimer(struct darwin_call *call)
{
	struct darwin_timeval32 tv32[2];
	struct darwin_timeval64 tv64[2];
	struct itimerspec64 timer;
	u64 value = call->args[1];

	if (value && call->abi32) {
		if (copy_from_user(tv32, user_ptr(value), sizeof(tv32)))
			return -EFAULT;
		FILL_TIMEVAL(tv64[0], tv32[0]);
		FILL_TIMEVAL(tv64[1], tv32[1]);
	} else if (value && copy_from_user(tv64, user_ptr(value), sizeof(tv64))) {
		return -EFAULT;
	}
	if (call->args[2]) {
		s64 ret;

		call->args[1] = call->args[2];
		ret = LINUX_CALL(call, getitimer);
		if (ret)
			return ret;
	}
	if (!value)
		return 0;

	for (int i = 0; i < 2; i++)
		if (tv64[i].tv_sec < 0 || (u32)tv64[i].tv_usec >= USEC_PER_SEC)
			return -EINVAL;
	timer.it_interval.tv_sec = tv64[0].tv_sec;
	timer.it_interval.tv_nsec = tv64[0].tv_usec * NSEC_PER_USEC;
	timer.it_value.tv_sec = tv64[1].tv_sec;
	timer.it_value.tv_nsec = tv64[1].tv_usec * NSEC_PER_USEC;
	return do_setitimer(call->args[0], &timer, NULL);
}

#define DARWIN_CS_OPS_STATUS	0
#define DARWIN_CS_OPS_KILL	3

/* No program has a valid signature, and none is checked */
s64 darwin_csops(struct darwin_call *call)
{
	u32 ops = call->args[1];

	if (ops > DARWIN_CS_OPS_KILL)
		return -EINVAL;
	if (call->args[0]) {
		guard(rcu)();
		if (!find_task_by_vpid(call->args[0]))
			return -ESRCH;
	}
	if (ops == DARWIN_CS_OPS_STATUS)
		return put_user(0, (u32 __user *)user_ptr(call->args[2]));
	return 0;
}

static const struct darwin_sysent darwin_sysent[] = {
	[1]	= LINUX("i", exit_group),
	[2]	= HANDLER("", darwin_sys_fork),
	[3]	= HANDLER("ipp", darwin_read),
	[4]	= LINUX("ipp", write),
	[5]	= HANDLER("pii", darwin_open),
	[6]	= HANDLER("i", darwin_close),
	[7]	= HANDLER("ipip", darwin_wait4),
	[9]	= LINUX("pp", link),
	[10]	= HANDLER("p", darwin_unlink),
	[12]	= LINUX("p", chdir),
	[13]	= LINUX("i", fchdir),
	[14]	= HANDLER("pii", darwin_mknod),
	[15]	= LINUX("pi", chmod),
	[16]	= LINUX2("pii", chown32, chown),
	[18]	= HANDLER("pii", darwin_getfsstat),
	[20]	= LINUX("", getpid),
	[23]	= LINUX2("i", setuid32, setuid),
	[24]	= LINUX2("", getuid32, getuid),
	[25]	= LINUX2("", geteuid32, geteuid),
	[33]	= LINUX("pi", access),
#ifdef CONFIG_NET
	[27]	= HANDLER("ipi", darwin_recvmsg),
	[28]	= HANDLER("ipi", darwin_sendmsg),
	[29]	= HANDLER("ippipp", darwin_recvfrom),
	[30]	= HANDLER("ipp", darwin_accept),
	[31]	= HANDLER("ipp", darwin_getpeername),
	[32]	= HANDLER("ipp", darwin_getsockname),
	[97]	= HANDLER("iii", darwin_socket),
	[98]	= HANDLER("ipi", darwin_connect),
	[104]	= HANDLER("ipi", darwin_bind),
	[105]	= HANDLER("iiipi", darwin_setsockopt),
	[106]	= LINUX("ii", listen),
	[118]	= HANDLER("iiipp", darwin_getsockopt),
	[133]	= HANDLER("ippipi", darwin_sendto),
	[134]	= LINUX("ii", shutdown),
	[135]	= HANDLER("iiip", darwin_socketpair),
	[337]	= HANDLER("iiqppi", darwin_sendfile),
	[401]	= HANDLER("ipi", darwin_recvmsg),
	[402]	= HANDLER("ipi", darwin_sendmsg),
	[403]	= HANDLER("ippipp", darwin_recvfrom),
	[404]	= HANDLER("ipp", darwin_accept),
	[409]	= HANDLER("ipi", darwin_connect),
	[413]	= HANDLER("ippipi", darwin_sendto),
#endif
	[37]	= HANDLER("ii", darwin_kill),
	[39]	= LINUX("", getppid),
	[41]	= LINUX("i", dup),
	[42]	= HANDLER("", darwin_pipe),
	[43]	= LINUX2("", getegid32, getegid),
	[46]	= HANDLER("ipp", darwin_sigaction),
	[47]	= LINUX2("", getgid32, getgid),
	[48]	= HANDLER("ipp", darwin_sigprocmask),
	[49]	= HANDLER("pi", darwin_getlogin),
	[50]	= HANDLER("p", darwin_setlogin),
	[52]	= HANDLER("p", darwin_sigpending),
	[53]	= HANDLER("pp", darwin_sigaltstack),
	[54]	= HANDLER("iip", darwin_ioctl),
	[57]	= LINUX("pp", symlink),
	[58]	= LINUX("ppp", readlink),
	[59]	= HANDLER("ppp", darwin_execve),
	[60]	= LINUX("i", umask),
	[65]	= HANDLER("ppi", darwin_msync),
	[66]	= HANDLER("", darwin_sys_vfork),
	[73]	= LINUX("pp", munmap),
	[74]	= LINUX("ppi", mprotect),
	[75]	= HANDLER("ppi", darwin_madvise),
	[78]	= LINUX("ppp", mincore),
	[79]	= LINUX2("ip", getgroups32, getgroups),
	[80]	= LINUX2("ip", setgroups32, setgroups),
	[81]	= HANDLER("", darwin_getpgrp),
	[82]	= LINUX("ii", setpgid),
	[83]	= HANDLER("ipp", darwin_setitimer),
	/* On x86_64, microseconds have 32 bits and are followed by a hole */
	[86]	= LINUX("ip", getitimer),
	[89]	= HANDLER("", darwin_getdtablesize),
	[90]	= HANDLER("ii", darwin_dup2),
	[92]	= HANDLER("iip", darwin_fcntl),
	[93]	= HANDLER("ipppp", darwin_select),
	[95]	= LINUX("i", fsync),
	[96]	= LINUX("iii", setpriority),
	[100]	= HANDLER("ii", darwin_getpriority),
	[111]	= HANDLER("i", darwin_sigsuspend),
	[116]	= HANDLER("pp", darwin_gettimeofday),
	[117]	= HANDLER("ip", darwin_getrusage),
	[120]	= HANDLER("ipi", darwin_readv),
	[121]	= LINUX("ipi", writev),
	[122]	= HANDLER("pp", darwin_settimeofday),
	[123]	= LINUX2("iii", fchown32, fchown),
	[124]	= LINUX("ii", fchmod),
	[126]	= LINUX2("ii", setreuid32, setreuid),
	[127]	= LINUX2("ii", setregid32, setregid),
	[128]	= LINUX("pp", rename),
	[131]	= LINUX("ii", flock),
	[34]	= HANDLER("pi", darwin_chflags),
	[35]	= HANDLER("ii", darwin_fchflags),
	[132]	= HANDLER("pi", darwin_mkfifo),
	[136]	= LINUX("pi", mkdir),
	[137]	= LINUX("p", rmdir),
	[138]	= HANDLER("pp", darwin_utimes),
	[139]	= HANDLER("ip", darwin_futimes),
	[142]	= HANDLER("pp", darwin_gethostuuid),
	[147]	= LINUX("", setsid),
	[151]	= LINUX("i", getpgid),
	[153]	= HANDLER("ippq", darwin_pread),
	[154]	= HANDLER("ippq", darwin_pwrite),
	[157]	= HANDLER("pp", darwin_statfs),
	[158]	= HANDLER("ip", darwin_fstatfs),
	[165]	= HANDLER("piip", darwin_quotactl),
	[169]	= HANDLER("iipp", darwin_csops),
	[173]	= HANDLER("iipi", darwin_waitid),
	[181]	= LINUX2("i", setgid32, setgid),
	[182]	= HANDLER("i", darwin_setegid),
	[183]	= HANDLER("i", darwin_seteuid),
	[184]	= HANDLER("pi", darwin_sys_sigreturn),
	[188]	= HANDLER("pp", darwin_stat),
	[189]	= HANDLER("ip", darwin_fstat),
	[190]	= HANDLER("pp", darwin_lstat),
	[191]	= HANDLER("pi", darwin_pathconf),
	[192]	= HANDLER("ii", darwin_fpathconf),
	[194]	= HANDLER("ip", darwin_getrlimit),
	[195]	= HANDLER("ip", darwin_setrlimit),
	[196]	= HANDLER("ipip", darwin_getdirentries),
	[197]	= HANDLER("ppiiiq", darwin_mmap),
	[199]	= HANDLER("iqi", darwin_lseek),
	[200]	= HANDLER("pq", darwin_truncate),
	[201]	= HANDLER("iq", darwin_ftruncate),
	[202]	= HANDLER("pipppp", darwin_sysctl),
	[203]	= LINUX("pp", mlock),
	[204]	= LINUX("pp", munlock),
	[220]	= HANDLER("ppppp", darwin_getattrlist),
	[221]	= HANDLER("ppppp", darwin_setattrlist),
	[226]	= HANDLER("p", darwin_delete),
	[228]	= HANDLER("ipppp", darwin_fgetattrlist),
	[229]	= HANDLER("ipppp", darwin_fsetattrlist),
	[230]	= LINUX("pii", poll),
	[234]	= HANDLER("ppppii", darwin_getxattr),
	[235]	= HANDLER("ipppii", darwin_fgetxattr),
	[236]	= HANDLER("ppppii", darwin_setxattr),
	[237]	= HANDLER("ipppii", darwin_fsetxattr),
	[238]	= HANDLER("ppi", darwin_removexattr),
	[239]	= HANDLER("ipi", darwin_fremovexattr),
	[240]	= HANDLER("pppi", darwin_listxattr),
	[241]	= HANDLER("ippi", darwin_flistxattr),
	[243]	= HANDLER("ipi", darwin_initgroups),
	[244]	= HANDLER("ppppp", darwin_posix_spawn),
	[266]	= HANDLER("pii", darwin_shm_open),
	[267]	= HANDLER("p", darwin_shm_unlink),
	[268]	= HANDLER("piii", darwin_sem_open),
	[269]	= HANDLER("i", darwin_sem_close),
	[270]	= HANDLER("p", darwin_sem_unlink),
	[271]	= HANDLER("i", darwin_sem_wait),
	[272]	= HANDLER("i", darwin_sem_trywait),
	[273]	= HANDLER("i", darwin_sem_post),
	[282]	= HANDLER("piiip", darwin_chmod_extended),
	[283]	= HANDLER("iiiip", darwin_fchmod_extended),
	[284]	= HANDLER("pppi", darwin_access_extended),
	[293]	= HANDLER("ip", darwin_identitysvc),
	[301]	= HANDLER("piiqi", darwin_psynch_mutexwait),
	[302]	= HANDLER("piiqi", darwin_psynch_mutexdrop),
	/* These two have more arguments, about a mutex, which are not used */
	[303]	= HANDLER("pqqi", darwin_psynch_cvbroad),
	[304]	= HANDLER("pqii", darwin_psynch_cvsignal),
	[305]	= HANDLER("pqipqiqi", darwin_psynch_cvwait),
	[310]	= LINUX("i", getsid),
	[306]	= HANDLER("piiii", darwin_psynch_rw_rdlock),
	[307]	= HANDLER("piiii", darwin_psynch_rw_wrlock),
	[308]	= HANDLER("piiii", darwin_psynch_rw_unlock),
	[312]	= HANDLER("piiiiii", darwin_psynch_cvclrprepost),
	[322]	= HANDLER("ip", darwin_iopolicysys),
	[327]	= HANDLER("", darwin_issetugid),
	[328]	= HANDLER("ii", darwin_pthread_kill),
	[329]	= HANDLER("ipp", darwin_sigprocmask),
	[330]	= HANDLER("pp", darwin_sigwait),
	[331]	= HANDLER("i", darwin_disable_threadsignal),
	[333]	= HANDLER("i", darwin_pthread_canceled),
	[334]	= HANDLER("iiiiqi", darwin_semwait_signal),
	[336]	= HANDLER("iiiqpi", darwin_proc_info),
	[338]	= HANDLER("pp", darwin_stat64),
	[339]	= HANDLER("ip", darwin_fstat64),
	[340]	= HANDLER("pp", darwin_lstat64),
	[344]	= HANDLER("ippp", darwin_getdirentries64),
	[345]	= HANDLER("pp", darwin_statfs64),
	[346]	= HANDLER("ip", darwin_fstatfs64),
	[347]	= HANDLER("pii", darwin_getfsstat64),
	[351]	= HANDLER("ipi", darwin_auditon),
	[353]	= HANDLER("p", darwin_getauid),
	[354]	= HANDLER("p", darwin_setauid),
	[355]	= HANDLER("p", darwin_getaudit),
	[356]	= HANDLER("p", darwin_setaudit),
	[357]	= HANDLER("pi", darwin_getaudit_addr),
	[358]	= HANDLER("pi", darwin_setaudit_addr),
	[360]	= HANDLER("ppppi", darwin_bsdthread_create),
	[361]	= HANDLER("ppii", darwin_bsdthread_terminate),
	[362]	= HANDLER("", darwin_kqueue),
	[363]	= HANDLER("ipipip", darwin_kevent),
	[364]	= LINUX2("pii", lchown32, lchown),
	/* Followed by arguments that Mac OS X 10.5 does not have */
	[366]	= HANDLER("ppippq", darwin_bsdthread_register),
	[367]	= HANDLER("", darwin_workq_open),
	[368]	= HANDLER("ipii", darwin_workq_kernreturn),
	[372]	= LINUX("", gettid),
	[381]	= HANDLER("pip", darwin_mac_syscall),
	/* The _nocancel variants only differ by pthread cancellation */
	[396]	= HANDLER("ipp", darwin_read),
	[397]	= LINUX("ipp", write),
	[398]	= HANDLER("pii", darwin_open),
	[399]	= HANDLER("i", darwin_close),
	[400]	= HANDLER("ipip", darwin_wait4),
	[405]	= HANDLER("ppi", darwin_msync),
	[406]	= HANDLER("iip", darwin_fcntl),
	[407]	= HANDLER("ipppp", darwin_select),
	[408]	= LINUX("i", fsync),
	[410]	= HANDLER("i", darwin_sigsuspend),
	[411]	= HANDLER("ipi", darwin_readv),
	[412]	= LINUX("ipi", writev),
	[414]	= HANDLER("ippq", darwin_pread),
	[415]	= HANDLER("ippq", darwin_pwrite),
	[416]	= HANDLER("iipi", darwin_waitid),
	[417]	= LINUX("pii", poll),
	[420]	= HANDLER("i", darwin_sem_wait),
	[422]	= HANDLER("pp", darwin_sigwait),
	[423]	= HANDLER("iiiiqi", darwin_semwait_signal),
	[428]	= HANDLER("", darwin_audit_session_self),
	[429]	= HANDLER("i", darwin_audit_session_join),
	[430]	= HANDLER("ip", darwin_fileport_makeport),
	[431]	= HANDLER("i", darwin_fileport_makefd),
	[432]	= HANDLER("ip", darwin_audit_session_port),
};

const struct darwin_sysent *darwin_sysent_lookup(unsigned int nr)
{
	if (DARWIN_MACOS11) {
		const struct darwin_sysent *ent = darwin_macos11_lookup(nr);

		if (ent)
			return ent;
	}
	if (nr >= ARRAY_SIZE(darwin_sysent))
		return NULL;
	nr = array_index_nospec(nr, ARRAY_SIZE(darwin_sysent));
	return darwin_sysent[nr].args ? &darwin_sysent[nr] : NULL;
}

static const struct darwin_mach_ops *mach_ops;
static DEFINE_SPINLOCK(mach_ops_lock);

int darwin_mach_register(const struct darwin_mach_ops *ops)
{
	guard(spinlock)(&mach_ops_lock);
	if (mach_ops)
		return -EBUSY;
	mach_ops = ops;
	return 0;
}
EXPORT_SYMBOL_GPL(darwin_mach_register);

/* A callback in progress holds a reference on the module, so it cannot be here. */
void darwin_mach_unregister(const struct darwin_mach_ops *ops)
{
	guard(spinlock)(&mach_ops_lock);
	if (mach_ops == ops)
		mach_ops = NULL;
}
EXPORT_SYMBOL_GPL(darwin_mach_unregister);

const struct darwin_mach_ops *darwin_mach_ops_get(void)
{
	guard(spinlock)(&mach_ops_lock);
	if (mach_ops && try_module_get(mach_ops->owner))
		return mach_ops;
	return NULL;
}

long darwin_mach_trap(unsigned int nr, struct pt_regs *regs)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	long ret;

	if (!ops)
		return KERN_INVALID_ARGUMENT;

	ret = ops->trap(nr, regs);
	module_put(ops->owner);
	return ret;
}

int darwin_mach_semwait(u32 wait, u32 signal, const ktime_t *timeout)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	int ret = KERN_INVALID_ARGUMENT;

	if (!ops)
		return ret;
	if (ops->semwait)
		ret = ops->semwait(wait, signal, timeout);
	module_put(ops->owner);
	return ret;
}

void darwin_mach_thread_exit(u32 port, u32 sem)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();

	if (!ops)
		return;
	if (ops->thread_exit)
		ops->thread_exit(port, sem);
	module_put(ops->owner);
}

struct pid *darwin_mach_thread_pid(u32 port)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	struct pid *pid = NULL;

	if (!ops)
		return NULL;
	if (ops->thread_pid)
		pid = ops->thread_pid(port);
	module_put(ops->owner);
	return pid;
}

int darwin_mach_thread_suspend(u32 port)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	int ret = -EOPNOTSUPP;

	if (!ops)
		return ret;
	if (ops->thread_suspend)
		ret = ops->thread_suspend(port);
	module_put(ops->owner);
	return ret;
}

void __darwin_fork(struct task_struct *child)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();

	darwin_login_fork(child);
	child->signal->darwin_io_policy = READ_ONCE(current->signal->darwin_io_policy);
	darwin_kqueue_note(DARWIN_NOTE_FORK);
	if (!ops)
		return;
	if (ops->fork)
		ops->fork(child);
	module_put(ops->owner);
}

static void release_program(bool keep)
{
	const struct darwin_mach_ops *ops;

	/* First, as this can hold on to ports */
	darwin_process_release();

	ops = darwin_mach_ops_get();
	if (!ops)
		return;
	if (keep && ops->exec)
		ops->exec();
	else if (ops->release)
		ops->release();
	module_put(ops->owner);
}

void __darwin_release(void)
{
	release_program(false);
}

/* @darwin tells whether the new program is a Darwin one */
void __darwin_exec(bool darwin)
{
	release_program(darwin);
	darwin_kqueue_note(DARWIN_NOTE_EXEC);
}

bool darwin_may_control(struct task_struct *task)
{
	lockdep_assert_held(&task->signal->exec_update_lock);
	return ptrace_may_access(task, PTRACE_MODE_ATTACH_REALCREDS);
}
EXPORT_SYMBOL_GPL(darwin_may_control);

int darwin_mprotect(unsigned long start, size_t len, unsigned long prot)
{
	const u64 args[DARWIN_MAX_ARGS] = { start, len, prot };

	if (IS_ENABLED(CONFIG_64BIT))
		return darwin_linux_syscall(false, DARWIN_NR64(mprotect), args);
	return darwin_linux_syscall(true, DARWIN_NR32(mprotect), args);
}
EXPORT_SYMBOL_GPL(darwin_mprotect);

int darwin_abi_enable(void)
{
	int ret;

	/*
	 * Filters are written for Linux system call numbers, so they would be
	 * bypassed. Darwin processes have no way to install one afterwards.
	 */
	if (seccomp_mode(&current->seccomp) != SECCOMP_MODE_DISABLED)
		return -EPERM;

	ret = darwin_arch_setup_mm();
	if (ret)
		return ret;

	/* What a program reserves is often much more than what it uses */
	if (DARWIN_MACOS11)
		current->mm->darwin_no_thp = true;
	darwin_set_abi(true);
	return 0;
}
EXPORT_SYMBOL_GPL(darwin_abi_enable);
