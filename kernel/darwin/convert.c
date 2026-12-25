// SPDX-License-Identifier: GPL-2.0
/*
 * Conversions between Darwin and Linux values and structures.
 *
 * The approach follows the Linux emulation layers of the BSDs (NetBSD
 * sys/compat/linux, FreeBSD sys/compat/linux), in the opposite direction.
 */
#include <linux/array_size.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/kdev_t.h>
#include <linux/mman.h>
#include <linux/signal.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/time64.h>
#include <linux/uidgid.h>

#include "internal.h"

/* Linux error numbers without a close Darwin equivalent become EINVAL. */
static const u8 errno_table[] = {
	[EPERM]			= 1,
	[ENOENT]		= 2,
	[ESRCH]			= 3,
	[EINTR]			= 4,
	[EIO]			= 5,
	[ENXIO]			= 6,
	[E2BIG]			= 7,
	[ENOEXEC]		= 8,
	[EBADF]			= 9,
	[ECHILD]		= 10,
	[EAGAIN]		= DARWIN_EAGAIN,
	[ENOMEM]		= 12,
	[EACCES]		= 13,
	[EFAULT]		= 14,
	[ENOTBLK]		= 15,
	[EBUSY]			= 16,
	[EEXIST]		= 17,
	[EXDEV]			= 18,
	[ENODEV]		= 19,
	[ENOTDIR]		= 20,
	[EISDIR]		= 21,
	[EINVAL]		= 22,
	[ENFILE]		= 23,
	[EMFILE]		= 24,
	[ENOTTY]		= 25,
	[ETXTBSY]		= 26,
	[EFBIG]			= 27,
	[ENOSPC]		= 28,
	[ESPIPE]		= 29,
	[EROFS]			= 30,
	[EMLINK]		= 31,
	[EPIPE]			= 32,
	[EDOM]			= 33,
	[ERANGE]		= 34,
	[EDEADLK]		= 11,
	[ENAMETOOLONG]		= 63,
	[ENOLCK]		= 77,
	[ENOSYS]		= DARWIN_ENOSYS,
	[ENOTEMPTY]		= 66,
	[ELOOP]			= 62,
	[ENOMSG]		= 91,
	[EIDRM]			= 90,
	[ENOSTR]		= 99,
	[ENODATA]		= 96,
	[ETIME]			= 101,
	[ENOSR]			= 98,
	[EREMOTE]		= 71,
	[ENOLINK]		= 97,
	[EPROTO]		= 100,
	[EMULTIHOP]		= 95,
	[EBADMSG]		= 94,
	[EOVERFLOW]		= 84,
	[EILSEQ]		= 92,
	[EUSERS]		= 68,
	[ENOTSOCK]		= 38,
	[EDESTADDRREQ]		= 39,
	[EMSGSIZE]		= 40,
	[EPROTOTYPE]		= 41,
	[ENOPROTOOPT]		= 42,
	[EPROTONOSUPPORT]	= 43,
	[ESOCKTNOSUPPORT]	= 44,
	/* The kernel returns 45 for both ENOTSUP and EOPNOTSUPP */
	[EOPNOTSUPP]		= DARWIN_ENOTSUP,
	[EPFNOSUPPORT]		= 46,
	[EAFNOSUPPORT]		= 47,
	[EADDRINUSE]		= 48,
	[EADDRNOTAVAIL]		= 49,
	[ENETDOWN]		= 50,
	[ENETUNREACH]		= 51,
	[ENETRESET]		= 52,
	[ECONNABORTED]		= 53,
	[ECONNRESET]		= 54,
	[ENOBUFS]		= 55,
	[EISCONN]		= 56,
	[ENOTCONN]		= 57,
	[ESHUTDOWN]		= 58,
	[ETOOMANYREFS]		= 59,
	[ETIMEDOUT]		= 60,
	[ECONNREFUSED]		= 61,
	[EHOSTDOWN]		= 64,
	[EHOSTUNREACH]		= 65,
	[EALREADY]		= 37,
	[EINPROGRESS]		= 36,
	[ESTALE]		= 70,
	[EDQUOT]		= 69,
	[ECANCELED]		= 89,
	[EOWNERDEAD]		= 105,
	[ENOTRECOVERABLE]	= 104,
};

int darwin_errno(int linux_errno)
{
	if (linux_errno > 0 && linux_errno < ARRAY_SIZE(errno_table) &&
	    errno_table[linux_errno])
		return errno_table[linux_errno];

	return errno_table[EINVAL];
}

struct flag_pair {
	int darwin;
	int native;
};

static int to_linux(const struct flag_pair *map, size_t n, int flags)
{
	int res = 0;

	for (size_t i = 0; i < n; i++)
		if (flags & map[i].darwin)
			res |= map[i].native;
	return res;
}

static const struct flag_pair open_flags[] = {
	{ DARWIN_O_NONBLOCK,	O_NONBLOCK },
	{ DARWIN_O_APPEND,	O_APPEND },
	{ DARWIN_O_ASYNC,	FASYNC },
	{ DARWIN_O_SYNC,	O_SYNC },
	{ DARWIN_O_NOFOLLOW,	O_NOFOLLOW },
	{ DARWIN_O_CREAT,	O_CREAT },
	{ DARWIN_O_TRUNC,	O_TRUNC },
	{ DARWIN_O_EXCL,	O_EXCL },
	{ DARWIN_O_NOCTTY,	O_NOCTTY },
	{ DARWIN_O_DIRECTORY,	O_DIRECTORY },
	{ DARWIN_O_DSYNC,	O_DSYNC },
	{ DARWIN_O_CLOEXEC,	O_CLOEXEC },
};

/* These change what the caller gets, so do not silently ignore them. */
#define DARWIN_O_UNSUPPORTED \
	(DARWIN_O_SHLOCK | DARWIN_O_EXLOCK | DARWIN_O_SYMLINK)

/* Returns the Linux flags or a negative error number. */
int darwin_to_linux_open_flags(int flags)
{
	/* The access modes have the same values, but 3 is special on Linux */
	if ((flags & DARWIN_O_ACCMODE) == DARWIN_O_ACCMODE)
		return -EINVAL;
	if (flags & DARWIN_O_UNSUPPORTED)
		return -EOPNOTSUPP;

	/* off_t is always 64 bits wide on Darwin */
	return (flags & DARWIN_O_ACCMODE) | O_LARGEFILE |
	       to_linux(open_flags, ARRAY_SIZE(open_flags), flags);
}

int linux_to_darwin_open_flags(int flags)
{
	int res = flags & O_ACCMODE;

	/* O_SYNC includes the O_DSYNC bit, so test for all the bits */
	for (size_t i = 0; i < ARRAY_SIZE(open_flags); i++)
		if ((flags & open_flags[i].native) == open_flags[i].native)
			res |= open_flags[i].darwin;
	return res;
}

/*
 * The other Darwin flags (MAP_NOCACHE, MAP_JIT, MAP_RESILIENT_*...) are hints
 * or have nothing to act on here.
 */
int darwin_to_linux_mmap_flags(int flags)
{
	static const struct flag_pair map[] = {
		{ DARWIN_MAP_SHARED,	MAP_SHARED },
		{ DARWIN_MAP_PRIVATE,	MAP_PRIVATE },
		{ DARWIN_MAP_FIXED,	MAP_FIXED },
		{ DARWIN_MAP_NORESERVE,	MAP_NORESERVE },
		{ DARWIN_MAP_ANON,	MAP_ANONYMOUS },
#ifdef MAP_32BIT
		{ DARWIN_MAP_32BIT,	MAP_32BIT },
#endif
	};

	return to_linux(map, ARRAY_SIZE(map), flags);
}

int darwin_to_linux_msync_flags(int flags)
{
	static const struct flag_pair map[] = {
		{ DARWIN_MS_ASYNC,	MS_ASYNC },
		{ DARWIN_MS_INVALIDATE,	MS_INVALIDATE },
		{ DARWIN_MS_SYNC,	MS_SYNC },
	};

	return to_linux(map, ARRAY_SIZE(map), flags);
}

/* SIGEMT and SIGINFO do not exist on Linux and stay at 0. */
static const u8 signal_table[DARWIN_NSIG] = {
	[1]			= SIGHUP,
	[2]			= SIGINT,
	[3]			= SIGQUIT,
	[4]			= SIGILL,
	[5]			= SIGTRAP,
	[6]			= SIGABRT,
	[8]			= SIGFPE,
	[9]			= SIGKILL,
	[DARWIN_SIGBUS]		= SIGBUS,
	[11]			= SIGSEGV,
	[DARWIN_SIGSYS]		= SIGSYS,
	[13]			= SIGPIPE,
	[14]			= SIGALRM,
	[15]			= SIGTERM,
	[DARWIN_SIGURG]		= SIGURG,
	[DARWIN_SIGSTOP]	= SIGSTOP,
	[DARWIN_SIGTSTP]	= SIGTSTP,
	[DARWIN_SIGCONT]	= SIGCONT,
	[DARWIN_SIGCHLD]	= SIGCHLD,
	[21]			= SIGTTIN,
	[22]			= SIGTTOU,
	[DARWIN_SIGIO]		= SIGIO,
	[24]			= SIGXCPU,
	[25]			= SIGXFSZ,
	[26]			= SIGVTALRM,
	[27]			= SIGPROF,
	[28]			= SIGWINCH,
	[DARWIN_SIGUSR1]	= SIGUSR1,
	[DARWIN_SIGUSR2]	= SIGUSR2,
};

/* Both return 0 for a signal the other side does not have. */
int darwin_to_linux_signal(int sig)
{
	return sig > 0 && sig < DARWIN_NSIG ? signal_table[sig] : 0;
}

int linux_to_darwin_signal(int sig)
{
	for (int i = 1; i < DARWIN_NSIG; i++)
		if (signal_table[i] && signal_table[i] == sig)
			return i;
	return 0;
}

void darwin_to_linux_sigset(sigset_t *set, u32 mask)
{
	sigemptyset(set);
	for (int i = 1; i < DARWIN_NSIG; i++)
		if ((mask & (1U << (i - 1))) && signal_table[i])
			sigaddset(set, signal_table[i]);
}

u32 linux_to_darwin_sigset(sigset_t *set)
{
	u32 mask = 0;

	for (int i = 1; i < DARWIN_NSIG; i++)
		if (signal_table[i] && sigismember(set, signal_table[i]))
			mask |= 1U << (i - 1);
	return mask;
}

/*
 * The encoding is the same except for the signal numbers and for a continued
 * child: Darwin reports it as stopped by SIGCONT.
 */
int linux_to_darwin_wait_status(int status)
{
	int sig;

	if (status == 0xffff)
		return DARWIN_SIGCONT << 8 | 0x7f;

	if ((status & 0xff) == 0x7f) {
		sig = linux_to_darwin_signal((status >> 8) & 0xff);
		return (sig ?: DARWIN_SIGSTOP) << 8 | 0x7f;
	}

	if (status & 0x7f) {
		/* 0 would mean a normal exit: report an unknown signal as SIGKILL */
		sig = linux_to_darwin_signal(status & 0x7f);
		return (sig ?: SIGKILL) | (status & 0x80);
	}

	return status;
}

u32 darwin_dev(dev_t dev)
{
	return MAJOR(dev) << 24 | (MINOR(dev) & 0xffffff);
}

#define FILL_TIME(dst, src) do {					\
	(dst).tv_sec = (src).tv_sec;					\
	(dst).tv_nsec = (src).tv_nsec;					\
} while (0)

#define FILL_STAT(dst, src) do {					\
	(dst)->st_dev = darwin_dev((src)->dev);				\
	(dst)->st_ino = (src)->ino;					\
	(dst)->st_mode = (src)->mode;					\
	(dst)->st_nlink = min_t(u32, (src)->nlink, U16_MAX);		\
	(dst)->st_uid = from_kuid_munged(current_user_ns(), (src)->uid);\
	(dst)->st_gid = from_kgid_munged(current_user_ns(), (src)->gid);\
	(dst)->st_rdev = darwin_dev((src)->rdev);			\
	FILL_TIME((dst)->st_atimespec, (src)->atime);			\
	FILL_TIME((dst)->st_mtimespec, (src)->mtime);			\
	FILL_TIME((dst)->st_ctimespec, (src)->ctime);			\
	(dst)->st_size = (src)->size;					\
	(dst)->st_blocks = (src)->blocks;				\
	(dst)->st_blksize = (src)->blksize;				\
} while (0)

/* Fills @buf with the layout the caller expects and returns its size. */
size_t darwin_fill_stat(union darwin_stat_buf *buf, const struct kstat *stat,
			bool abi32, bool ino64)
{
	struct timespec64 btime = {};

	memset(buf, 0, sizeof(*buf));
	if (stat->result_mask & STATX_BTIME)
		btime = stat->btime;

	if (abi32 && ino64) {
		FILL_STAT(&buf->ino64_i386, stat);
		FILL_TIME(buf->ino64_i386.st_birthtimespec, btime);
		return sizeof(buf->ino64_i386);
	}
	if (abi32) {
		FILL_STAT(&buf->ino32_i386, stat);
		return sizeof(buf->ino32_i386);
	}
	if (ino64) {
		FILL_STAT(&buf->ino64_x86_64, stat);
		FILL_TIME(buf->ino64_x86_64.st_birthtimespec, btime);
		return sizeof(buf->ino64_x86_64);
	}
	FILL_STAT(&buf->ino32_x86_64, stat);
	return sizeof(buf->ino32_x86_64);
}
