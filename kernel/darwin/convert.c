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
#include <linux/termios.h>
#include <linux/time64.h>
#include <linux/tty.h>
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

static int siginfo_code(int sig, int code)
{
	static const u8 ill[] = {
		[ILL_ILLOPC] = 1, [ILL_ILLOPN] = 4, [ILL_ILLADR] = 5, [ILL_ILLTRP] = 2,
		[ILL_PRVOPC] = 3, [ILL_PRVREG] = 6, [ILL_COPROC] = 7, [ILL_BADSTK] = 8,
	};
	static const u8 fpe[] = {
		[FPE_INTDIV] = 7, [FPE_INTOVF] = 8, [FPE_FLTDIV] = 1, [FPE_FLTOVF] = 2,
		[FPE_FLTUND] = 3, [FPE_FLTRES] = 4, [FPE_FLTINV] = 5, [FPE_FLTSUB] = 6,
	};

	switch (code) {
	case SI_USER:
	case SI_TKILL:
		return DARWIN_SI_USER;
	case SI_QUEUE:
		return DARWIN_SI_QUEUE;
	case SI_TIMER:
		return DARWIN_SI_TIMER;
	case SI_ASYNCIO:
		return DARWIN_SI_ASYNCIO;
	case SI_MESGQ:
		return DARWIN_SI_MESGQ;
	case SI_KERNEL:
		return sig == SIGTRAP ? TRAP_BRKPT : 0;
	}

	switch (sig) {
	case SIGILL:
		return code > 0 && code < ARRAY_SIZE(ill) ? ill[code] : 0;
	case SIGFPE:
		return code > 0 && code < ARRAY_SIZE(fpe) ? fpe[code] : 0;
	}
	/* The first values for SIGSEGV, SIGBUS, SIGTRAP and SIGCHLD are the same */
	return code;
}

/* Returns the size. @sp and @ip are where the signal has interrupted. */
size_t darwin_fill_siginfo(union darwin_siginfo *out,
			   const struct kernel_siginfo *info, bool abi32,
			   unsigned long sp, unsigned long ip)
{
	struct darwin_siginfo64 d = {
		.signo	= linux_to_darwin_signal(info->si_signo),
		.code	= siginfo_code(info->si_signo, info->si_code),
		.addr	= ip,
		.pad	= { sp },
	};

	switch (siginfo_layout(info->si_signo, info->si_code)) {
	case SIL_KILL:
		d.pid = info->si_pid;
		d.uid = info->si_uid;
		/* The kernel itself, for a general protection fault */
		if (info->si_signo == SIGSEGV && info->si_code == SI_KERNEL)
			d.addr = 0;
		break;
	case SIL_TIMER:
		d.value = (unsigned long)info->si_ptr;
		break;
	case SIL_RT:
		d.pid = info->si_pid;
		d.uid = info->si_uid;
		d.value = (unsigned long)info->si_ptr;
		break;
	case SIL_CHLD:
		d.pid = info->si_pid;
		d.uid = info->si_uid;
		d.status = info->si_code == CLD_EXITED ? info->si_status :
			      linux_to_darwin_signal(info->si_status);
		break;
	case SIL_POLL:
		d.band = info->si_band;
		break;
	case SIL_SYS:
		break;
	default:
		/* The variants of a fault */
		d.addr = (unsigned long)info->si_addr;
		break;
	}

	memset(out, 0, sizeof(*out));
	if (!abi32) {
		out->si64 = d;
		return sizeof(out->si64);
	}

	out->si32.signo = d.signo;
	out->si32.code = d.code;
	out->si32.pid = d.pid;
	out->si32.uid = d.uid;
	out->si32.status = d.status;
	out->si32.addr = d.addr;
	out->si32.value = d.value;
	out->si32.band = d.band;
	out->si32.pad[0] = d.pad[0];
	return sizeof(out->si32);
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

/*
 * Terminal settings. Darwin has flags for what is a delay mode on Linux: only
 * the expansion of tabs is converted, as nothing implements the others.
 */
struct tty_flag {
	u32 darwin;
	tcflag_t native;
};

static const struct tty_flag tty_iflags[] = {
	{ 0x0001, IGNBRK },
	{ 0x0002, BRKINT },
	{ 0x0004, IGNPAR },
	{ 0x0008, PARMRK },
	{ 0x0010, INPCK },
	{ 0x0020, ISTRIP },
	{ 0x0040, INLCR },
	{ 0x0080, IGNCR },
	{ 0x0100, ICRNL },
	{ 0x0200, IXON },
	{ 0x0400, IXOFF },
	{ 0x0800, IXANY },
	{ 0x2000, IMAXBEL },
	{ 0x4000, IUTF8 },
};

static const struct tty_flag tty_oflags[] = {
	{ 0x00001, OPOST },
	{ 0x00002, ONLCR },
	{ 0x00004, XTABS },
	{ 0x00010, OCRNL },
	{ 0x00020, ONOCR },
	{ 0x00040, ONLRET },
	{ 0x00080, OFILL },
	{ 0x20000, OFDEL },
};

static const struct tty_flag tty_cflags[] = {
	/* The character size has two bits on both sides */
	{ 0x00100, CS6 },
	{ 0x00200, CS7 },
	{ 0x00400, CSTOPB },
	{ 0x00800, CREAD },
	{ 0x01000, PARENB },
	{ 0x02000, PARODD },
	{ 0x04000, HUPCL },
	{ 0x08000, CLOCAL },
	{ 0x30000, CRTSCTS },
};

static const struct tty_flag tty_lflags[] = {
	{ 0x00000001, ECHOKE },
	{ 0x00000002, ECHOE },
	{ 0x00000004, ECHOK },
	{ 0x00000008, ECHO },
	{ 0x00000010, ECHONL },
	{ 0x00000020, ECHOPRT },
	{ 0x00000040, ECHOCTL },
	{ 0x00000080, ISIG },
	{ 0x00000100, ICANON },
	{ 0x00000400, IEXTEN },
	{ 0x00000800, EXTPROC },
	{ 0x00400000, TOSTOP },
	{ 0x00800000, FLUSHO },
	{ 0x20000000, PENDIN },
	{ 0x80000000, NOFLSH },
};

static u32 tty_flags_out(const struct tty_flag *map, size_t len, tcflag_t flags)
{
	u32 ret = 0;

	for (size_t i = 0; i < len; i++)
		if ((flags & map[i].native) == map[i].native)
			ret |= map[i].darwin;
	return ret;
}

/* Leaves the flags that Darwin does not have as they are */
static tcflag_t tty_flags_in(const struct tty_flag *map, size_t len,
			     tcflag_t old, u32 flags)
{
	for (size_t i = 0; i < len; i++) {
		old &= ~map[i].native;
		if (flags & map[i].darwin)
			old |= map[i].native;
	}
	return old;
}

/* Darwin index of the control characters, without VMIN and VTIME */
static const u8 tty_chars[] = {
	[VEOF]		= 0,
	[VEOL]		= 1,
	[VEOL2]		= 2,
	[VERASE]	= 3,
	[VWERASE]	= 4,
	[VKILL]		= 5,
	[VREPRINT]	= 6,
	[VINTR]		= 8,
	[VQUIT]		= 9,
	[VSUSP]		= 10,
	[VSTART]	= 12,
	[VSTOP]		= 13,
	[VLNEXT]	= 14,
	[VDISCARD]	= 15,
};
#define DARWIN_VMIN	16
#define DARWIN_VTIME	17

static bool tty_char_exists(int i)
{
	return i != VMIN && i != VTIME && (tty_chars[i] || i == VEOF);
}

void linux_to_darwin_termios(struct darwin_termios64 *out,
			     const struct ktermios *in)
{
	memset(out, 0, sizeof(*out));
	out->c_iflag = tty_flags_out(tty_iflags, ARRAY_SIZE(tty_iflags), in->c_iflag);
	out->c_oflag = tty_flags_out(tty_oflags, ARRAY_SIZE(tty_oflags), in->c_oflag);
	out->c_cflag = tty_flags_out(tty_cflags, ARRAY_SIZE(tty_cflags), in->c_cflag);
	out->c_lflag = tty_flags_out(tty_lflags, ARRAY_SIZE(tty_lflags), in->c_lflag);

	/* A character that is not in use is 0 on Linux */
	memset(out->c_cc, DARWIN_VDISABLE, sizeof(out->c_cc));
	for (int i = 0; i < ARRAY_SIZE(tty_chars); i++)
		if (tty_char_exists(i) && in->c_cc[i])
			out->c_cc[tty_chars[i]] = in->c_cc[i];
	out->c_cc[DARWIN_VMIN] = in->c_cc[VMIN];
	out->c_cc[DARWIN_VTIME] = in->c_cc[VTIME];

	/* Speeds are plain numbers on Darwin */
	out->c_ispeed = in->c_ispeed;
	out->c_ospeed = in->c_ospeed;
}

void darwin_to_linux_termios(struct ktermios *out,
			     const struct darwin_termios64 *in)
{
	out->c_iflag = tty_flags_in(tty_iflags, ARRAY_SIZE(tty_iflags),
				    out->c_iflag, in->c_iflag);
	out->c_oflag = tty_flags_in(tty_oflags, ARRAY_SIZE(tty_oflags),
				    out->c_oflag, in->c_oflag);
	out->c_cflag = tty_flags_in(tty_cflags, ARRAY_SIZE(tty_cflags),
				    out->c_cflag, in->c_cflag);
	out->c_lflag = tty_flags_in(tty_lflags, ARRAY_SIZE(tty_lflags),
				    out->c_lflag, in->c_lflag);

	for (int i = 0; i < ARRAY_SIZE(tty_chars); i++) {
		u8 c;

		if (!tty_char_exists(i))
			continue;
		c = in->c_cc[tty_chars[i]];
		out->c_cc[i] = c == DARWIN_VDISABLE ? 0 : c;
	}
	out->c_cc[VMIN] = in->c_cc[DARWIN_VMIN];
	out->c_cc[VTIME] = in->c_cc[DARWIN_VTIME];

#ifdef CONFIG_TTY
	tty_termios_encode_baud_rate(out, in->c_ispeed, in->c_ospeed);
#endif
}
