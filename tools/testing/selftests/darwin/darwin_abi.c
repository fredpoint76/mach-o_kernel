// SPDX-License-Identifier: GPL-2.0
/*
 * Exercise the Darwin system call interface: conventions, structures, values.
 *
 * No libc and no kernel headers: every number here is Darwin's.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;

extern u8 trap_cf;
extern unsigned long trap_rval2;

#ifdef __i386__
long trap_int80(long nr, ...);
long trap_int81(long nr, ...);
long trap_int82(long nr, ...);
#define MACHDEP(nr, ...)	trap_int82(nr, ##__VA_ARGS__)
long trap_sysenter(long nr, ...);
static long (*trap)(long nr, ...);
#define UNIX(nr)	(nr)
#define MACH(nr)	(-(nr))
/* A 64-bit argument takes two slots, whatever its alignment */
#define Q(x)		(long)(u32)(x), (long)((u64)(x) >> 32)
#define CARG(x)		(long)(x)
#elif defined(__aarch64__)
long trap_svc(long nr, ...);
static long (*trap)(long nr, ...);
#define UNIX(nr)	(nr)
#define MACH(nr)	(-(nr))
#define Q(x)		(long)(x)
#define CARG(x)		(long)(x)
#else
long trap_syscall(long nr, ...);
static long (*trap)(long nr, ...);
#define UNIX(nr)	(0x2000000 + (nr))
#define MACH(nr)	(0x1000000 + (nr))
#define MACHDEP(nr, ...)	trap(0x3000000 + (nr), ##__VA_ARGS__)
#define Q(x)		(long)(x)
#define CARG(x)		(long)(x)
#endif
#define P(x)		((long)(x))
#ifdef __aarch64__
#define PAGE		16384
#define MACOS11		1
#else
#define MACOS11		0
#define PAGE		4096
#endif

#ifdef __aarch64__
#define CPU_TYPE	0x0100000c
#else
#define CPU_TYPE	7
#endif

#define SYS(nr, ...)	trap(UNIX(nr), ##__VA_ARGS__, 0L, 0L, 0L, 0L, 0L, 0L)

static const char *variant;
static int failures, checks;

static long len(const char *s)
{
	long n = 0;

	while (s[n])
		n++;
	return n;
}

static void put(const char *s)
{
	SYS(4, 1L, P(s), len(s));
}

static void put_num(u64 v, unsigned int base)
{
	static const char digits[] = "0123456789abcdef";
	char buf[24], *p = buf + sizeof(buf) - 1;
	u32 hi = v >> 32, lo = v;

	/* No 64-bit division without libgcc on i386: decimal is for small values */
	*p = 0;
	do {
		*--p = digits[lo % base];
		lo /= base;
		if (base == 16) {
			lo |= (hi & 15) << 28;
			hi >>= 4;
		}
	} while (lo || (base == 16 && hi));
	put(base == 16 ? "0x" : "");
	put(p);
}

static void check(const char *name, u64 got, u64 want)
{
	checks++;
	if (got == want)
		return;
	failures++;
	put("not ok ");
	put(variant);
	put(" ");
	put(name);
	put(": got ");
	put_num(got, 16);
	put(", want ");
	put_num(want, 16);
	put("\n");
}

static void section(const char *name)
{
	put("# ");
	put(variant);
	put(" ");
	put(name);
	put("\n");
}

/* The result and the carry have to be read before anything else traps */
#define OK(name, want, nr, ...) do {			\
	long ret_ = SYS(nr, ##__VA_ARGS__);		\
	int cf_ = trap_cf;				\
	check(name " carry", cf_, 0);			\
	check(name, ret_, want);				\
} while (0)

#define FAIL(name, err, nr, ...) do {			\
	long ret_ = SYS(nr, ##__VA_ARGS__);		\
	int cf_ = trap_cf;				\
	check(name " carry", cf_, 1);			\
	check(name, ret_, err);				\
} while (0)

static u64 result64(long r)
{
#ifdef __i386__
	return (u32)r | (u64)trap_rval2 << 32;
#else
	return r;
#endif
}

/* fork(), as in libSystem: the child is where the second value is not 0 */
static int do_fork(void)
{
	long pid = SYS(2);

	return trap_rval2 ? 0 : pid;
}

static void do_exit(int code)
{
	SYS(1, CARG(code));
}

static void test_errors(void)
{
	static char path[5000];

	for (int i = 0; i < sizeof(path) - 1; i++)
		path[i] = i % 100 ? 'a' : '/';
	FAIL("open ENOENT", 2, 5, P("/nope"), 0L, 0L);
	FAIL("open ENAMETOOLONG", 63, 5, P(path), 0L, 0L);
	FAIL("write EFAULT", 14, 4, 1L, 16L, 4L);
	FAIL("rmdir ENOTEMPTY", 66, 137, P("/dir"));
	FAIL("unknown call", 78, 503);
}

static void test_convention(void)
{
	long pid = SYS(20), r;

	check("getpid", pid > 0, 1);
	/* syscall(SYS_getpid) */
	OK("indirect", pid, 0, 20L);
	OK("indirect with arguments", 3, 0, 4L, 1L, P("# \n"), 3L);

	/* Mach traps are routed apart, KERN_INVALID_ARGUMENT if unknown */
	r = trap(MACH(28), 0L, 0L, 0L);
	check("mach trap", r, 4);
}

static void test_files(void)
{
	static u8 st[160] __attribute__((aligned(8)));
	static char buf[16];
	const u64 big = 5ULL << 30;
	long fd, r;
	struct { void *base; unsigned long len; } iov[2] = {
		{ buf, 2 }, { buf + 8, 3 },
	};

	/* O_RDWR | O_CREAT | O_EXCL */
	fd = SYS(5, P("/tmp/f"), 0xa02L, 0640L);
	check("open", trap_cf, 0);
	FAIL("open O_EXCL", 17, 5, P("/tmp/f"), 0xa02L, 0640L);

	OK("ftruncate", 0, 201, fd, Q(big));
	r = SYS(199, fd, Q(0), 2L);
	check("lseek past 4 GB", result64(r), big);
	r = SYS(199, fd, Q(-1), 0L);
	check("lseek EINVAL", trap_cf, 1);
	check("lseek EINVAL", r, 22);

	OK("pwrite", 5, 154, fd, P("hello"), 5L, Q(big - 5));
	OK("pread", 5, 153, fd, P(buf), 5L, Q(big - 5));
	check("pread data", buf[0] == 'h' && buf[4] == 'o', 1);

	/* SEEK_HOLE is 3 and SEEK_DATA 4 */
	r = SYS(199, fd, Q(0), 4L);
	check("SEEK_DATA", result64(r), big - PAGE);
	r = SYS(199, fd, Q(0), 3L);
	check("SEEK_HOLE", result64(r), 0);

	SYS(199, fd, Q(big - 5), 0L);
	OK("readv", 5, 120, fd, P(iov), 2L);
	check("readv data", buf[1] == 'e' && buf[10] == 'o', 1);

	OK("fstat64", 0, 339, fd, P(st));
	check("stat64 mode", *(u16 *)(st + 4), 0100640);
	check("stat64 nlink", *(u16 *)(st + 6), 1);
#ifdef __i386__
	check("stat64 size", *(u64 *)(st + 60), big);
	OK("stat", 0, 188, P("/tmp/f"), P(st));
	check("stat size", *(u64 *)(st + 48), big);
#else
	check("stat64 size", *(u64 *)(st + 96), big);
	OK("stat", 0, 188, P("/tmp/f"), P(st));
	check("stat size", *(u64 *)(st + 72), big);
#endif
	check("stat mode", *(u16 *)(st + 8), 0100640);

	OK("symlink", 0, 57, P("/tmp/f"), P("/l"));
	OK("lstat64", 0, 340, P("/l"), P(st));
	check("lstat64 mode", *(u16 *)(st + 4) & 0170000, 0120000);
	/* O_NOFOLLOW */
	FAIL("open ELOOP", 62, 5, P("/l"), 0x100L, 0L);

	OK("unlink", 0, 10, P("/l"));
	OK("unlink", 0, 10, P("/tmp/f"));
	OK("close", 0, 6, fd);
	FAIL("close EBADF", 9, 6, fd);
}

static void test_mmap(void)
{
	static u8 page[PAGE];
	long fd, r;
	u8 *p;

	/* MAP_PRIVATE | MAP_ANON, with a VM tag instead of a descriptor */
	r = SYS(197, 0L, 2L * PAGE, 3L, 0x1002L, 0x3c000000L, Q(0));
	check("mmap anon", trap_cf, 0);
	p = (u8 *)r;
	p[2 * PAGE - 1] = 7;
	OK("mprotect", 0, 74, r, (long)PAGE, 1L);
	OK("munmap", 0, 73, r, 2L * PAGE);

	/* i386 programs get low addresses, from the bottom */
	p = (u8 *)SYS(197, 0L, 0x100000L, 3L, 0x1002L, -1L, Q(0));
	r = SYS(197, 0L, 0x100000L, 3L, 0x1002L, -1L, Q(0));
#ifdef __i386__
	check("low address", P(p) >= 0x10000000 && P(p) < 0x40000000, 1);
	check("above", r > P(p), 1);
#else
	check("high address", P(p) >> 32 != 0 && r >> 32 != 0, 1);
	check("below", r < P(p), 1);
#endif
	OK("fixed", P(p) + PAGE, 197, P(p) + PAGE, (long)PAGE, 3L, 0x1012L, -1L, Q(0));
	OK("munmap", 0, 73, P(p), 0x100000L);
	OK("munmap", 0, 73, r, 0x100000L);
#ifdef __i386__
	/* More than there is below 2 GB: above, and then nothing */
	p = (u8 *)SYS(197, 0L, 0x70000000L, 0L, 0x1042L, -1L, Q(0));
	check("large", trap_cf, 0);
	check("crosses 2 GB", (u32)p < 0x80000000 && (u32)p + 0x70000000 > 0x80000000, 1);
	OK("munmap", 0, 73, P(p), 0x70000000L);
#endif

	fd = SYS(5, P("/m"), 0x602L, 0600L);
	for (int i = 0; i < 3; i++) {
		page[0] = 'a' + i;
		SYS(4, fd, P(page), (long)PAGE);
	}
	r = SYS(197, 0L, (long)PAGE, 1L, 1L, fd, Q(2 * PAGE));
	check("mmap file", trap_cf, 0);
	check("mmap offset", *(u8 *)r, 'c');
	FAIL("mmap unaligned", 22, 197, 0L, (long)PAGE, 1L, 1L, fd, Q(100));
	SYS(6, fd);
	SYS(10, P("/m"));
}

static void test_fcntl(void)
{
	struct { s64 start, len; int pid; short type, whence; } fl = {
		.type = 3,	/* F_WRLCK */
	};
	int status = 0, self = SYS(20), pid;
	long rfd, wfd, fd;
	char c;

	rfd = SYS(42);
	wfd = trap_rval2;
	check("pipe", wfd > rfd, 1);
	OK("write to pipe", 1, 4, wfd, P("x"), 1L);
	OK("read from pipe", 1, 3, rfd, P(&c), 1L);
	check("pipe data", c, 'x');

	OK("F_SETFL", 0, 92, rfd, 4L, 4L);
	OK("F_GETFL", 4, 92, rfd, 3L, 0L);
	FAIL("read EAGAIN", 35, 3, rfd, P(&c), 1L);
	OK("F_SETFD", 0, 92, rfd, 2L, 1L);
	OK("F_GETFD", 1, 92, rfd, 1L, 0L);
	SYS(6, rfd);
	SYS(6, wfd);

	fd = SYS(5, P("/lock"), 0x202L, 0600L);
	OK("F_SETLK", 0, 92, fd, 8L, P(&fl));
	pid = do_fork();
	if (!pid) {
		int bad;

		fl.type = 1;
		SYS(92, fd, 7L, P(&fl));
		bad = trap_cf || fl.type != 3 || fl.pid != self;
		/* The same lock by another process: EAGAIN */
		fl.type = 3;
		bad |= SYS(92, fd, 8L, P(&fl)) != 35;
		do_exit(bad);
	}
	OK("wait4", pid, 7, CARG(pid), P(&status), 0L, 0L);
	check("F_GETLK in child", status, 0);
	SYS(6, fd);
	SYS(10, P("/lock"));
}

long vfork_store(int status, int *p);

static void test_processes(void)
{
	long rfd = SYS(42), wfd = trap_rval2;
	int status = 0, pid;
	char c = 0;

	pid = do_fork();
	if (!pid)
		do_exit(12);
	OK("wait4", pid, 7, CARG(pid), P(&status), 0L, 0L);
	check("exit status", status, 12 << 8);
	FAIL("wait4 ECHILD", 10, 7, -1L, 0L, 0L, 0L);

	/* The parent waits, and sees what the child wrote in its memory */
	{
		int shared = 0;

		pid = vfork_store(9, &shared);
		check("vfork", pid > 0, 1);
		check("vfork, same memory", shared, 1);
		OK("wait4 after vfork", pid, 7, CARG(pid), P(&status), 0L, 0L);
		check("exit status after vfork", status, 9 << 8);
	}

	/* Blocked in a system call, stopped, continued, then killed */
	pid = do_fork();
	if (!pid) {
		long r = SYS(3, rfd, P(&c), 1L);

		/* The read must have been restarted, not interrupted */
		do_exit(!trap_cf && r == 1 && c == 'r' ? 7 : 1);
	}
	/* Give the child time to block. There is no sleeping call yet. */
	for (volatile int i = 0; i < 20000000; i++)
		;
	OK("kill SIGSTOP", 0, 37, CARG(pid), 17L);
	OK("wait4 WUNTRACED", pid, 7, CARG(pid), P(&status), 2L, 0L);
	check("stop status", status, 0x117f);
	OK("kill SIGCONT", 0, 37, CARG(pid), 19L);
	OK("wait4 WCONTINUED", pid, 7, CARG(pid), P(&status), 0x10L, 0L);
	check("continue status", status, 0x137f);
	SYS(4, wfd, P("r"), 1L);
	OK("wait4", pid, 7, CARG(pid), P(&status), 0L, 0L);
	check("read restarted", status, 7 << 8);

	pid = do_fork();
	if (!pid) {
		SYS(3, rfd, P(&c), 1L);
		do_exit(1);
	}
	OK("kill SIGUSR1", 0, 37, CARG(pid), 30L);
	OK("wait4", pid, 7, CARG(pid), P(&status), 0L, 0L);
	check("signal status", status, 30);
	FAIL("kill SIGINFO", 22, 37, CARG(pid), 29L);

	/* The kernel looks for SYSENTER when it gets an invalid instruction */
	pid = do_fork();
	if (!pid) {
#ifdef __aarch64__
		asm volatile("udf #0");
#else
		asm volatile("ud2");
#endif
		do_exit(1);
	}
	OK("wait4", pid, 7, CARG(pid), P(&status), 0L, 0L);
	check("invalid instruction", status & 0x7f, 4);

	/* A Linux program goes back to Linux system calls */
	pid = do_fork();
	if (!pid) {
		char *argv[] = { "/native", 0 };

		SYS(59, P(argv[0]), P(argv), P(argv + 1));
		do_exit(1);
	}
	OK("wait4", pid, 7, CARG(pid), P(&status), 0L, 0L);
	check("exec of a Linux program", status, 42 << 8);
	FAIL("execve ENOENT", 2, 59, P("/nope"), 0L, 0L);
}

#ifdef __aarch64__
/* The platform call has what it does in the fourth argument */
#define PLATFORM(nr, a, b)	trap(-0x80000000L, a, b, 0L, nr)
#define SET_DATA(value)		PLATFORM(2L, P(value), 0L)
/* The low bits are the processor */
#define DATA_LONG(value)	asm volatile("mrs %0, tpidrro_el0; and %0, %0, #~7;" \
					     "ldr %0, [%0]" : "=r" (value))
#else
#define SET_DATA(value)		MACHDEP(3, P(value))
#define DATA_LONG(value)	asm volatile("mov %%gs:0, %0" : "=r" (value))
#endif

/* The data of a thread, reached through GS or TPIDRRO_EL0 */
static void test_thread_data(void)
{
	static long data[2][2] = { { 0x1234, 0 }, { 0x5678, 0 } };
	int pid, status;
	long value;

#ifndef __aarch64__
	check("unknown machdep call", MACHDEP(99, 0L), 4);
#endif
	for (int i = 0; i < 2; i++) {
		SET_DATA(data[i]);
		DATA_LONG(value);
		check("thread data", value, data[i][0]);
	}

	/* The kernel keeps it across a context switch, and for the child */
	pid = do_fork();
	if (!pid) {
		DATA_LONG(value);
		do_exit(value == 0x5678 ? 0 : 1);
	}
	OK("wait4", pid, 7, (long)pid, P(&status), 0L, 0L);
	check("thread data of the child", status, 0);
	DATA_LONG(value);
	check("thread data after a switch", value, 0x5678);
}

#ifndef MACHO
/* The traps of module/darwin_test.c, to check what a Mach module can rely on */
static void test_mach(void)
{
	char *argv[] = { "/native", 0 };
	long before, page;
	int pid, status;

	before = trap(MACH(1001), 0L);
	pid = do_fork();
	if (!pid)
		do_exit(0);
	check("fork callback", trap(MACH(1000), 0L), pid);
	OK("wait4", pid, 7, (long)pid, P(&status), 0L, 0L);
	check("release on exit", trap(MACH(1001), 0L), before + 1);

	/* The new program is a Linux one: released by exec, not by its exit */
	pid = do_fork();
	if (!pid) {
		SYS(59, P(argv[0]), P(argv), 0L);
		do_exit(1);
	}
	OK("wait4", pid, 7, (long)pid, P(&status), 0L, 0L);
	check("release on exec", trap(MACH(1001), 0L), before + 2);

	page = SYS(197, 0L, (long)PAGE, 3L, 0x1002L, -1L, Q(0));
	*(volatile char *)page = 1;
	check("mprotect from a module", trap(MACH(1002), page), 0);
#ifdef __i386__
	/* The other way to do Mach traps, up to Mac OS X 10.4 */
	check("int 0x81, unknown trap", trap_int81(MACH(28), 0L), 4);
	check("int 0x81, result", trap_int81(MACH(1001), 0L), before + 2);
	check("int 0x81, argument", trap_int81(MACH(1002), page), 0);
	check("int 0x81, bad argument", trap_int81(MACH(1002), 1L), -22);
#elif defined(__x86_64__)
	pid = do_fork();
	if (!pid) {
		asm volatile("int $0x81" : : "a" (MACH(1001)));
		do_exit(0);
	}
	OK("wait4", pid, 7, (long)pid, P(&status), 0L, 0L);
	check("no int 0x81 for 64-bit code", status & 0x7f, 11);
#endif
	pid = do_fork();
	if (!pid) {
		*(volatile char *)page = 2;
		do_exit(0);
	}
	OK("wait4", pid, 7, (long)pid, P(&status), 0L, 0L);
	/* SIGBUS, SIGSEGV is for unmapped addresses */
	check("page is read-only", status & 0x7f, 10);
	OK("munmap", 0, 73, page, (long)PAGE);
}
#endif

static void test_signals(void)
{
	u32 set = 1u << 29, old = ~0u;
	struct { unsigned long handler, tramp; u32 mask; int flags; } act = {
		.handler = 1, .flags = 2,
	};
	struct { unsigned long handler; u32 mask; int flags; } oact;
	int status, pid;

	OK("sigprocmask", 0, 48, 1L, P(&set), P(&old));
	check("old mask", old, 0);
	OK("sigprocmask", 0, 48, 3L, 0L, P(&old));
	check("SIGUSR1 blocked", old, 1u << 29);
	OK("sigprocmask", 0, 48, 2L, P(&set), 0L);
	FAIL("sigprocmask EINVAL", 22, 48, 0L, P(&set), 0L);

	OK("sigaction SIG_IGN", 0, 46, 30L, P(&act), 0L);
	OK("sigaction", 0, 46, 30L, 0L, P(&oact));
	check("old handler", oact.handler, 1);
	check("old flags", oact.flags, 2);
	pid = do_fork();
	if (!pid) {
		pid = SYS(20);
		SYS(37, CARG(pid), 30L);
		do_exit(3);
	}
	OK("wait4", pid, 7, CARG(pid), P(&status), 0L, 0L);
	check("SIGUSR1 ignored", status, 3 << 8);
	act.handler = 0x1000;
	OK("sigaction SIG_DFL", 0, 46, 30L, P(&act), 0L);
}

/* As in libSystem: the kernel calls this, with the handler as an argument */
static volatile long sig_style, sig_count, sig_number, sig_stack;
static struct { int signo, err, code, pid; u32 uid; int status; unsigned long addr; } sig_info;

typedef void handler_t(int sig, void *info, long *uctx);

static void sigtramp(handler_t *handler, int style, int sig, void *info, long *uctx)
{
	sig_style = style;
	handler(sig, info, uctx);
	SYS(184, P(uctx), (long)style);
	do_exit(99);
}

static void handler(int sig, void *info, long *uctx)
{
	long local;

	sig_count++;
	sig_number = sig;
	sig_stack = P(&local);
	__builtin_memcpy(&sig_info, info, sizeof(sig_info));
#ifdef __aarch64__
	asm volatile("movi v3.2d, #0" : : : "memory");
#else
	asm volatile("pxor %%xmm3, %%xmm3" : : : "memory");
#endif
}

/* Skips the instruction that has faulted, of three bytes on x86 */
static void fault_handler(int sig, void *info, long *uctx)
{
#ifdef __i386__
	int *mctx = (int *)uctx[7];

	mctx[13] += 3;
#elif defined(__aarch64__)
	long *mctx = (long *)uctx[6];

	mctx[34] += 4;
#else
	long *mctx = (long *)uctx[6];

	mctx[18] += 3;
#endif
	handler(sig, info, uctx);
}

static long set_handler(int sig, handler_t *fn, u32 mask, int flags)
{
	struct { handler_t *fn; void *tramp; u32 mask; int flags; } act = {
		fn, sigtramp, mask, flags
	};

	return SYS(46, (long)sig, P(&act), 0L);
}

static void delay(void)
{
#ifdef __i386__
	struct { int sec, usec; } a, b;
#else
	struct { s64 sec; int usec, pad; } a, b;
#endif
	SYS(116, P(&a), 0L);
	do {
		SYS(116, P(&b), 0L);
	} while ((b.sec - a.sec) * 1000000 + b.usec - a.usec < 100000);
}

static void store(long addr)
{
#ifdef __aarch64__
	asm volatile("strb %w1, [%0]" : : "r" (addr), "r" (1) : "memory");
#else
	asm volatile("movb $1, (%0)" : : "a" (addr) : "memory");
#endif
}

#ifdef __aarch64__
#define SET_VECTOR(value)	asm volatile("fmov s3, %w0" : : "r" (value))
#define GET_VECTOR(value)	asm volatile("fmov %w0, s3" : "=r" (value))
#else
#define SET_VECTOR(value)	asm volatile("movd %0, %%xmm3" : : "r" (value))
#define GET_VECTOR(value)	asm volatile("movd %%xmm3, %0" : "=r" (value))
#endif

static void test_handlers(void)
{
	static char stack[16384];
	struct { long sp, size; int flags; } ss = { P(stack), sizeof(stack), 0 }, oss;
	struct { handler_t *fn; u32 mask; int flags; } oact;
	int pid, self = SYS(20), status, fds[2], xmm;
	long r, page;
	u32 mask;
	char c;

	/* The arguments, the mask during the handler and afterwards, SSE */
	check("sigaction", set_handler(30, handler, 1 << 14, 0x42), 0);
	OK("sigaction, get", 0, 46, 30L, 0L, P(&oact));
	check("handler", P(oact.fn), P(handler));
	check("handler mask", oact.mask, 1 << 14);
	check("handler flags", oact.flags, 0x42);
	sig_count = 0;
	SET_VECTOR(0x1234567);
	r = SYS(37, (long)self, 30L);
	GET_VECTOR(xmm);
	check("kill, with a handler", r | trap_cf, 0);
	check("handler called", sig_count, 1);
	check("handler signal", sig_number, 30);
	check("handler style", sig_style, 30);
	check("siginfo signal", sig_info.signo, 30);
	check("siginfo code", sig_info.code, 0x10001);
	check("siginfo pid", sig_info.pid, self);
	check("SSE register", xmm, 0x1234567);
	OK("sigprocmask, get", 0, 48, 1L, 0L, P(&mask));
	check("mask after the handler", mask, 0);

	/* Without siginfo */
	set_handler(30, handler, 0, 0);
	SYS(37, (long)self, 30L);
	check("traditional style", sig_style, 1);

	/* Faults, where the handler changes the context */
	page = SYS(197, 0L, (long)PAGE, 1L, 0x1002L, -1L, Q(0));
	set_handler(10, fault_handler, 0, 0x40);
	set_handler(11, fault_handler, 0, 0x40);
	store(page + 5);
	check("read-only page: SIGBUS", sig_number, 10);
	check("fault address", sig_info.addr, (unsigned long)page + 5);
	OK("munmap", 0, 73, page, (long)PAGE);
	store(page + 6);
	check("unmapped page: SIGSEGV", sig_number, 11);
	check("fault code", sig_info.code, 1);
	check("fault address", sig_info.addr, (unsigned long)page + 6);
	set_handler(10, 0, 0, 0);
	set_handler(11, 0, 0, 0);

	/* Alternate stack */
	OK("sigaltstack", 0, 53, P(&ss), P(&oss));
	check("no alternate stack before", oss.flags, 4);
	set_handler(30, handler, 0, 1);
	SYS(37, (long)self, 30L);
	check("on the alternate stack", sig_stack >= P(stack) &&
	      sig_stack < P(stack) + (long)sizeof(stack), 1);
	set_handler(30, handler, 0, 0);
	SYS(37, (long)self, 30L);
	check("on the normal stack", sig_stack >= P(stack) &&
	      sig_stack < P(stack) + (long)sizeof(stack), 0);
	ss.size = 100;
	FAIL("sigaltstack, too small", 12, 53, P(&ss), 0L);
	ss.flags = 4;
	OK("sigaltstack, disable", 0, 53, P(&ss), P(&oss));
	check("alternate stack", oss.sp, P(stack));

	/* A system call is interrupted, or restarted */
	r = SYS(42);
	fds[0] = r;
	fds[1] = trap_rval2;
	for (int restart = 0; restart < 2; restart++) {
		set_handler(30, handler, 0, restart ? 2 : 0);
		sig_count = 0;
		pid = do_fork();
		if (!pid) {
			delay();
			SYS(37, (long)self, 30L);
			delay();
			SYS(4, (long)fds[1], P("x"), 1L);
			do_exit(0);
		}
		if (!restart)
			FAIL("read interrupted", 4, 3, (long)fds[0], P(&c), 1L);
		OK(restart ? "read restarted" : "read again", 1, 3, (long)fds[0], P(&c), 1L);
		check("handler called once", sig_count, 1);
		OK("wait4", pid, 7, (long)pid, P(&status), 0L, 0L);
	}
	SYS(6, (long)fds[0]);
	SYS(6, (long)fds[1]);

	/* Blocked, then let in by sigsuspend() */
	mask = 1 << 29;
	OK("sigprocmask", 0, 48, 1L, P(&mask), 0L);
	sig_count = 0;
	SYS(37, (long)self, 30L);
	check("blocked", sig_count, 0);
	mask = 0;
	OK("sigpending", 0, 52, P(&mask));
	check("pending", mask, 1 << 29);
	FAIL("sigsuspend", 4, 111, 0L);
	check("handler called by sigsuspend", sig_count, 1);
	mask = 0;
	OK("sigprocmask", 0, 48, 3L, P(&mask), P(&mask));
	check("mask after sigsuspend", mask, 1 << 29);

	/* A handler can be left by longjmp(), which says so */
	OK("sigreturn, stack only", 0, 184, 0L, 0x80000000L);
	FAIL("sigreturn, bad address", 14, 184, 1L, 1L);
	set_handler(30, 0, 0, 0);
}

static void test_time(void)
{
#ifdef __i386__
	struct { int sec, usec; } tv = { 0, -1 };
#else
	struct { s64 sec; int usec, pad; } tv = { 0, -1, 0 };
#endif

	long sec = SYS(116, P(&tv), 0L, 0L);

	/* In registers for the stub of libSystem, and in memory */
	check("gettimeofday carry", trap_cf, 0);
	check("gettimeofday seconds", sec, tv.sec);
	check("gettimeofday microseconds", trap_rval2, tv.usec);
	check("seconds", tv.sec > 0, 1);
	check("microseconds", tv.usec >= 0 && tv.usec < 1000000, 1);
}

static int same(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

/* sysctlbyname(), as Libc does it: get the numbers, then the value */
static long sysctl_name(const char *name, void *old, long *oldlen)
{
	int query[2] = { 0, 3 }, mib[14];
	long miblen = sizeof(mib), ret;

	ret = SYS(202, P(query), 2L, P(mib), P(&miblen), P(name), len(name));
	if (trap_cf)
		return -ret;
	ret = SYS(202, P(mib), miblen / 4, P(old), P(oldlen));
	return trap_cf ? -ret : 0;
}

static int processors(void)
{
	long size = 4;
	int value = 0;

	sysctl_name("hw.ncpu", &value, &size);
	return value;
}

static void test_sysctl(void)
{
	static char buf[256];
	int mib[3], value;
	long size, stack = P(&size);
	u64 mem = 0;

	mib[0] = 1;
	mib[1] = 1;
	size = sizeof(buf);
	OK("sysctl kern.ostype", 0, 202, P(mib), 2L, P(buf), P(&size));
	check("ostype", same(buf, "Darwin"), 1);
	check("ostype size", size, 7);
	size = 3;
	FAIL("sysctl ENOMEM", 12, 202, P(mib), 2L, P(buf), P(&size));
	OK("sysctl size only", 0, 202, P(mib), 2L, 0L, P(&size));
	check("size only", size, 7);
	FAIL("sysctl EPERM", 1, 202, P(mib), 2L, 0L, 0L, P(buf), 1L);

	/* The two questions of dyld */
	size = 4;
	check("hw.cputype", sysctl_name("hw.cputype", &value, &size), 0);
	check("cputype", value, CPU_TYPE);
#if defined(__x86_64__) || defined(__i386__)
	/* CoreAudio and LaunchServices need these two */
	size = 4;
	check("hw.optional.sse3", sysctl_name("hw.optional.sse3", &value, &size), 0);
	check("sse3", value, 1);
	size = 4;
	check("hw.optional.x86_64", sysctl_name("hw.optional.x86_64", &value, &size), 0);
	/* an i386 test can also run on an i386 kernel */
	if (sizeof(long) == 8)
		check("x86_64", value, 1);
#endif
	size = 4;
	check("kern.wq_max_threads", sysctl_name("kern.wq_max_threads", &value, &size), 0);
	check("threads", value, 512);
	check("kern.wq_max_constrained_threads",
	      sysctl_name("kern.wq_max_constrained_threads", &value, &size), 0);
	check("constrained threads", value, 64);
	check("shared region", sysctl_name("vm.shared_region_version", &value, &size), -2);
	size = 8;
	check("hw.memsize", sysctl_name("hw.memsize", &mem, &size), 0);
	check("memsize", mem > (64 << 20), 1);
	/* 64 bits by name, 32 by number, and what fits when asked by name */
	size = 8;
	check("hw.pagesize", sysctl_name("hw.pagesize", &mem, &size), 0);
	check("pagesize", mem, PAGE);
	size = 4;
	check("hw.pagesize int", sysctl_name("hw.pagesize", &value, &size), 0);
	check("pagesize int", value, PAGE);

	/* The end of the stack, for pthread_init() */
	mib[1] = sizeof(long) == 4 ? 35 : 59;
	size = sizeof(long);
	OK("sysctl usrstack", 0, 202, P(mib), 2L, P(buf), P(&size));
	check("usrstack", *(unsigned long *)buf > (unsigned long)stack &&
			  *(unsigned long *)buf - stack < (1 << 20), 1);

	/* KERN_CLASSIC, for isRosetta() */
	mib[1] = 44;
	mib[2] = SYS(20);
	value = 1;
	size = 4;
	OK("sysctl classic", 0, 202, P(mib), 3L, P(&value), P(&size));
	check("classic", value, 0);

	mib[1] = 62;
	OK("sysctl procname", 0, 202, P(mib), 2L, 0L, 0L, P("renamed"), 7L);
	size = sizeof(buf);
	OK("sysctl procname", 0, 202, P(mib), 2L, P(buf), P(&size));
	check("procname", same(buf, "renamed"), 1);
}

#define TERMIOS_SIZE	(sizeof(long) == 4 ? 44 : 72)
#define TIOCGETA	(0x40007413 | TERMIOS_SIZE << 16)
#define TIOCSETA	(0x80007414 | TERMIOS_SIZE << 16)
#define TIOCSETAW	(0x80007415 | TERMIOS_SIZE << 16)

/* The standard output is the console */
static void test_ioctl(void)
{
	static unsigned long tio[18], tio2[18];
	u8 *cc = (u8 *)&tio[4];
	long fd, avail = 0;
	unsigned short win[4] = { 24, 80 };

	OK("TIOCGETA", 0, 54, 1L, (long)TIOCGETA, P(tio));
	check("VEOF", cc[0], 4);
	check("VINTR", cc[8], 3);
	check("VSTATUS", cc[18], 0xff);
	/* Without VINTR, ICANON nor ECHO */
	check("lflag", tio[3] & 0x188, 0x188);
	check("speed", tio[sizeof(long) == 4 ? 9 : 7] >= 9600, 1);
	tio[3] &= ~0x108UL;
	cc[8] = 0xff;
	cc[16] = 7;
	OK("TIOCSETAW", 0, 54, 1L, (long)(u32)TIOCSETAW, P(tio));
	OK("TIOCGETA", 0, 54, 1L, (long)TIOCGETA, P(tio2));
	for (int i = 0; i < TERMIOS_SIZE / (int)sizeof(long); i++)
		check("termios", tio2[i], tio[i]);
	tio[3] |= 0x108;
	cc[8] = 3;
	cc[16] = 1;
	OK("TIOCSETA", 0, 54, 1L, (long)(u32)TIOCSETA, P(tio));
	OK("TIOCSWINSZ", 0, 54, 1L, (long)(u32)0x80087467, P(win));
	win[1] = 0;
	OK("TIOCGWINSZ", 0, 54, 1L, (long)0x40087468, P(win));
	check("columns", win[1], 80);
	OK("TIOCDRAIN", 0, 54, 1L, (long)0x2000745e);

	fd = SYS(5, P("/tmp/i"), 0xa02L, 0600L);
	SYS(4, fd, P("hello"), 5L);
	SYS(199, fd, Q(2), 0L);
	FAIL("isatty", 25, 54, fd, (long)TIOCGETA, P(tio));
	OK("FIONREAD", 0, 54, fd, (long)0x4004667f, P(&avail));
	check("available", (int)avail, 3);
	OK("FIOCLEX", 0, 54, fd, (long)0x20006601);
	OK("F_GETFD", 1, 92, fd, 1L);
	OK("close", 0, 6, fd);
	FAIL("ioctl EBADF", 9, 54, fd, (long)TIOCGETA, P(tio));
	OK("unlink", 0, 10, P("/tmp/i"));
}

static void test_directories(void)
{
	static u8 buf[512] __attribute__((aligned(8)));
	static u8 st[2200] __attribute__((aligned(8)));
	static char path[1024];
	int entries = 0, files = 0, seen = 0;
	long fd, n, r;
	s64 base = -1;

	OK("mkdir", 0, 136, P("/tmp/d"), 0755L);
	OK("mkfifo", 0, 132, P("/tmp/d/fifo"), 0600L);
	fd = SYS(5, P("/tmp/d/file"), 0xa02L, 0600L);
	OK("close", 0, 6, fd);
	fd = SYS(5, P("/tmp/d"), 0L, 0L);

	/* Small enough to take several calls */
	while ((n = SYS(196, fd, P(buf), 40L, P(&base))) > 0 && !trap_cf) {
		check("read size", n <= 40, 1);
		for (long i = 0; i < n; i += *(u16 *)(buf + i + 4)) {
			char *name = (char *)buf + i + 8;

			check("reclen", *(u16 *)(buf + i + 4) & 3, 0);
			check("namlen", buf[i + 7], len(name));
			check("ino", *(u32 *)(buf + i) != 0, 1);
			entries++;
			if (same(name, "file"))
				files += buf[i + 6] == 8;
			if (same(name, "fifo"))
				files += buf[i + 6] == 1;
		}
	}
	check("getdirentries", n, 0);
	check("entries", entries, 4);
	check("types", files, 2);
	check("base", (int)base != -1, 1);
	SYS(199, fd, Q(0), 0L);
	FAIL("getdirentries small", 22, 196, fd, P(buf), 4L, P(&base));

	SYS(199, fd, Q(0), 0L);
	base = -1;
	n = SYS(344, fd, P(buf), 512L, P(&base));
	check("getdirentries64", trap_cf, 0);
	check("position", base, 0);
	for (long i = 0; i < n; i += *(u16 *)(buf + i + 16)) {
		check("reclen64", *(u16 *)(buf + i + 16) & 7, 0);
		check("namlen64", *(u16 *)(buf + i + 18), len((char *)buf + i + 21));
		seen++;
	}
	check("entries64", seen, 4);

	OK("F_GETPATH", 0, 92, fd, 50L, P(path));
	check("path", same(path, "/tmp/d"), 1);

	OK("statfs", 0, 157, P("/tmp/d"), P(st));
#ifdef __i386__
	check("fstypename", same((char *)st + 60, "tmpfs"), 1);
	check("mntonname", same((char *)st + 75, "/tmp"), 1);
	check("blocks", *(int *)(st + 12) > 0, 1);
#else
	check("fstypename", same((char *)st + 104, "tmpfs"), 1);
	check("mntonname", same((char *)st + 119, "/tmp"), 1);
#endif
	OK("fstatfs64", 0, 346, fd, P(st));
	check("bsize64", *(u32 *)st, PAGE);
	check("fstypename64", same((char *)st + 72, "tmpfs"), 1);
	check("mntonname64", same((char *)st + 88, "/tmp"), 1);
	OK("close", 0, 6, fd);

	{
#ifdef __i386__
		struct { int sec, usec; } tv[2] = { { 1000, 5 }, { 2000, 7 } };
		const int mtime = 32;
#else
		struct { s64 sec; int usec, pad; } tv[2] = {
			{ 1000, 5, -1 }, { 2000, 7, -1 }
		};
		const int mtime = 40;
#endif
		OK("utimes", 0, 138, P("/tmp/d/file"), P(tv));
		OK("stat", 0, 188, P("/tmp/d/file"), P(st));
		check("mtime", *(int *)(st + mtime), 2000);
		check("mtime nsec", *(int *)(st + mtime + sizeof(long)), 7000);
		tv[0].usec = 1000000;
		FAIL("utimes EINVAL", 22, 138, P("/tmp/d/file"), P(tv));
	}

	r = SYS(5, P("/tmp/d/file"), 0L, 0L);
	FAIL("getdirentries file", 22, 196, r, P(buf), 512L, P(&base));
	OK("flock", 0, 131, r, 6L);
	OK("close", 0, 6, r);
	OK("unlink", 0, 10, P("/tmp/d/file"));
	OK("unlink", 0, 10, P("/tmp/d/fifo"));
	OK("rmdir", 0, 137, P("/tmp/d"));
}

static void test_limits(void)
{
	u64 rlim[2], old[2];
#ifdef __i386__
	struct { int sec, usec; } tv = { 0, 2000 };
#else
	struct { s64 sec; int usec, pad; } tv = { 0, 2000, -1 };
#endif
	static u32 page[PAGE / 4] __attribute__((aligned(PAGE)));
	long pid = SYS(20), r;

	/* RLIMIT_NOFILE is 8 */
	OK("getrlimit", 0, 194, 8L, P(old));
	check("nofile", SYS(89), old[0]);
	rlim[0] = 20;
	rlim[1] = old[1];
	OK("setrlimit", 0, 195, 0x1008L, P(rlim));
	check("getdtablesize", SYS(89), 20);
	OK("setrlimit", 0, 195, 8L, P(old));
	OK("getrlimit", 0, 194, 5L, P(rlim));
	check("infinity", rlim[0], ~0ULL >> 1);
	FAIL("getrlimit EINVAL", 22, 194, 9L, P(rlim));

	OK("getrusage", 0, 117, 0L, P(page));
	OK("setpriority", 0, 96, 0L, 0L, 5L);
	OK("getpriority", 5, 100, 0L, 0L);

	/* Not a multiple of the time slice, to see that it is given back */
	OK("select", 0, 93, 0L, 0L, 0L, 0L, P(&tv));
	check("select time", tv.usec, 2000);
	OK("poll", 0, 230, 0L, 0L, 1L);

	/* MADV_DONTNEED keeps the contents */
	page[0] = 42;
	OK("madvise DONTNEED", 0, 75, P(page), (long)PAGE, 4L);
	check("contents", page[0], 42);
	OK("madvise FREE", 0, 75, P(page), (long)PAGE, 5L);
	OK("madvise REUSE", 0, 75, P(page), (long)PAGE, 8L);
	FAIL("madvise EINVAL", 22, 75, P(page), (long)PAGE, 6L);

	OK("thread_selfid", pid, 372);
	r = SYS(81);
	OK("getpgid", r, 151, 0L);
	OK("seteuid", 0, 183, 10L);
	OK("geteuid", 10, 25);
	OK("getuid", 0, 24);
	OK("issetugid", 1, 327);
	OK("seteuid", 0, 183, 0L);
	OK("pthread_canceled", 0, 333, 1L);
	FAIL("pthread_canceled", 22, 333, 0L);
}

#ifdef __aarch64__
#define COMMPAGE(offset)	(0xfffffc000UL + (offset))

/* Only data: what the libraries of macOS 11 read */
static void test_commpage(void)
{
	u64 caps = *(u64 *)COMMPAGE(0x10);
	u64 before, after;

	check("signature", same((char *)COMMPAGE(0), "commpage 64-bit"), 1);
	check("version", *(u16 *)COMMPAGE(0x1e), 3);
	check("NEON, TLS", caps & 0x580, 0x580);
	check("low capabilities", *(u32 *)COMMPAGE(0x20), (u32)caps);
	check("processors", caps >> 16 & 0xff, processors());
	check("active processors", *(u8 *)COMMPAGE(0x34), processors());
	check("page shift", *(u8 *)COMMPAGE(0x25), 14);
	check("page shift of the kernel", *(u8 *)COMMPAGE(0x37), 14);
	/* The page that macOS 14 reads these in */
	check("page shift there", *(u8 *)(COMMPAGE(0x25) - 0x8000), 14);
	check("that of the kernel", *(u8 *)(COMMPAGE(0x37) - 0x8000), 14);
	check("not for development", *(u32 *)(COMMPAGE(0x84) - 0x8000), 0);
	check("memory", *(u64 *)COMMPAGE(0x38) >> 20 > 200, 1);
	check("line", *(u16 *)COMMPAGE(0x26) >= 32, 1);
	/* The time has to be asked for */
	check("no counter", *(u16 *)COMMPAGE(0x90), 0);
	check("no time of day", *(u64 *)COMMPAGE(0x120), 0);
	check("no approximate time", *(u8 *)COMMPAGE(0xc8), 0);

	before = trap(-3L);
	after = trap(-4L);
	check("continuous time", after - before - *(u64 *)COMMPAGE(0x98) < 1000000000, 1);
	check("absolute time", trap(-3L) - before < 1000000000, 1);
}

static void test_commpage_time(void)
{
}
#else
#ifdef __i386__
#define COMMPAGE(offset)	(0xffff0000UL + (offset))
#define COMMPAGE_SIGNATURE	"commpage 32-bit"
#else
#define COMMPAGE(offset)	(0x7fffffe00000UL + (offset))
#define COMMPAGE_SIGNATURE	"commpage 64-bit"
#endif
#define ROUTINE(offset, type)	((type)COMMPAGE(offset))

/* mach_absolute_time() as dyld of Mac OS X 10.7 does it */
static u64 commpage_time(void)
{
	volatile u32 *generation = (u32 *)COMMPAGE(0x68);
	volatile u64 *tsc_base = (u64 *)COMMPAGE(0x50), *ns_base = (u64 *)COMMPAGE(0x60);
	volatile u32 *scale = (u32 *)COMMPAGE(0x58);
	u32 start, low, high;
	u64 tsc, ns;

	do {
		start = *generation;
		asm volatile("lfence; rdtsc; lfence" : "=a" (low), "=d" (high));
		tsc = ((u64)high << 32 | low) - *tsc_base;
		ns = (tsc >> 32) * *scale + ((tsc & ~0U) * *scale >> 32) + *ns_base;
	} while (!start || start != *generation);
	return ns;
}

static void test_commpage_time(void)
{
	u64 (*mach_absolute_time)(void) = ROUTINE(0x200, u64 (*)(void));
	u64 start = mach_absolute_time(), before, now, after, last = 0;
	u32 generation = *(volatile u32 *)COMMPAGE(0x68), error = 0, back = 0;

	/* Long enough for many updates */
	do {
		before = mach_absolute_time();
		now = commpage_time();
		after = mach_absolute_time();
		if (now < before && before - now > error)
			error = before - now;
		if (now > after && now - after > error)
			error = now - after;
		if (now < last && last - now > back)
			back = last - now;
		last = now;
	} while (after - start < 200000000);
	/* The time only moves at each tick when the TSC is not usable */
	check("time from the TSC", error < 20000000, 1);
	check("time never goes back", back < 1000, 1);
	check("updates of the time", *(volatile u32 *)COMMPAGE(0x68) != generation, 1);
}

#ifdef __i386__
/* Atomic operations take registers, and go through a pointer on i386 */
static void test_commpage_atomic(void)
{
	u64 wide = 0x100000002ULL;
	u32 word = 5, old;
	u8 ok;

	asm volatile("call *0xffff0080; sete %1" : "=a" (old), "=q" (ok)
		     : "a" (5), "d" (9), "c" (&word) : "memory", "cc");
	check("cas32", ok && word == 9, 1);
	asm volatile("call *0xffff0080; sete %1" : "=a" (old), "=q" (ok)
		     : "a" (5), "d" (1), "c" (&word) : "memory", "cc");
	check("cas32 fails", !ok && old == 9 && word == 9, 1);
	asm volatile("call *0xffff00c0; sete %0" : "=q" (ok)
		     : "A" (0x100000002ULL), "b" (3), "c" (4), "S" (&wide)
		     : "memory", "cc");
	check("cas64", ok && wide == 0x400000003ULL, 1);
	asm volatile("call *0xffff01a0" : "=a" (old)
		     : "a" (-4), "d" (&word) : "memory", "cc");
	check("add32", old == 9 && word == 5, 1);
	asm volatile("call *0xffff05e0; setc %0" : "=q" (ok)
		     : "a" (1), "d" (&word) : "memory", "cc");
	check("bts", !ok && word == 7, 1);
	asm volatile("call *0xffff05f0; setc %0" : "=q" (ok)
		     : "a" (0), "d" (&word) : "memory", "cc");
	check("btc", ok && word == 6, 1);
}
#else
static void test_commpage_atomic(void)
{
	u64 wide = 0x100000002ULL, amount = 1ULL << 40, rax;
	u32 word = 5, old, count = -4;
	u8 ok;

	asm volatile("call *%4; sete %1" : "=&a" (old), "=q" (ok)
		     : "D" (5), "S" (9), "c" (COMMPAGE(0x80)), "d" (&word) : "memory", "cc");
	check("cas32", ok && word == 9, 1);
	asm volatile("call *%4; sete %1" : "=&a" (old), "=q" (ok)
		     : "D" (5), "S" (1), "c" (COMMPAGE(0x80)), "d" (&word) : "memory", "cc");
	check("cas32 fails", !ok && old == 9 && word == 9, 1);
	asm volatile("call *%4; sete %1" : "=&a" (rax), "=q" (ok)
		     : "D" (wide), "S" (0x400000003ULL), "c" (COMMPAGE(0xc0)), "d" (&wide)
		     : "memory", "cc");
	check("cas64", ok && wide == 0x400000003ULL, 1);
	/* Libc has the amount in EAX too, and returns the sum of both */
	asm volatile("call *%3" : "+D" (count), "=a" (old)
		     : "S" (&word), "c" (COMMPAGE(0x1a0)), "1" (-4) : "memory", "cc");
	check("add32", count + old == 5 && word == 5, 1);
	asm volatile("call *%3" : "+D" (amount), "=a" (rax)
		     : "S" (&wide), "c" (COMMPAGE(0x1c0)), "1" (amount) : "memory", "cc");
	check("add64", amount + rax == wide && wide == 0x10400000003ULL, 1);
	asm volatile("call *%1; setc %0" : "=q" (ok)
		     : "c" (COMMPAGE(0x5e0)), "D" (1), "S" (&word) : "memory", "cc");
	check("bts", !ok && word == 7, 1);
	asm volatile("call *%1; setc %0" : "=q" (ok)
		     : "c" (COMMPAGE(0x5f0)), "D" (0), "S" (&word) : "memory", "cc");
	check("btc", ok && word == 6, 1);
}
#endif

/* Everything that libSystem calls there */
static void test_commpage(void)
{
	static char src[70], dst[70], want[70];
	u32 caps = *(u32 *)COMMPAGE(0x20);
	u32 word, pattern[4] = { 1, 2, 3, 4 };
	u64 before, after;

	check("signature", same((char *)COMMPAGE(0), COMMPAGE_SIGNATURE), 1);
	check("version", *(u16 *)COMMPAGE(0x1e), 11);
	check("SSE2", caps & 4, 4);
	check("processors", caps >> 16 & 0xff, processors());
	check("active processors", *(u8 *)COMMPAGE(0x34), processors());
	check("memory", *(u64 *)COMMPAGE(0x38) >> 20 > 200, 1);
	check("line", *(u16 *)COMMPAGE(0x26) >= 32, 1);

	test_commpage_atomic();
	ROUTINE(0x180, void (*)(void))();

	word = 0;
	check("spin try", ROUTINE(0x220, int (*)(u32 *))(&word), 1);
	check("spin locked", ROUTINE(0x220, int (*)(u32 *))(&word), 0);
	ROUTINE(0x2a0, void (*)(u32 *))(&word);
	check("spin unlock", word, 0);
	ROUTINE(0x260, void (*)(u32 *))(&word);
	check("spin lock", word, ~0U);

	check("cpu number", ROUTINE(0x1e0, int (*)(void))(), 0);
	before = ROUTINE(0x200, u64 (*)(void))();
	after = ROUTINE(0x1700, u64 (*)(void))();
	check("time", before && after >= before && after - before < 1000000000, 1);
	check("gettimeofday", ROUTINE(0x2e0, int (*)(void *))(src) != 0, 1);

	/* Every way to overlap, against a plain copy */
	for (int from = 0; from < 20; from += 3) {
		for (int to = 0; to < 20; to++) {
			for (int n = 0; n < 45; n += 1 + n / 8) {
				int bad = 0;

				for (int i = 0; i < 70; i++)
					src[i] = want[i] = i + 1;
				for (int i = 0; i < n; i++)
					want[to + i] = from + i + 1;
				if (ROUTINE(0x7a0, void *(*)(void *, void *, long))
				    (src + to, src + from, n) != src + to)
					bad = 1;
				for (int i = 0; i < 70; i++)
					bad |= src[i] != want[i];
				if (bad)
					check("memmove", n, ~0U);
			}
		}
	}
	checks++;

	ROUTINE(0x780, void (*)(const void *, void *, long))("abcdefg", dst, 8);
	check("bcopy", same(dst, "abcdefg"), 1);
	check("bzero", P(ROUTINE(0x600, void *(*)(void *, long))(dst + 1, 5)), P(dst + 1));
	check("bzero", dst[0] == 'a' && !dst[1] && !dst[5] && dst[6] == 'g', 1);

	for (int n = 0; n < 60; n += 7) {
		int bad = 0;
		void *di = src;
		long dx = n, si, cx, ax;

		for (int i = 0; i < 70; i++)
			src[i] = 99;
		asm volatile("movups %5, %%xmm0; call *%4"
			     : "+D" (di), "+d" (dx), "=S" (si), "=c" (cx), "=a" (ax)
			     : "m" (pattern), "4" (COMMPAGE(0x1000))
			     : "memory", "cc");
		for (int i = 0; i < 70; i++)
			bad |= src[i] != (i < n ? ((char *)pattern)[i % 16] : 99);
		check("memset pattern", bad, 0);
	}
}

#endif /* !__aarch64__ */

/*
 * kqueue() and kevent()
 */
struct kevent {
	unsigned long	ident;
	short		filter;
	u16		flags;
	u32		fflags;
	long		data;
	unsigned long	udata;
};

enum { READ = -1, WRITE = -2, VNODE = -4, PROC = -5, SIGNAL = -6, TIMER = -7, USER = -10, VM = -12 };
enum {
	ADD = 1, DELETE = 2, ENABLE = 4, DISABLE = 8, ONESHOT = 0x10, CLEAR = 0x20,
	RECEIPT = 0x40, DISPATCH = 0x80, ERROR = 0x4000, EV_EOF = 0x8000,
};
#define TRIGGER		0x01000000U
#define FFOR		0x80000000U
#define NOTE_EXIT	0x80000000U
#define NOTE_EXITSTATUS	0x04000000U

static int kq;
static struct kevent got[4];

/* The result of a change, as an error number */
static long change(long ident, int filter, int flags, u32 fflags, long data)
{
	struct kevent kev = { ident, filter, flags, fflags, data, ident + 1000 };
	long ret = SYS(363, CARG(kq), P(&kev), 1L, 0L, 0L, 0L);

	return trap_cf ? ret : 0;
}

/* Get events, waiting up to some milliseconds, or forever if negative */
static long events(int max, int ms)
{
	long ts[2] = { ms / 1000, ms % 1000 * 1000000 };
	long ret;

	for (int i = 0; i < 4; i++)
		got[i] = (struct kevent) {};
	ret = SYS(363, CARG(kq), 0L, 0L, P(got), CARG(max), ms < 0 ? 0L : P(ts));
	return trap_cf ? -ret : ret;
}

static void msleep(int ms)
{
	struct { long sec, usec; } tv = { ms / 1000, ms % 1000 * 1000 };

	SYS(93, 0L, 0L, 0L, 0L, P(&tv));
}

static void make_pipe(int *fds)
{
	fds[0] = SYS(42);
	fds[1] = trap_rval2;
}

static void test_kevent_files(void)
{
	struct { int fd; short events, revents; } pfd = { kq, 1, 0 };
	int fds[2], other[2];
	char buf[16];

	make_pipe(fds);
	check("read add", change(fds[0], READ, ADD, 0, 0), 0);
	check("read empty", events(4, 0), 0);
	OK("poll empty", 0, 230, P(&pfd), 1L, 0L);
	OK("write", 5, 4, CARG(fds[1]), P("hello"), 5L);
	OK("poll", 1, 230, P(&pfd), 1L, 0L);
	check("poll events", pfd.revents, 1);
	check("read event", events(4, 0), 1);
	check("read ident", got[0].ident, fds[0]);
	check("read filter", got[0].filter, READ);
	check("read flags", got[0].flags, ADD);
	check("read fflags", got[0].fflags, 0);
	check("read data", got[0].data, 5);
	check("read udata", got[0].udata, fds[0] + 1000);
	check("read level", events(4, -1), 1);

	check("read disable", change(fds[0], READ, DISABLE, 0, 0), 0);
	check("read disabled", events(4, 0), 0);
	check("read enable", change(fds[0], READ, ENABLE, 0, 0), 0);
	check("read enabled", events(4, 0), 1);
	OK("read", 5, 3, CARG(fds[0]), P(buf), 16L);
	check("read again", events(4, 0), 0);
	check("read lowat", change(fds[0], READ, ADD, 1, 3), 0);
	SYS(4, CARG(fds[1]), P("ab"), 2L);
	check("read below", events(4, 0), 0);
	SYS(4, CARG(fds[1]), P("cd"), 2L);
	check("read above", events(4, 0), 1);
	check("read above data", got[0].data, 4);

	/* One that is ready does not hide the other one */
	make_pipe(other);
	check("clear add", change(other[0], READ, ADD | CLEAR, 0, 0), 0);
	check("write add", change(other[1], WRITE, ADD, 0, 0), 0);
	SYS(4, CARG(other[1]), P("x"), 1L);
	check("three events", events(4, 0), 3);
	check("clear event", events(4, 0), 2);
	check("no more than asked", events(1, 0), 1);
	check("write delete", change(other[1], WRITE, DELETE, 0, 0), 0);
	check("deleted twice", change(other[1], WRITE, DELETE, 0, 0), 2);

	/* Closing drops what watches: the other end sees it */
	check("write add", change(other[1], WRITE, ADD | DISABLE, 0, 0), 0);
	OK("close", 0, 6, CARG(other[1]));
	OK("read", 1, 3, CARG(other[0]), P(buf), 16L);
	OK("read the end", 0, 3, CARG(other[0]), P(buf), 16L);
	check("closed", change(other[1], WRITE, DELETE, 0, 0), MACOS11 ? 2 : 9);
	check("read delete", change(fds[0], READ, DELETE, 0, 0), 0);
	check("end", events(4, 0), 1);
	check("end flags", got[0].flags, ADD | CLEAR | EV_EOF);
	check("end data", got[0].data, 0);

	/* dup2() closes too */
	OK("dup2", other[0], 90, CARG(fds[0]), CARG(other[0]));
	check("dup2 drops", change(other[0], READ, DELETE, 0, 0), 2);

	check("oneshot add", change(fds[0], READ, ADD | ONESHOT, 0, 0), 0);
	check("oneshot", events(4, 0), 1);
	check("oneshot gone", change(fds[0], READ, DELETE, 0, 0), 2);
	check("dispatch add", change(fds[0], READ, ADD | DISPATCH, 0, 0), 0);
	check("dispatch", events(4, 0), 1);
	check("dispatch disabled", events(4, 0), 0);
	check("dispatch enable", change(fds[0], READ, ENABLE, 0, 0), 0);
	check("dispatch enabled", events(4, 0), 1);
	check("kqueue in kqueue", change(kq, READ, ADD, 0, 0), 22);

	SYS(6, CARG(fds[0]));
	SYS(6, CARG(fds[1]));
	SYS(6, CARG(other[0]));
}

static void test_kevent_others(void)
{
	struct kevent both[2] = {
		{ 7, USER, ADD | CLEAR | RECEIPT, 0, 0, 0 },
		{ 1, VM, ADD, 0, 0, 0 },
	};
	int pid, status;
	long ret;

	/* As libdispatch starts */
	OK("receipts", 2, 363, CARG(kq), P(both), 2L, P(got), 4L, 0L);
	check("receipt", got[0].flags, ERROR | (MACOS11 ? both[0].flags : 0));
	check("receipt error", got[0].data, 0);
	check("receipt ident", got[0].ident, 7);
	check("VM flags", got[1].flags, ERROR | (MACOS11 ? both[1].flags : 0));
	check("VM error", got[1].data, 45);
	check("user waits", events(4, 0), 0);
	check("user or", change(7, USER, 0, FFOR | 5, 9), 0);
	check("user still waits", events(4, 0), 0);
	check("user trigger", change(7, USER, 0, TRIGGER, 8), 0);
	check("user event", events(4, 0), 1);
	check("user fflags", got[0].fflags, 5);
	check("user data", got[0].data, 8);
	check("user clear", events(4, 0), 0);
	check("user delete", change(7, USER, DELETE, 0, 0), 0);

	check("no such filter", change(1, 3, ADD, 0, 0), 22);
	check("no such filter", change(1, MACOS11 ? -18 : -13, ADD, 0, 0), 22);
	check("missing filter", change(1, VNODE, ADD, 0, 0), 45);
	check("no such fd", change(999, READ, ADD, 0, 0), 9);
	FAIL("not a kqueue", 9, 363, 1L, 0L, 0L, P(got), 4L, 0L);
	FAIL("bad list", 14, 363, CARG(kq), 16L, 1L, P(got), 4L, 0L);

	/* 20 ms, periodic */
	check("timer add", change(1, TIMER, ADD, 0, 20), 0);
	check("timer early", events(4, 0), 0);
	check("timer", events(4, -1), 1);
	check("timer data", got[0].data, 1);
	msleep(90);
	check("timer late", events(4, 0), 1);
	check("timer count", got[0].data >= 4 && got[0].data < 20, 1);
	check("timer change", change(1, TIMER, ADD, 0, 100000), 0);
	check("timer changed", events(4, 40), 0);
	check("timer delete", change(1, TIMER, DELETE, 0, 0), 0);
	check("timer ns", change(2, TIMER, ADD | ONESHOT, 4, 1000), 0);
	check("timer s", change(3, TIMER, ADD, 1, 1000), 0);
	check("timer past", change(4, TIMER, ADD, 1 | 8, 1000), 0);
	msleep(5);
	check("two timers", events(4, 0), 2);
	check("past not again", events(4, 0), 0);
	check("both units", change(5, TIMER, ADD, 3, 1), 22);
	SYS(363, CARG(kq), 0L, 0L, 0L, 0L, 0L);

	pid = do_fork();
	if (!pid) {
		/* The child has the descriptor, but not the queue */
		ret = SYS(363, CARG(kq), 0L, 0L, P(got), 4L, 0L);
		status = trap_cf && ret == 9 ? 3 : 4;
		msleep(30);
		do_exit(status);
	}
	check("proc add", change(pid, PROC, ADD, NOTE_EXIT | NOTE_EXITSTATUS, 0), 0);
	check("proc runs", events(4, 0), 0);
	check("proc exit", events(4, -1), 1);
	check("proc flags", got[0].flags, ADD | CLEAR | ONESHOT | EV_EOF);
	check("proc fflags", got[0].fflags, NOTE_EXIT | NOTE_EXITSTATUS);
	check("proc status", got[0].data, 3 << 8);
	check("proc once", events(4, 0), 0);
	check("proc zombie", change(pid, PROC, ADD, NOTE_EXIT, 0), 3);
	SYS(7, CARG(pid), P(&status), 0L, 0L);
	check("proc gone", change(pid, PROC, ADD, NOTE_EXIT, 0), 3);

	set_handler(30, handler, 0, 0);
	pid = do_fork();
	if (!pid) {
		msleep(30);
		pid = SYS(39);
		SYS(37, CARG(pid), 30L);
		do_exit(0);
	}
	check("interrupted", events(4, -1), -4);
	SYS(7, CARG(pid), P(&status), 0L, 0L);
	set_handler(30, 0, 0, 0);
	check("proc other", change(1, PROC, ADD, NOTE_EXIT | NOTE_EXITSTATUS, 0), 13);
}

/*
 * Threads. They only use thread_trap(), and leave the checks to the first one.
 */
long thread_trap(long nr, ...);
#define TSYS(nr, ...)	thread_trap(UNIX(nr), ##__VA_ARGS__, 0L, 0L, 0L, 0L, 0L, 0L)

void thread_entry(void);
void workq_entry(void);

#define PTHREAD_SIZE	0x1000L
/* What Libc is told when it registers */
#ifdef __aarch64__
static int macos14;
#define FEATURES	(macos14 ? 0x400001df : 0x400000df)
#else
#define FEATURES	0
#endif
#define GUARD		((long)PAGE)
#define WORKQ_STACK	0x80000L
/* What the kernel leaves above the stack pointer of a new thread */
#ifdef __i386__
#define SP_ROOM		16
#elif defined(__aarch64__)
#define SP_ROOM		0
#else
#define SP_ROOM		128
#endif

static volatile struct {
	long self, port, func, arg, stack, flags, sp;
} seen;
static volatile u32 thread_count;

/* Sleep until a thread has changed a value. An emulated processor can be slow. */
static int wait_for(volatile u32 *value, u32 want)
{
	for (int i = 0; i < 30000 && *value != want; i++)
		msleep(2);
	return *value;
}

static void kq_trigger(long ident)
{
	struct kevent kev = { ident, USER, 0, TRIGGER, 0, 0 };

	TSYS(363, CARG(kq), P(&kev), 1L, 0L, 0L, 0L);
}

static void tsleep(int ms)
{
	struct { long sec, usec; } tv = { 0, ms * 1000 };

	TSYS(93, 0L, 0L, 0L, 0L, P(&tv));
}

/*
 * Mutexes and condition variables, with the user space side of the protocol of
 * Libc. Counters go up by 0x100, and their low byte has flags.
 */
struct mutex {
	union {
		struct { u32 asked, used; };
		u64 both;
	} __attribute__((aligned(8)));
	int flags;
};

struct cond {
	union {
		struct { u32 asked, done; };
		u64 both;
	} __attribute__((aligned(8)));
	u32 used;
};

#define SEQ(x)		((x) & ~0xffU)
#define FIRST_FIT	0x80
#define CAS(p, old, new) __sync_bool_compare_and_swap(p, old, new)
#ifdef __aarch64__
/* The common page has no system call for this */
#define YIELD()		tsleep(1)
#else
#define YIELD()		thread_trap(0x7fff0001)
#endif
/* Two 32-bit values in a 64-bit argument */
#define QQ(low, high)	Q((low) | (u64)(high) << 32)

static volatile int psynch_errors;

static u32 mutex_wait(struct mutex *m, u32 asked, u32 used)
{
	long ret = TSYS(301, P(m), CARG(asked), CARG(used), Q(0), CARG(m->flags));

	/* Never EINTR */
	if (ret < 0)
		psynch_errors++;
	return ret;
}

static void mutex_clear(struct mutex *m, u32 asked, u32 used)
{
	if (thread_trap(UNIX(312), P(m), CARG(asked), CARG(used), 0L, 0L, CARG(asked),
			CARG(m->flags | 0x2000)))
		psynch_errors++;
}

/* Of macOS 11: a thread only takes a ticket to sleep, and each unlock wakes one */
static void first_fit_lock(struct mutex *m)
{
	struct mutex old, new;

	for (;;) {
		do {
			old.both = m->both;
			new = old;
			if (old.asked & 2)
				new.asked += 0x100;
			else
				new.asked |= 2;
		} while (!CAS(&m->both, old.both, new.both));
		if (!(old.asked & 2))
			return;
		mutex_wait(m, new.asked, new.used);
	}
}

static int first_fit_release(struct mutex *m, struct mutex *new)
{
	struct mutex old;
	int wake;

	do {
		old.both = m->both;
		*new = old;
		wake = (int)(SEQ(old.asked) - SEQ(old.used)) > 0;
		new->asked &= ~2;
		if (wake)
			new->used += 0x100;
	} while (!CAS(&m->both, old.both, new->both));
	return wake;
}

static void mutex_lock(struct mutex *m)
{
	struct mutex old, new;

	if (MACOS11 && m->flags) {
		first_fit_lock(m);
		return;
	}
	do {
		old.both = m->both;
		new = old;
		new.asked = (old.asked + 0x100) | 3;
	} while (!CAS(&m->both, old.both, new.both));
	if (!(old.asked & 2))
		return;

	for (;;) {
		mutex_wait(m, new.asked, new.used);
		do {
			old.both = m->both;
			if (m->flags && (old.asked & 2))
				break;
			if (!m->flags && (old.asked & 3) == 3)
				return;
			new = old;
			new.asked |= 3;
			if (CAS(&m->both, old.both, new.both))
				return;
		} while (1);
		new.asked |= 8;
	}
}

/* Returns 1 if someone else has asked for it: the kernel has to know */
static int mutex_release(struct mutex *m, struct mutex *new)
{
	struct mutex old;
	int clear;

	if (MACOS11 && m->flags)
		return first_fit_release(m, new);
	do {
		old.both = m->both;
		*new = old;
		new->used += 0x100;
		clear = 0;
		if (SEQ(new->asked) == SEQ(new->used)) {
			clear = m->flags && (new->asked & 4);
			new->asked &= clear ? ~7 : ~3;
		} else if (m->flags) {
			new->asked &= ~2;
		}
	} while (!CAS(&m->both, old.both, new->both));
	if (clear)
		mutex_clear(m, new->asked, new->used);
	return SEQ(new->asked) != SEQ(new->used);
}

static void mutex_unlock(struct mutex *m)
{
	struct mutex new, old;
	long ret;
	int clear;

	if (!mutex_release(m, &new))
		return;
	ret = TSYS(302, P(m), CARG(new.asked), CARG(new.used), Q(0), CARG(m->flags));
	if (ret < 0)
		psynch_errors++;
	if (!m->flags || !(ret & 4))
		return;
	do {
		old.both = m->both;
		new = old;
		clear = SEQ(old.asked) == SEQ(old.used);
		new.asked = clear ? old.asked & ~4 : old.asked | 4;
	} while (!CAS(&m->both, old.both, new.both));
	if (clear)
		mutex_clear(m, new.asked, new.used);
}

/* Some threads are done, as the kernel says */
static void cond_done(struct cond *c, u32 value)
{
	struct cond old, new;

	do {
		old.both = c->both;
		new = old;
		new.done = (SEQ(old.done) + SEQ(value)) | (old.done & 3) | (value & 3);
		if (SEQ(new.done) - SEQ(new.asked) - 1 < 0x7fffffff)
			psynch_errors++;
		if (SEQ(new.done) == SEQ(new.asked) && (new.done & 3) == 3)
			new.done &= ~2;
		else
			value &= ~3;
	} while (!CAS(&c->both, old.both, new.both));
	if (value & 3)
		thread_trap(UNIX(312), P(c), CARG(new.asked), CARG(c->used),
			    CARG(new.done), 0L, CARG(new.asked), 0L);
}

/* Returns what the system call does */
static long cond_wait(struct cond *c, struct mutex *m, int ms)
{
	struct cond old, new;
	struct mutex mutex = {};
	u32 used = c->used;
	int notify;
	long ret;

	do {
		old.both = c->both;
		new = old;
		new.asked += 0x100;
		new.done = SEQ(old.done);
	} while (!CAS(&c->both, old.both, new.both));
	notify = mutex_release(m, &mutex);
	if (!notify)
		mutex.both = 0;
	ret = thread_trap(UNIX(305), P(c), QQ(new.asked, old.done), CARG(used),
			  notify ? P(m) : 0L, QQ(mutex.asked, mutex.used),
			  CARG(m->flags), Q(ms / 1000), CARG(ms % 1000 * 1000000));
	if (ret < 0)
		cond_done(c, 0x100 | (-ret >> 8 & 3));
	else if (ret)
		cond_done(c, ret);
	mutex_lock(m);
	return ret;
}

static void cond_wake(struct cond *c, int all)
{
	struct cond old;
	u32 used, new;
	long ret;

	do {
		used = c->used;
		old.both = c->both;
		if (SEQ(old.asked) == SEQ(old.done) || SEQ(old.asked) == SEQ(used))
			return;
		new = (int)(SEQ(used) - SEQ(old.done)) < 0 ? SEQ(old.done) : SEQ(used);
		new = all ? SEQ(old.asked) : new + 0x100;
	} while (!CAS(&c->used, used, new));
	if (all)
		ret = TSYS(303, P(c), QQ(old.asked, old.done), QQ(SEQ(new) - SEQ(used), used), 0L);
	else
		ret = TSYS(304, P(c), QQ(old.asked, old.done), CARG(used), 0L);
	if (ret < 0)
		psynch_errors++;
	else if (ret)
		cond_done(c, ret);
}

/*
 * Read-write locks: S (granted) counts one more once a thread has had to wait.
 * L has the flags 1 (ask the kernel), 2 (a writer has it), 4 (writers wait), 0x40
 * (free) and 0x80 (has been free, and nobody has had to wait since).
 */
struct rwlock {
	union {
		struct { u32 asked, granted; };
		u64 both;
	} __attribute__((aligned(8)));
	u32 used;
};

#define RWLOCK_FREE	((struct rwlock) { .asked = 0xc0, .granted = 1 })

/* The first thread that returns updates the lock for all */
static void rw_return(struct rwlock *l, u32 value)
{
	struct rwlock old, new;
	u32 flags, saved;

	do {
		old.both = l->both;
		new = old;
		if (value & 0x40)
			new.granted = (old.granted + SEQ(value)) & ~0x1cU;
		else if (old.granted & 2)
			new.granted = SEQ(old.granted) + SEQ(value);
		else
			return;
		saved = old.granted & 0x1c;
		flags = ((old.asked | value) & 0xff) & ~0x40;
		if (!(value & 1) && !(old.asked & 4))
			flags &= ~1;
		if ((saved & 4) && !(flags & 6))
			flags |= 5;
		new.asked = SEQ(old.asked) | flags;
	} while (!CAS(&l->both, old.both, new.both));
}

static void rw_lock(struct rwlock *l, int write)
{
	struct rwlock old, new;
	int wait;
	long ret;

	do {
		u32 used = l->used;

		old.both = l->both;
		new = old;
		new.used = used;
		new.asked = (old.asked + 0x100) & ~0x40;
		wait = write ? !(old.asked & 0x40) : old.asked & 5;
		if (!wait) {
			new.granted += 0x100;
			if (write)
				new.asked = SEQ(new.asked) | 0x83;
		} else {
			if (write)
				new.asked |= 5;
			if (old.granted & 1)
				new.granted = (old.granted & 0xfe) | SEQ(new.asked);
		}
	} while (!CAS(&l->both, old.both, new.both));
	if (!wait)
		return;
	ret = TSYS(write ? 307 : 306, P(l), CARG(new.asked), CARG(new.used),
		   CARG(new.granted), 0x20L);
	if (ret < 0)
		psynch_errors++;
	else
		rw_return(l, ret);
}

static void rw_unlock(struct rwlock *l)
{
	u32 used = __atomic_add_fetch(&l->used, 0x100, __ATOMIC_SEQ_CST);
	struct rwlock old, new;
	int last;

	do {
		old.both = l->both;
		new = old;
		last = SEQ(old.asked) == used;
		if (last) {
			new.asked = used | 0xc0;
			new.granted = used | 1;
		} else if (!(old.asked & 0xf) || used + 0x100 != SEQ(old.granted)) {
			return;
		} else {
			new.asked = SEQ(old.asked) | 1;
			new.granted |= 2 | (old.asked & 4);
		}
	} while (!CAS(&l->both, old.both, new.both));
	if (!last && TSYS(308, P(l), CARG(old.asked), CARG(used), CARG(new.granted),
			  0x20L) < 0)
		psynch_errors++;
}

static struct mutex mutex;
static struct cond cond, cond2;
static struct rwlock rwlock;
static volatile int readers, most_readers;
static volatile u32 psynch_ready, psynch_done;
static volatile int guarded, inside, queued, made, taken, turn;
static long main_port;

#define LOCK_TURNS	1500
#define ITEMS		600

static void lock_thread(void)
{
	for (int i = 0; i < LOCK_TURNS; i++) {
		mutex_lock(&mutex);
		if (inside++)
			psynch_errors++;
		if (i % 4 == 0)
			YIELD();
		guarded++;
		inside--;
		mutex_unlock(&mutex);
	}
}

/* Two threads, one after the other */
static void turn_thread(int me)
{
	for (int i = 0; i < 300; i++) {
		mutex_lock(&mutex);
		while (turn != me)
			cond_wait(&cond, &mutex, 0);
		turn = !me;
		cond_wake(&cond, 0);
		mutex_unlock(&mutex);
	}
}

/* A queue with room for three, where some waits are short */
static void make_thread(void)
{
	for (;;) {
		mutex_lock(&mutex);
		while (queued == 3 && made < ITEMS)
			cond_wait(&cond2, &mutex, made % 7 ? 0 : 1);
		if (made == ITEMS)
			break;
		made++;
		queued++;
		if (made % 5 == 0)
			YIELD();
		cond_wake(&cond, 0);
		mutex_unlock(&mutex);
	}
	cond_wake(&cond, 1);
	cond_wake(&cond2, 1);
	mutex_unlock(&mutex);
}

static void take_thread(void)
{
	mutex_lock(&mutex);
	while (taken < ITEMS) {
		if (!queued) {
			cond_wait(&cond, &mutex, taken % 5 ? 0 : 1);
			continue;
		}
		queued--;
		if (++taken == ITEMS)
			cond_wake(&cond, 1);
		cond_wake(&cond2, 0);
		mutex_unlock(&mutex);
		mutex_lock(&mutex);
	}
	mutex_unlock(&mutex);
}

static void rw_thread(int write)
{
	for (int i = 0; i < LOCK_TURNS; i++) {
		rw_lock(&rwlock, write);
		if (write) {
			if (inside++ || readers)
				psynch_errors++;
			guarded++;
		} else {
			int now = __atomic_add_fetch(&readers, 1, __ATOMIC_SEQ_CST);

			if (inside)
				psynch_errors++;
			if (now > most_readers)
				most_readers = now;
		}
		if (i % 4 == 0)
			YIELD();
		if (write)
			inside--;
		else
			__atomic_sub_fetch(&readers, 1, __ATOMIC_SEQ_CST);
		rw_unlock(&rwlock);
		if (i % 7 == 0)
			YIELD();
	}
}

static void psynch_thread(int role)
{
	switch (role) {
	case 0:
		lock_thread();
		break;
	case 1:
	case 2:
		turn_thread(role - 1);
		break;
	case 3:
		make_thread();
		break;
	case 4:
		take_thread();
		break;
	case 5:
		mutex_lock(&mutex);
		psynch_ready++;
		while (!turn)
			cond_wait(&cond, &mutex, 0);
		mutex_unlock(&mutex);
		break;
	case 6:
		/* The first thread wants the lock: send it a signal */
		mutex_lock(&mutex);
		psynch_ready = 1;
		tsleep(20);
		TSYS(328, main_port, 30L);
		tsleep(20);
		guarded = 1;
		mutex_unlock(&mutex);
		break;
	case 7:
	case 8:
		rw_thread(role == 8);
		break;
	case 9:
		rw_lock(&rwlock, 0);
		__atomic_add_fetch(&psynch_ready, 1, __ATOMIC_SEQ_CST);
		while (!turn)
			tsleep(1);
		rw_unlock(&rwlock);
		break;
	case 10:
		/* The first thread wants to read: send it a signal */
		rw_lock(&rwlock, 1);
		psynch_ready = 1;
		tsleep(20);
		TSYS(328, main_port, 30L);
		tsleep(20);
		guarded = 1;
		rw_unlock(&rwlock);
		break;
	}
	__atomic_add_fetch(&psynch_done, 1, __ATOMIC_SEQ_CST);
}

#ifdef __aarch64__
static void macos11_thread(long self, long port, long arg, long stack, long flags, long sp);
static void macos11_workq(long self, long port, long stack, long flags, long count, long sp);
#endif

__attribute__((used))
static volatile long worker_result;

void thread_c(long self, long port, long func, long arg, long stack, long flags, long sp)
{
	long base = self - stack - GUARD;

	if (func == 1) {
		seen.self = self;
		seen.port = port;
		seen.func = func;
		seen.arg = arg;
		seen.stack = stack;
		seen.flags = flags;
		seen.sp = sp;
		*(volatile long *)self = 1;
		tsleep(10);
		kq_trigger(arg);
	}
	if (func == 3)
		psynch_thread(arg);
#ifdef __aarch64__
	if (func == 5)
		macos11_thread(self, port, arg, stack, flags, sp);
#endif
	if (func == 4)
		worker_result = TSYS(293, 2L, arg);
	if (flags & 0x01000000)
		base = 0;
	__atomic_add_fetch(&thread_count, 1, __ATOMIC_SEQ_CST);
	/* The stack goes away: this does not return */
	TSYS(361, base, base ? GUARD + stack + PTHREAD_SIZE : 0L, port, 77L);
}

static void test_threads(void)
{
	static char own_stack[8192] __attribute__((aligned(16)));
	static int registered;
	long self, port;
	char vec[8];

	if (!registered) {
		FAIL("create too early", 22, 360, 1L, 2L, 0x10000L, 0L, 0x04000000L);
		FAIL("workq too early", 22, 367, 0L);
		OK("register", FEATURES, 366, P(thread_entry), P(workq_entry), PTHREAD_SIZE);
		registered = 1;
	}
	FAIL("register twice", 22, 366, P(thread_entry), P(workq_entry), PTHREAD_SIZE);

	thread_count = 0;
	check("user add", change(5, USER, ADD | ONESHOT, 0, 0), 0);
	self = SYS(360, 1L, 5L, 0x10000L, 0L, 0x04000000L);
	check("create", trap_cf, 0);
	/* The thread wakes this one, which does not sleep in the same call */
	check("wake", events(4, -1), 1);
	check("wake ident", got[0].ident, 5);
	check("thread self", seen.self, self);
	check("thread arg", seen.arg, 5);
	check("thread stack", seen.stack, 0x10000);
	check("thread flags", seen.flags, 0x04000000);
	check("thread sp", seen.sp, self - SP_ROOM);
	check("thread port", seen.port && seen.port != (int)trap(MACH(27), 0L), 1);
	check("thread ends", wait_for(&thread_count, 1), 1);
	/* A thread of the pool may still be ending too */
	for (int i = 0; i < 100 && (port = trap(MACH(1003), 0L)) != seen.port; i++)
		msleep(2);
	check("exit port", port, seen.port);
	check("exit semaphore", trap(MACH(1004), 0L), 77);
	FAIL("stack freed", 12, 78, self - PAGE, (long)PAGE, P(vec));

	self = P(own_stack + 4096);
	OK("create with a stack", self, 360, 2L, 3L, self, self, 0x01000000L);
	check("thread ends", wait_for(&thread_count, 2), 2);

	for (int i = 0; i < 40; i++)
		SYS(360, 2L, 0L, 0x4000L, 0L, 0L);
	check("many threads", wait_for(&thread_count, 42), 42);
}

static void psynch_start(int role, int count)
{
	while (count--)
		SYS(360, 3L, CARG(role), 0x4000L, 0L, 0L);
}

static void psynch_check(const char *name, int count)
{
	check(name, wait_for(&psynch_done, count), count);
	check("no error", psynch_errors, 0);
	check("mutex is free", mutex.asked & 7, 0);
	check("mutex counters", SEQ(mutex.asked), SEQ(mutex.used));
	check("condition counters", SEQ(cond.asked), SEQ(cond.done));
	psynch_done = psynch_ready = psynch_errors = 0;
	guarded = queued = made = taken = turn = 0;
}

static void test_psynch(int flags)
{
	long before;

	mutex = (struct mutex) { .flags = flags };
	cond = cond2 = (struct cond) {};
	psynch_done = psynch_errors = 0;

	psynch_start(0, 4);
	check("locks", wait_for(&psynch_done, 4), 4);
	check("exclusion", guarded, 4 * LOCK_TURNS);
	psynch_check("lock threads", 4);

	psynch_start(1, 1);
	psynch_start(2, 1);
	psynch_check("turns", 2);

	psynch_start(3, 2);
	psynch_start(4, 3);
	check("queue", wait_for(&psynch_done, 5), 5);
	check("made", made, ITEMS);
	check("taken", taken, ITEMS);
	check("nothing left", queued, 0);
	psynch_check("queue threads", 5);

	psynch_start(5, 4);
	check("waiters", wait_for(&psynch_ready, 4), 4);
	msleep(10);
	mutex_lock(&mutex);
	turn = 1;
	cond_wake(&cond, 1);
	mutex_unlock(&mutex);
	psynch_check("broadcast", 4);

	mutex_lock(&mutex);
	/* With the flag for a condition that the kernel has forgotten */
	check("timed wait", -cond_wait(&cond, &mutex, 20), 60 | 0x100);
	check("timed wait, again", -cond_wait(&cond, &mutex, 20), 60 | 0x100);
	mutex_unlock(&mutex);
	psynch_check("no thread", 0);

	set_handler(30, handler, 0, 0);
	before = sig_count;
	main_port = trap(MACH(27), 0L);
	psynch_start(6, 1);
	wait_for(&psynch_ready, 1);
	mutex_lock(&mutex);
	check("signal while waiting", sig_count, before + 1);
	check("lock after a signal", guarded, 1);
	mutex_unlock(&mutex);
	psynch_check("signal thread", 1);
	set_handler(30, 0, 0, 0);
}

static void test_rwlock(void)
{
	long before;

	section("read-write locks");
	rwlock = RWLOCK_FREE;
	psynch_start(7, 3);
	psynch_start(8, 2);
	check("threads", wait_for(&psynch_done, 5), 5);
	check("exclusion", guarded, 2 * LOCK_TURNS);
	check("several readers", most_readers > 1, 1);
	psynch_check("read and write", 5);

	/* Only writers */
	psynch_start(8, 3);
	check("writers", wait_for(&psynch_done, 3), 3);
	check("exclusion of writers", guarded, 3 * LOCK_TURNS);
	psynch_check("write", 3);

	/* A writer goes, then all the readers together */
	rw_lock(&rwlock, 1);
	psynch_start(9, 3);
	msleep(10);
	check("readers wait", psynch_ready, 0);
	rw_unlock(&rwlock);
	check("readers together", wait_for(&psynch_ready, 3), 3);
	turn = 1;
	rw_lock(&rwlock, 1);
	check("writer after readers", psynch_ready, 3);
	rw_unlock(&rwlock);
	psynch_check("readers", 3);

	set_handler(30, handler, 0, 0);
	before = sig_count;
	main_port = trap(MACH(27), 0L);
	psynch_start(10, 1);
	wait_for(&psynch_ready, 1);
	rw_lock(&rwlock, 0);
	check("signal while waiting", sig_count, before + 1);
	check("lock after a signal", guarded, 1);
	rw_unlock(&rwlock);
	psynch_check("signal thread", 1);
	set_handler(30, 0, 0, 0);

	check("free", rwlock.asked & 0xff, 0xc0);
	check("counters", SEQ(rwlock.asked), rwlock.used);
	check("granted", rwlock.granted, rwlock.used | 1);
}

static void test_psynch_errors(void)
{
	static u64 word;

	section("locks");
	test_psynch(0);
	section("first fit locks");
	test_psynch(FIRST_FIT);
	test_rwlock();
	FAIL("cvwait, bad counters", 22, 305, P(&word), QQ(0x100, 0x100), 0L, 0L, Q(0), 0L);
	FAIL("cvsignal, bad counters", 22, 304, P(&word), QQ(0x100, 0x200), 0L, 0L);
	FAIL("cvbroad, bad counters", 22, 303, P(&word), QQ(0x100, 0), QQ(0, 0x100), 0L);
	OK("pthread_kill, nothing", 0, 328, trap(MACH(27), 0L), 0L);
	FAIL("pthread_kill, bad signal", 22, 328, trap(MACH(27), 0L), 40L);
	FAIL("pthread_kill, other process", 3, 328, 1L, 0L);
}

/*
 * Work queues. The items are these numbers instead of pointers.
 */
enum { ITEM_SHOW = 1, ITEM_BLOCK, ITEM_UNBLOCK, ITEM_COUNT, ITEM_PAIR, ITEM_EXIT };

static volatile struct {
	long self, port, stack, item, reuse, sp;
} wseen;
static volatile u32 shown, unblocked, counted, paired, expired;

__attribute__((used))
void workq_c(long self, long port, long stack, long item, long reuse, long zero, long sp)
{
#ifdef __aarch64__
	if (!item || (reuse & 0x80000))
		macos11_workq(self, port, stack, reuse, zero, sp);
#endif
	switch (item) {
	case ITEM_SHOW:
		wseen.self = self;
		wseen.port = port;
		wseen.stack = stack;
		wseen.item = item;
		wseen.reuse = reuse;
		wseen.sp = sp;
		*(volatile long *)self = 1;
		*(volatile long *)stack = 1;
		shown++;
		break;
	case ITEM_BLOCK:
		while (!unblocked)
			tsleep(2);
		__atomic_add_fetch(&counted, 1, __ATOMIC_SEQ_CST);
		break;
	case ITEM_UNBLOCK:
		unblocked = 1;
		break;
	case ITEM_COUNT:
		__atomic_add_fetch(&counted, 1, __ATOMIC_SEQ_CST);
		break;
	case ITEM_PAIR:
		/* Each needs the others, without giving up the processor */
		__atomic_add_fetch(&paired, 1, __ATOMIC_SEQ_CST);
		while (paired < 3)
#ifdef __aarch64__
			asm volatile("yield");
#else
			asm volatile("pause");
#endif
		break;
	}
	if (item != ITEM_EXIT)
		TSYS(368, 4L, 0L, 0L, 0L);
	/* Nothing to do for a while */
	__atomic_add_fetch(&expired, 1, __ATOMIC_SEQ_CST);
	TSYS(361, stack - GUARD, GUARD + WORKQ_STACK + PTHREAD_SIZE, port, 0L);
}

static void test_workq(void)
{
	static int waited;

	OK("workq open", 0, 367, 0L);
	OK("workq open twice", 0, 367, 0L);
	FAIL("not a pool thread", 22, 368, 4L, 0L, 0L, 0L);
	FAIL("bad command", 22, 368, 17L, 0L, 0L, 0L);
	FAIL("bad priority", 22, 368, 1L, CARG(ITEM_COUNT), 9L, 9L);

	shown = unblocked = counted = paired = 0;
	OK("add", 0, 368, 1L, CARG(ITEM_SHOW), 0L, 1L);
	check("item runs", wait_for(&shown, 1), 1);
	check("item", wseen.item, ITEM_SHOW);
	check("item stack", wseen.self - wseen.stack, WORKQ_STACK);
	check("item sp", wseen.sp, wseen.self - SP_ROOM);
	check("item port", wseen.port != 0, 1);
	msleep(5);
	OK("add", 0, 368, 1L, CARG(ITEM_SHOW), 0L, 0L);
	check("item runs", wait_for(&shown, 2), 2);
	check("item reuses", wseen.reuse, 1);
#ifdef __i386__
	/* Mac OS X 10.5 has no affinity */
	OK("add as in 10.5", 0, 368, 1L, CARG(ITEM_SHOW), 2L, 0x7777L);
	check("item runs", wait_for(&shown, 3), 3);
#endif

	/* One processor: the first one has to be seen sleeping, then all of them */
	for (int i = 0; i < 8; i++)
		OK("add", 0, 368, 1L, CARG(ITEM_BLOCK), 0L, 1L);
	OK("add", 0, 368, 1L, CARG(ITEM_UNBLOCK), 0L, 3L);
	check("sleeping items", wait_for(&counted, 8), 8);

	/* Overcommitted items do not wait for a processor */
	for (int i = 0; i < 3; i++)
		OK("add overcommit", 0, 368, 1L, CARG(ITEM_PAIR), 0L, 0x10001L);
	check("overcommitted items", wait_for(&paired, 3), 3);

	counted = 0;
	for (int i = 0; i < 600; i++) {
		/* No more than 64 can wait */
		while (TSYS(368, 1L, CARG(ITEM_COUNT), 0L, CARG(i % 4)) == -12)
			msleep(1);
	}
	check("many items", wait_for(&counted, 600), 600);
	OK("concurrency", 0, 368, 8L, 0L, 1L, 4L);
	OK("add", 0, 368, 1L, CARG(ITEM_EXIT), 0L, 0L);

	/* Five seconds, so do it once */
	if (waited++)
		return;
	msleep(5200);
	check("idle threads end", expired > 5, 1);
	counted = 0;
	OK("add again", 0, 368, 1L, CARG(ITEM_COUNT), 0L, 0L);
	check("item runs again", wait_for(&counted, 1), 1);
}

/* A child has no threads, but can have some again */
static void test_thread_fork(void)
{
	int status = -1, pid = do_fork();

	if (!pid) {
		SYS(366, P(thread_entry), P(workq_entry), PTHREAD_SIZE);
		if (trap_cf)
			do_exit(1);
		SYS(367, 0L);
		if (trap_cf)
			do_exit(2);
		counted = 0;
		SYS(368, 1L, CARG(ITEM_COUNT), 0L, 0L);
		do_exit(wait_for(&counted, 1) == 1 ? 0 : 3);
	}
	SYS(7, CARG(pid), P(&status), 0L, 0L);
	check("threads after fork", status, 0);
}

static void test_events_and_threads(void)
{
	section("events");
	kq = SYS(362, 0L);
	check("kqueue", trap_cf, 0);
	test_kevent_files();
	test_kevent_others();
	section("threads");
	test_threads();
	test_psynch_errors();
	section("work queues");
	test_workq();
	test_thread_fork();
	OK("close kqueue", 0, 6, CARG(kq));
}

/*
 * Sockets
 */

struct sockaddr {
	u8 len, family;
	union {
		struct { u16 port; u32 addr, zero[2]; } __attribute__((packed)) in;
		struct { u16 port; u32 flow, addr[4], scope; } __attribute__((packed)) in6;
		char path[104];
	};
};

struct msghdr {
	struct sockaddr *name;
	u32 namelen;
	struct { void *base; unsigned long len; } *iov;
	int iovlen;
	void *control;
	u32 controllen;
	int flags;
};

struct cmsg {
	u32 len;
	int level, type;
	u32 data[8];
};

#define SOL	0xffffL
#define LOOPBACK 0x0100007f

static long sock_option(long fd, long level, long name, int value)
{
	long ret = SYS(105, fd, level, name, P(&value), 4L);

	return trap_cf ? -ret : ret;
}

static long read_option(long fd, long level, long name)
{
	int value = -1;
	u32 len = 4;
	long ret = SYS(118, fd, level, name, P(&value), P(&len));

	return trap_cf ? -ret : len == 4 ? value : -1000;
}

static void test_options(long fd)
{
	long tv[2] = { 0, 30000 }, got[2] = {};
	int linger[2] = { 1, 250 };
	u32 len = sizeof(got);

	/* The flags read as their number */
	check("reuseaddr, unset", read_option(fd, SOL, 4), 0);
	check("reuseaddr, set", sock_option(fd, SOL, 4, 1), 0);
	check("reuseaddr", read_option(fd, SOL, 4), 4);
	check("keepalive, set", sock_option(fd, SOL, 8, 1), 0);
	check("keepalive", read_option(fd, SOL, 8), 8);
	check("sndbuf, set", sock_option(fd, SOL, 0x1001, 20000), 0);
	check("sndbuf", read_option(fd, SOL, 0x1001), 20000);
	check("type", read_option(fd, SOL, 0x1008), 1);
	check("no error", read_option(fd, SOL, 0x1007), 0);
	check("nosigpipe, unset", read_option(fd, SOL, 0x1022), 0);
	check("nodelay, set", sock_option(fd, 6, 1, 1), 0);
	check("nodelay", !!read_option(fd, 6, 1), 1);
	check("keepalive time, set", sock_option(fd, 6, 0x10, 77), 0);
	check("keepalive time", read_option(fd, 6, 0x10), 77);
	check("ttl, set", sock_option(fd, 0, 4, 9), 0);
	check("ttl", read_option(fd, 0, 4), 9);
	check("hint", sock_option(fd, SOL, 0x1023, 1), 0);
	check("unknown", sock_option(fd, SOL, 0x7777, 1), -42);
	check("unknown for TCP", sock_option(fd, 6, 0x77, 1), -42);
	check("unknown, read", read_option(fd, SOL, 0x7777), -42);
	FAIL("small option", 22, 105, fd, SOL, 4L, P(linger), 2L);

	OK("timeout, set", 0, 105, fd, SOL, 0x1006L, P(tv), (long)sizeof(tv));
	OK("timeout", 0, 118, fd, SOL, 0x1006L, P(got), P(&len));
	check("timeout size", len, sizeof(got));
	check("timeout seconds", got[0], 0);
	/* In ticks of the kernel */
	check("timeout microseconds", (int)got[1] >= 30000 && (int)got[1] <= 40000, 1);
	tv[1] = 0;
	OK("no timeout", 0, 105, fd, SOL, 0x1006L, P(tv), (long)sizeof(tv));

	OK("linger, set", 0, 105, fd, SOL, 0x80L, P(linger), 8L);
	len = 8;
	OK("linger, seconds", 0, 118, fd, SOL, 0x1080L, P(linger), P(&len));
	check("linger seconds", linger[1], 3);
	OK("linger", 0, 118, fd, SOL, 0x80L, P(linger), P(&len));
	check("linger ticks", linger[1], 300);
	linger[0] = 0;
	OK("no linger", 0, 105, fd, SOL, 0x80L, P(linger), 8L);
}

static void test_tcp(int inet6)
{
	struct sockaddr addr = {}, peer = {}, name = {};
	long size = inet6 ? 28 : 16, family = inet6 ? 30 : 2, server, client, fd;
	char buf[16] = {};
	u32 len;

	server = SYS(97, family, 1L, 0L);
	check("socket", trap_cf, 0);
	client = SYS(97, family, 1L, 6L);
	if (!inet6)
		test_options(client);

	/* The length inside is not used */
	addr.len = 99;
	addr.family = family;
	if (inet6)
		addr.in6.addr[3] = 0x01000000;
	else
		addr.in.addr = LOOPBACK;
	OK("bind", 0, 104, server, P(&addr), size);
	OK("listen", 0, 106, server, 5L);
	len = sizeof(addr);
	OK("getsockname", 0, 32, server, P(&addr), P(&len));
	check("its length", len, size);
	check("length inside", addr.len, size);
	check("family", addr.family, family);
	check("has a port", addr.in.port != 0, 1);

	check("not blocking", SYS(92, server, 4L, 4L), 0);
	FAIL("nothing to accept", 35, 30, server, 0L, 0L);
	OK("connect", 0, 98, client, P(&addr), size);
	FAIL("connect again", 56, 98, client, P(&addr), size);
	len = sizeof(peer);
	fd = SYS(30, server, P(&peer), P(&len));
	check("accept", trap_cf, 0);
	check("peer length", len, size);
	check("peer family", peer.family, family);
	/* The new descriptor is like the other one */
	check("accepted flags", SYS(92, fd, 3L, 0L) & 4, 4);
	len = 4;
	OK("getsockname, cut", 0, 32, client, P(&name), P(&len));
	check("full length", len, size);
	check("its port", name.in.port, peer.in.port);
	check("rest untouched", inet6 ? name.in6.addr[3] : name.in.addr, 0);
	len = sizeof(name);
	OK("getpeername", 0, 31, client, P(&name), P(&len));
	check("port of the server", name.in.port, addr.in.port);

	OK("send", 5, 133, client, P("hello"), 5L, 0L, 0L, 0L);
	OK("peek", 2, 29, fd, P(buf), 2L, 0x42L, 0L, 0L);
	check("bytes to read", read_option(fd, SOL, 0x1020), 5);
	len = sizeof(peer);
	OK("receive", 5, 29, fd, P(buf), 16L, 0L, P(&peer), P(&len));
	check("received", buf[4], 'o');
	check("no address for a stream", len, 0);
	FAIL("nothing more", 35, 29, fd, P(buf), 16L, 0L, 0L, 0L);
	FAIL("do not wait", 35, 29, client, P(buf), 16L, 0x80L, 0L, 0L);
	kq = SYS(362);
	check("watch", change(fd, READ, 1, 0, 0), 0);
	check("nothing", events(4, 0), 0);
	SYS(4, client, P("abc"), 3L);
	check("event", events(4, 1000), 1);
	check("event data", got[0].data, 3);
	SYS(3, fd, P(buf), 16L);
	OK("urgent", 1, 133, client, P("!"), 1L, 1L, 0L, 0L);
	msleep(5);
	OK("receive urgent", 1, 29, fd, P(buf), 1L, 1L, 0L, 0L);
	check("urgent byte", buf[0], '!');
	check("after an urgent byte", events(4, 0) == 0 || got[0].data > 0, 1);
	OK("shutdown", 0, 134, client, 1L);
	check("end", events(4, 1000), 1);
	check("end flag", got[0].flags & 0x8000, 0x8000);
	SYS(6, kq);
	OK("read the end", 0, 3, fd, P(buf), 16L);

	/* Without a reader */
	set_handler(13, handler, 0, 0);
	sig_count = 0;
	SYS(6, fd);
	fd = SYS(97, family, 1L, 0L);
	FAIL("not connected", 57, 29, fd, P(buf), 16L, 0L, 0L, 0L);
	FAIL("send, shut down", 32, 133, client, P("x"), 1L, 0L, 0L, 0L);
	check("signal", sig_count, 1);
	check("nosigpipe, set", sock_option(client, SOL, 0x1022, 1), 0);
	check("nosigpipe", read_option(client, SOL, 0x1022), 1);
	FAIL("send, no signal", 32, 133, client, P("x"), 1L, 0L, 0L, 0L);
	FAIL("write, no signal", 32, 4, client, P("x"), 1L);
	check("no signal", sig_count, 1);
	set_handler(13, 0, 0, 0);

	SYS(6, server);
	FAIL("refused", 61, 98, fd, P(&addr), size);
	SYS(6, fd);
	SYS(6, client);
}

static void test_udp(void)
{
	struct sockaddr addr = { .family = 2, .in.addr = LOOPBACK }, from = {};
	struct cmsg control[6] = {};
	char buf[8] = {}, more[8] = {};
	struct { void *base; unsigned long len; } iov[2] = { { buf, 3 }, { more, 2 } };
	struct msghdr msg = { &from, sizeof(from), (void *)iov, 2, control,
			      sizeof(control), 0x7777 };
	long a = SYS(97, 2L, 2L, 0L), b = SYS(97, 2L, 2L, 17L);
	int size = sizeof(long) == 4 ? 20 : 28, seen = 0;
	struct cmsg *cmsg;
	u32 len = 16;

	/* Old programs forget the family */
	addr.family = 0;
	OK("bind", 0, 104, a, P(&addr), 16L);
	OK("getsockname", 0, 32, a, P(&addr), P(&len));
	check("family", addr.family, 2);
	check("timestamp, set", sock_option(a, SOL, 0x400, 1), 0);
	check("timestamp", read_option(a, SOL, 0x400), 0x400);
	check("recvdstaddr, set", sock_option(a, 0, 7, 1), 0);
	check("recvttl, set", sock_option(a, 0, 24, 1), 0);

	OK("sendto", 7, 133, b, P("message"), 7L, 0L, P(&addr), 16L);
	OK("recvmsg", 5, 27, a, P(&msg), 0L);
	check("first part", buf[2], 's');
	check("second part", more[1], 'a');
	check("truncated", msg.flags, 0x10);
	check("address length", msg.namelen, 16);
	check("address", from.in.addr, LOOPBACK);
	check("control length", msg.controllen, size + 16 + 16);
	for (u32 pos = 0; pos < msg.controllen; pos += (cmsg->len + 3) & ~3) {
		cmsg = (void *)control + pos;
		if (cmsg->len < 12)
			break;
		if (cmsg->level == 0xffff && cmsg->type == 2 && cmsg->len == size &&
		    cmsg->data[0] > 1000000)
			seen |= 1;
		if (!cmsg->level && cmsg->type == 7 && cmsg->len == 16 &&
		    cmsg->data[0] == LOOPBACK)
			seen |= 2;
		if (!cmsg->level && cmsg->type == 24 && cmsg->len == 13 &&
		    *(u8 *)cmsg->data == 64)
			seen |= 4;
	}
	check("control messages", seen, 7);

	/* Not enough room */
	SYS(133, b, P("again"), 5L, 0L, P(&addr), 16L);
	msg.controllen = 14;
	OK("recvmsg, small control", 5, 27, a, P(&msg), 0L);
	check("control truncated", msg.flags, 0x20);
	check("control used", msg.controllen, 14);

	/* Which address to send from */
	check("pktinfo, set", sock_option(a, 0, 26, 1), 0);
	*control = (struct cmsg) { 24, 0, 26, { 0, LOOPBACK, 0 } };
	from = addr;
	msg = (struct msghdr) { &from, 16, (void *)iov, 1, control, 24, 0 };
	OK("sendmsg", 3, 28, b, P(&msg), 0L);
	control->type = 99;
	FAIL("sendmsg, unknown control", 22, 28, b, P(&msg), 0L);
	control->type = 26;
	control->len = 25;
	FAIL("sendmsg, bad control", 22, 28, b, P(&msg), 0L);
	msg.iovlen = 5000;
	FAIL("sendmsg, long list", 40, 28, b, P(&msg), 0L);

	OK("connect", 0, 98, b, P(&addr), 16L);
	OK("send", 1, 133, b, P("x"), 1L, 0L, 0L, 0L);
	from = (struct sockaddr) { .len = 16 };
	OK("disconnect", 0, 98, b, P(&from), 16L);
	FAIL("getpeername", 57, 31, b, P(&from), P(&len));
	OK("receive all", 3, 29, a, P(buf), 8L, 0L, 0L, 0L);
	OK("receive the last", 1, 29, a, P(buf), 8L, 0L, 0L, 0L);
	SYS(6, a);
	SYS(6, b);
}

static void test_unix(void)
{
	struct sockaddr addr = { 0, 1, .path = "/tmp/socket" }, name;
	struct { u32 version, uid; short ngroups; u32 groups[16]; } cred = { .version = 9 };
	struct cmsg control = { 20, 0xffff, 1 };
	char buf[4] = {};
	struct { void *base; unsigned long len; } iov = { buf, 1 };
	struct msghdr msg = { 0, 0, (void *)&iov, 1, &control, 20, 0 };
	long server = SYS(97, 1L, 1L, 0L), client = SYS(97, 1L, 1L, 0L), fd;
	int fds[2] = { -1, -1 }, pipe[2];
	u32 len = sizeof(name);

	len = sizeof(cred);
	FAIL("credentials, not connected", 57, 118, client, 0L, 1L, P(&cred), P(&len));
	len = sizeof(name);
	FAIL("bind, no path", 22, 104, server, P(&addr), 2L);
	name = (struct sockaddr) { 0, 1 };
	FAIL("connect, empty path", 2, 98, client, P(&name), 106L);
	OK("bind", 0, 104, server, P(&addr), 13L);
	FAIL("connect, nobody listens", 61, 98, client, P(&addr), 106L);
	SYS(106, server, 1L);
	OK("connect", 0, 98, client, P(&addr), 106L);
	fd = SYS(30, server, P(&name), P(&len));
	check("accept", trap_cf, 0);
	check("length without a name", len, 16);
	check("length inside", name.len, 16);
	check("family", name.family, 1);
	len = sizeof(name);
	OK("getpeername", 0, 31, client, P(&name), P(&len));
	check("length", len, 106);
	check("path", name.path[10], 't');
	check("end of the path", name.path[11], 0);
	len = sizeof(cred);
	OK("peer credentials", 0, 118, client, 0L, 1L, P(&cred), P(&len));
	check("credentials length", len, 76);
	check("credentials version", cred.version, 0);
	check("credentials user", cred.uid, SYS(24));
	check("credentials group", cred.groups[0], SYS(47));
	SYS(10, P(addr.path));
	SYS(6, fd);
	SYS(6, client);
	SYS(6, server);

	/* Send the two ends of a pipe */
	OK("socketpair", 0, 135, 1L, 1L, 0L, P(fds));
	pipe[0] = SYS(42);
	pipe[1] = trap_rval2;
	control.data[0] = pipe[0];
	control.data[1] = pipe[1];
	OK("send descriptors", 1, 28, (long)fds[0], P(&msg), 0L);
	SYS(6, (long)pipe[0]);
	SYS(6, (long)pipe[1]);
	control = (struct cmsg) {};
	msg.controllen = sizeof(control);
	OK("receive descriptors", 1, 27, (long)fds[1], P(&msg), 0L);
	check("control length", msg.controllen, 20);
	check("control size", control.len, 20);
	check("control level", control.level, 0xffff);
	check("control type", control.type, 1);
	check("message flags", msg.flags, 0);
	OK("write to a descriptor", 1, 4, CARG(control.data[1]), P("z"), 1L);
	OK("read from the other", 1, 3, CARG(control.data[0]), P(buf), 1L);
	check("byte", buf[0], 'z');
	SYS(6, CARG(control.data[0]));
	SYS(6, CARG(control.data[1]));

	check("timestamp, set", sock_option(fds[1], SOL, 0x400, 1), 0);
	SYS(4, (long)fds[0], P("ab"), 2L);
	msg.controllen = sizeof(control);
	OK("receive, stream", 1, 27, (long)fds[1], P(&msg), 0L);
	SYS(6, (long)fds[0]);
	SYS(6, (long)fds[1]);
}

static void test_sockets(void)
{
	section("sockets");
	FAIL("unknown family", 47, 97, 17L, 3L, 0L);
	FAIL("Linux flags", 41, 97, 2L, 0x801L, 0L);
	FAIL("not a socket", 38, 106, 1L, 1L);
	FAIL("bad descriptor", 9, 98, 99L, 0L, 0L);
	section("TCP");
	test_tcp(0);
	section("TCP on IPv6");
	test_tcp(1);
	section("UDP");
	test_udp();
	section("local sockets");
	test_unix();
}

static void test_sendfile(void)
{
	struct { void *base; unsigned long len; } head = { "HE", 2 }, tail = { "TAIL", 4 };
	struct { void *headers; int hdr_cnt; void *trailers; int trl_cnt; } hdtr = {
		&head, 1, &tail, 1 };
	long file = SYS(5, P("/tmp/s"), 0xa02L, 0600L), udp = SYS(97, 2L, 2L, 0L);
	long tcp = SYS(97, 2L, 1L, 0L), out, r;
	char buf[32] = {};
	int fds[2];
	s64 len = 0;

	SYS(10, P("/tmp/s"));
	SYS(4, file, P("0123456789"), 10L);
	OK("socketpair", 0, 135, 1L, 1L, 0L, P(fds));
	out = fds[0];

	FAIL("bad file", 9, 337, 99L, out, Q(0), P(&len), 0L, 0L);
	FAIL("not a file", 45, 337, (long)fds[1], out, Q(0), P(&len), 0L, 0L);
	FAIL("not a socket", 38, 337, file, file, Q(0), P(&len), 0L, 0L);
	FAIL("datagrams", 22, 337, file, udp, Q(0), P(&len), 0L, 0L);
	FAIL("not connected", 57, 337, file, tcp, Q(0), P(&len), 0L, 0L);
	FAIL("no length", 22, 337, file, out, Q(0), 0L, 0L, 0L);
	FAIL("flags", 22, 337, file, out, Q(0), P(&len), 0L, 1L);
	FAIL("negative offset", 22, 337, file, out, Q(-1), P(&len), 0L, 0L);

	OK("whole file", 0, 337, file, out, Q(0), P(&len), 0L, 0L);
	check("length", len, 10);
	OK("read", 10, 3, (long)fds[1], P(buf), 32L);
	check("last byte", buf[9], '9');
	len = 3;
	OK("part", 0, 337, file, out, Q(4), P(&len), 0L, 0L);
	check("length", len, 3);
	OK("read", 3, 3, (long)fds[1], P(buf), 32L);
	check("first byte", buf[0], '4');
	len = 100;
	OK("after the end", 0, 337, file, out, Q(50), P(&len), 0L, 0L);
	check("length", len, 0);
	/* The length counts the headers, but not the trailers */
	len = 5;
	OK("headers and trailers", 0, 337, file, out, Q(1), P(&len), P(&hdtr), 0L);
	check("length", len, 9);
	OK("read", 9, 3, (long)fds[1], P(buf), 32L);
	check("header", buf[1], 'E');
	check("file", buf[2], '1');
	check("end of the file", buf[4], '3');
	check("trailer", buf[5], 'T');
	check("position of the file", SYS(199, file, Q(0), 1L), 10);

	/* What was sent before an error */
	SYS(92, out, 4L, 4L);
	do {
		len = 0;
		r = SYS(337, file, out, Q(0), P(&len), 0L, 0L);
	} while (!trap_cf);
	check("full", r, 35);
	check("less than the file", len < 10, 1);

	check("no signal", sock_option(out, SOL, 0x1022, 1), 0);
	SYS(6, (long)fds[1]);
	len = 0;
	FAIL("closed", 32, 337, file, out, Q(0), P(&len), 0L, 0L);
	SYS(6, out);
	SYS(6, udp);
	SYS(6, tcp);
	SYS(6, file);
}

struct ifreq {
	char name[16];
	union { struct sockaddr addr; short flags; int value; };
};

static void test_interfaces(void)
{
	int name[6] = { 4, 17, 0, 0, 3, 0 }, links = 0, inet = 0, inet6 = 0, index = 0;
	struct { int len; void *buf; } __attribute__((packed)) conf;
	static u8 buf[8192] __attribute__((aligned(8)));
	long size = 0, full, fd = SYS(97, 2L, 2L, 0L);
	struct ifreq req = { .name = "lo" };

	OK("size of the list", 0, 202, P(name), 6L, 0L, P(&size), 0L, 0L);
	check("not empty", size > 112, 1);
	full = size;
	size = sizeof(buf);
	OK("list", 0, 202, P(name), 6L, P(buf), P(&size), 0L, 0L);
	check("same size", size, full);
	for (long i = 0; i < size;) {
		u8 *msg = buf + i, *sa;
		u16 msglen = *(u16 *)msg;

		check("version", msg[2], 5);
		if (msglen < 20 || i + msglen > size) {
			check("message length", msglen, 0);
			break;
		}
		i += msglen;
		if (msg[3] == 0xe) {
			sa = msg + 112;
			check("addresses of a link", *(int *)(msg + 4), 0x10);
			check("length of a link", msglen, 112 + sa[0]);
			check("family of a link", sa[1], 18);
			check("index of a link", *(u16 *)(sa + 2), *(u16 *)(msg + 12));
			links++;
			if (sa[5] != 2 || sa[8] != 'l' || sa[9] != 'o')
				continue;
			index = *(u16 *)(msg + 12);
			check("flags", *(int *)(msg + 8), 0x49);
			check("type", msg[16], 24);
			check("type of a link", sa[4], 24);
			check("mtu", *(u32 *)(msg + 24), 65536);
			continue;
		}
		check("type of a message", msg[3], 0xc);
		if (!index || *(u16 *)(msg + 12) != index)
			continue;
		sa = msg + 20;
		check("addresses", *(int *)(msg + 4) & 0x24, 0x24);
		check("same family", sa[1], sa[sa[0] + 1]);
		if (sa[1] == 2) {
			check("mask", *(u32 *)(sa + 4), 0xff);
			check("address", *(u32 *)(sa + 16 + 4), LOOPBACK);
			inet++;
		} else {
			check("IPv6 family", sa[1], 30);
			check("IPv6 mask", *(u32 *)(sa + 20), ~0U);
			check("IPv6 address", *(u32 *)(sa + 28 + 20), 0x01000000);
			inet6++;
		}
	}
	check("has links", links > 0, 1);
	check("IPv4 addresses of lo", inet, 1);
	check("IPv6 addresses of lo", inet6, 1);

	name[3] = 2;
	name[5] = index;
	size = sizeof(buf);
	OK("list, IPv4 and lo", 0, 202, P(name), 6L, P(buf), P(&size), 0L, 0L);
	check("size", size, 112 + 20 + 20 + 3 * 16);
	size = 100;
	FAIL("list, too small", 12, 202, P(name), 6L, P(buf), P(&size), 0L, 0L);

	OK("SIOCGIFFLAGS", 0, 54, fd, 0xc0206911L, P(&req));
	check("flags", req.flags, 0x49);
	OK("SIOCGIFMTU", 0, 54, fd, 0xc0206933L, P(&req));
	check("mtu", req.value, 65536);
	OK("SIOCGIFADDR", 0, 54, fd, 0xc0206921L, P(&req));
	check("length", req.addr.len, 16);
	check("family", req.addr.family, 2);
	check("address", req.addr.in.addr, LOOPBACK);
	OK("SIOCGIFNETMASK", 0, 54, fd, 0xc0206925L, P(&req));
	check("mask", req.addr.in.addr, 0xff);
	FAIL("SIOCGIFBRDADDR", 22, 54, fd, 0xc0206923L, P(&req));
	req.name[0] = 'x';
	FAIL("no such interface", 6, 54, fd, 0xc0206911L, P(&req));
	FAIL("not a socket", 25, 54, 1L, 0xc0206911L, P(&req));

	conf.len = sizeof(buf);
	conf.buf = buf;
	OK("SIOCGIFCONF", 0, 54, fd, 0xc0006924L | sizeof(conf) << 16, P(&conf));
	inet = 0;
	for (int i = 0; i < conf.len; i += 16 + buf[i + 16])
		if (buf[i] == 'l' && buf[i + 17] == 2)
			inet += *(u32 *)(buf + i + 20) == LOOPBACK;
	check("lo", inet, 1);
	conf.len = 40;
	OK("SIOCGIFCONF, cut", 0, 54, fd, 0xc0006924L | sizeof(conf) << 16, P(&conf));
	check("one entry", conf.len, 16 + buf[16]);
	SYS(6, fd);
}

/* With something else than 0 in the padding, as programs do not clear it */
static void test_itimer(void)
{
#ifdef __i386__
	struct { struct { int sec, usec; } interval, value; } timer = { { 5, 7 }, { 1000, 9 } }, old;
#else
	struct { struct { s64 sec; int usec, pad; } interval, value; } timer = {
		{ 5, 7, -1 }, { 1000, 9, 0x5555 } }, old;
#endif

	for (long which = 0; which < 3; which++) {
		OK("setitimer", 0, 83, which, P(&timer), 0L);
		OK("getitimer", 0, 86, which, P(&old));
		check("interval", old.interval.sec, 5);
		/* The timers of the processor count in ticks */
		check("interval, microseconds", old.interval.usec >= 7 &&
		      old.interval.usec <= 10000, 1);
		check("value", old.value.sec == 1000 || old.value.sec == 999, 1);
		check("microseconds", (u32)old.value.usec < 1000000, 1);
	}
	for (long which = 0; which < 3; which++) {
		timer.interval.sec = timer.value.sec = 0;
		timer.interval.usec = timer.value.usec = 0;
		OK("stop", 0, 83, which, P(&timer), P(&old));
		check("old interval", old.interval.sec, 5);
	}
	OK("getitimer", 0, 86, 0L, P(&old));
	check("stopped", old.value.sec | old.value.usec, 0);
	OK("no new value", 0, 83, 0L, 0L, P(&old));
	timer.value.usec = 1000000;
	FAIL("too many microseconds", 22, 83, 0L, P(&timer), 0L);
	timer.value.usec = -1;
	FAIL("negative microseconds", 22, 83, 0L, P(&timer), 0L);
	FAIL("unknown timer", 22, 83, 3L, P(&timer), 0L);
	FAIL("unknown timer, read", 22, 86, 3L, P(&old));
}

static void test_csops(void)
{
	u32 status = 9;

	OK("csops, status", 0, 169, 0L, 0L, P(&status), 4L);
	check("status", status, 0);
	FAIL("csops, no such process", 3, 169, 99999L, 0L, P(&status), 4L);
	FAIL("csops, hash", 22, 169, 0L, 5L, P(&status), 4L);
}

static void test_gethostuuid(void)
{
	long timeout[2] = { 30, 0 };
	u8 uuid[17] = {}, again[16] = {};
	int different = 0;

	uuid[16] = 0x55;
	OK("gethostuuid", 0, 142, P(uuid), P(timeout));
	check("version", uuid[6] >> 4, 8);
	check("variant", uuid[8] >> 6, 2);
	check("nothing after", uuid[16], 0x55);
	OK("gethostuuid, again", 0, 142, P(again), 0L);
	for (int i = 0; i < 16; i++)
		different |= uuid[i] ^ again[i];
	check("the same", different, 0);
	FAIL("gethostuuid, bad address", 14, 142, 0L, 0L);
}

static int exit_status(long pid)
{
	int status = -1;

	SYS(7, CARG(pid), P(&status), 0L, 0L);
	return status;
}

static void test_bsdinfo(long pid)
{
	static u32 info[35], brief[17];
#ifdef __i386__
	struct { int sec, usec; } now;
	const u32 wide = 0;
#else
	struct { s64 sec; int usec, pad; } now;
	const u32 wide = 0x10;
#endif
	long child, fds[2];

	info[34] = brief[16] = 0x55;
	OK("process", 136, 336, 2L, pid, 3L, Q(0), P(info), 136L);
	check("end", info[34], 0x55);
	check("64 bits, program", info[0] & 0x4013, 0x4000 | wide);
	check("state", info[1], 2);
	check("pid", info[3], pid);
	check("parent", info[4], SYS(39));
	check("user", info[5] | info[6] | info[7] | info[8] | info[9] | info[10], 0);
	check("name", same((char *)(info + 12), "renamed"), 1);
	check("long name", same((char *)(info + 16), "renamed"), 1);
	check("files", info[24] >= 3, 1);
	check("group", info[25], SYS(81));
	SYS(116, P(&now), 0L);
	check("start", info[30] <= now.sec && info[30] + 600 > now.sec, 1);
	check("microseconds", info[32] < 1000000 && !info[33], 1);
	OK("short", 64, 336, 2L, pid, 13L, Q(0), P(brief), 64L);
	check("end", brief[16], 0x55);
	check("pid", brief[0], pid);
	check("group", brief[2], info[25]);
	check("name", same((char *)(brief + 4), "renamed"), 1);
	check("64 bits", brief[8] & 0x10, wide);
	FAIL("too short", 12, 336, 2L, pid, 3L, Q(0), P(info), 135L);
	FAIL("bad address", 14, 336, 2L, pid, 3L, Q(0), 1L, 136L);

	/* Another user, then a zombie */
	fds[0] = SYS(42);
	fds[1] = trap_rval2;
	child = do_fork();
	if (!child) {
		long r;

		SYS(23, 1000L);
		r = SYS(336, 2L, pid, 3L, Q(0), P(info), 136L);
		if (!trap_cf || r != 1)
			do_exit(1);
		SYS(336, 2L, pid, 13L, Q(0), P(brief), 64L);
		do_exit(trap_cf ? 2 : 3);
	}
	SYS(6, fds[1]);
	/* The end of the pipe is closed when the child exits, just before it is a zombie */
	SYS(3, fds[0], P(info), 1L);
	msleep(50);
	FAIL("zombie", 3, 336, 2L, child, 3L, Q(0), P(info), 136L);
	OK("zombie, asked for", 136, 336, 2L, child, 3L, Q(1), P(info), 136L);
	check("state", info[1], 5);
	check("status", info[2], 3 << 8);
	check("exit status", exit_status(child), 3 << 8);
	SYS(6, fds[0]);
}

static void test_chmod_extended(void)
{
	const u32 none = -101;
	static u8 st[160] __attribute__((aligned(8)));
	struct { u32 magic; u8 ids[32]; u32 count, flags; } sec = { 0x012cc16d };
	long fd = SYS(5, P("/tmp/ce"), 0xa02L, 0600L);

	OK("fchmod_extended", 0, 283, fd, 7L, 8L, 04755L, -1L);
	OK("stat64", 0, 339, fd, P(st));
	check("mode", *(u16 *)(st + 4), 0104755);
	check("owner", *(u32 *)(st + 16), 7);
	check("group", *(u32 *)(st + 20), 8);
	OK("chmod_extended", 0, 282, P("/tmp/ce"), CARG(none), 9L, 0640L, 0L);
	OK("stat64", 0, 339, fd, P(st));
	check("mode", *(u16 *)(st + 4), 0100640);
	check("owner", *(u32 *)(st + 16), 7);
	check("group", *(u32 *)(st + 20), 9);
	OK("nothing", 0, 283, fd, CARG(none), CARG(none), -1L, 0L);
	OK("nothing, path", 0, 282, P("/tmp/ce"), CARG(none), CARG(none), -1L, 1L);
	FAIL("nothing, no file", 2, 282, P("/tmp/none"), CARG(none), CARG(none), -1L, 1L);
	OK("empty list", 0, 283, fd, CARG(none), CARG(none), 0600L, P(&sec));
	sec.count = 1;
	FAIL("list", 45, 283, fd, CARG(none), CARG(none), 0644L, P(&sec));
	sec.magic = 0;
	FAIL("bad list", 22, 283, fd, CARG(none), CARG(none), 0644L, P(&sec));
	OK("stat64", 0, 339, fd, P(st));
	check("mode, unchanged", *(u16 *)(st + 4), 0100600);
	SYS(6, fd);
	FAIL("closed", 9, 283, fd, CARG(none), CARG(none), -1L, 0L);
	SYS(10, P("/tmp/ce"));
}

static void test_identity(void)
{
	u32 message[2] = { 1, 0 };
	long pid = SYS(20), child;

	FAIL("not registered", 1, 293, 2L, P(message));
	child = do_fork();
	if (!child) {
		SYS(23, 1000L);
		do_exit(SYS(293, 0L, 60L) == 1 && trap_cf ? 0 : 1);
	}
	check("register, no permission", exit_status(child), 0);
	OK("register", 0, 293, 0L, 60L);
	OK("result", 0, 293, 1L, P(message));
	FAIL("result, bad address", 14, 293, 1L, 1L);

	/* Waits until there is a signal */
	set_handler(30, handler, 0, 0);
	child = do_fork();
	if (!child) {
		msleep(50);
		SYS(37, pid, 30L);
		do_exit(0);
	}
	FAIL("wait", 4, 293, 2L, P(message));
	check("exit status", exit_status(child), 0);
	SYS(46, 30L, P(&(struct { long fn, tramp; u32 mask; int flags; }){}), 0L);

	/* or until another thread gives up */
	thread_count = 0;
	worker_result = 1;
	SYS(360, 4L, P(message), 0x4000L, 0L, 0L);
	msleep(50);
	check("still waiting", worker_result, 1);
	OK("give up", 0, 293, 4L, 0L);
	check("thread ends", wait_for(&thread_count, 1), 1);
	check("worker", worker_result, -5);
	FAIL("given up", 1, 293, 2L, P(message));
	SYS(293, 0L, 60L);
	message[1] = 3;
	FAIL("fatal", 5, 293, 1L, P(message));
	FAIL("given up", 1, 293, 1L, P(message));
}

static void test_proc_info(void)
{
	static char path[4097];
	long pid = SYS(20);

	OK("path of the program", 0, 336, 2L, pid, 11L, Q(0), P(path), 1024L);
	check("absolute", path[0], '/');
	check("exists", SYS(33, P(path), 1L), 0);
	FAIL("small buffer", 12, 336, 2L, pid, 11L, Q(0), P(path), 1023L);
	FAIL("large buffer", 84, 336, 2L, pid, 11L, Q(0), P(path), 4097L);
	FAIL("bad address", 14, 336, 2L, pid, 11L, Q(0), 0L, 1024L);
	FAIL("the kernel", 3, 336, 2L, 0L, 11L, Q(0), P(path), 1024L);
	FAIL("no such process", 3, 336, 2L, 99999L, 11L, Q(0), P(path), 1024L);
	FAIL("something else", 22, 336, 2L, pid, 99L, Q(0), P(path), 1024L);

	/* The name of this thread, which has the one of the process here */
	OK("thread name", 0, 336, 5L, pid, 2L, Q(0), P("a name that is long"), 19L);
	SYS(336, 2L, pid, 13L, Q(0), P(path), 64L);
	check("name", same(path + 16, "a name that is "), 1);
	OK("thread name again", 0, 336, 5L, pid, 2L, Q(0), P("renamed"), 7L);
	FAIL("thread name, too long", 63, 336, 5L, pid, 2L, Q(0), P(path), 64L);
	FAIL("thread name, bad address", 14, 336, 5L, pid, 2L, Q(0), 1L, 7L);
	FAIL("thread name, other process", 22, 336, 5L, 1L, 2L, Q(0), P(path), 7L);

	test_bsdinfo(pid);
}

struct spawnattr {
	short flags;
	u32 sigdefault, sigmask;
	int pgroup, binprefs[4];
	void *ports;
	int pcontrol;
};

struct spawn_action {
	int type, fd, oflag;
	u16 mode;
	char path[1024];
};

struct spawn_desc {
	unsigned long attr_size;
	struct spawnattr *attr;
	unsigned long actions_size;
	void *actions;
	unsigned long ports_size;
	void *ports;
};

static void test_spawn(void)
{
	char *argv[] = { "/init", "spawned", 0 };
	static struct { int alloc, count; struct spawn_action action[4]; } actions;
	struct spawnattr attr = {};
	struct spawn_desc desc = { sizeof(attr), &attr };
	long file = SYS(5, P("/tmp/spawn"), 0xa02L, 0600L), pid;
	u32 child = 0;

	SYS(4, file, P("S"), 1L);
	/* Without anything, and the errors, after which there is no process */
	OK("posix_spawn", 0, 244, P(&child), P(argv[0]), 0L, P(argv), P(argv + 2));
	check("its status", exit_status(child), 1 << 8);
	FAIL("no such program", 2, 244, P(&child), P("/nope"), 0L, P(argv), P(argv + 2));
	FAIL("nothing to wait for", 10, 7, -1L, 0L, 0L, 0L);
	FAIL("bad descriptor", 14, 244, P(&child), P(argv[0]), 1L, P(argv), P(argv + 2));
	OK("no place for the process", 0, 244, 0L, P(argv[0]), 0L, P(argv), P(argv + 2));
	check("its status", exit_status(-1), 1 << 8);

	/* SIGINT is ignored, as it would be by a new program */
	set_handler(2, (void *)1, 0, 0);
	SYS(90, file, 21L);
	SYS(90, file, 22L);
	attr.flags = 2 | 8;
	attr.sigmask = 1U << 29;
	actions.count = 1;
	actions.action[0] = (struct spawn_action) { 0, 20, 0, 0, "/tmp/spawn" };
	desc.actions = &actions;
	desc.actions_size = 8 + 1040;
	OK("attributes", 0, 244, P(&child), P(argv[0]), P(&desc), P(argv), P(argv + 2));
	check("their status", exit_status(child), 127 << 8);
	FAIL("not open here", 9, 6, 20L);

	/* Close 21 by default, keep 22, and SIGINT is back */
	attr.flags = 4 | 0x4000;
	attr.sigdefault = 1U << 1;
	actions.count = 3;
	actions.action[1] = (struct spawn_action) { 3, 22 };
	actions.action[2] = (struct spawn_action) { 2, 22, 23 };
	desc.actions_size = 8 + 3 * 1040;
	OK("close by default", 0, 244, P(&child), P(argv[0]), P(&desc), P(argv), P(argv + 2));
	check("its status", exit_status(child), (1 | 16 | 64) << 8);
	check("still open here", SYS(92, 21L, 1L, 0L), 0);
	attr.flags = 0;
	actions.action[2] = (struct spawn_action) { 1, 21 };
	OK("close", 0, 244, P(&child), P(argv[0]), P(&desc), P(argv), P(argv + 2));
	check("its status", exit_status(child), (1 | 8 | 16 | 64) << 8);

	actions.action[2].fd = 99;
	FAIL("action that fails", 9, 244, P(&child), P(argv[0]), P(&desc), P(argv), P(argv + 2));
	actions.action[2].type = 7;
	FAIL("unknown action", 22, 244, P(&child), P(argv[0]), P(&desc), P(argv), P(argv + 2));
	actions.count = 4;
	FAIL("more than the size", 22, 244, P(&child), P(argv[0]), P(&desc), P(argv), P(argv + 2));
	FAIL("nothing to wait for", 10, 7, -1L, 0L, 0L, 0L);

	/* Instead of the current program */
	actions.count = 1;
	attr.flags = 0x40;
	pid = do_fork();
	if (!pid) {
		SYS(244, 0L, P("/nope"), P(&desc), P(argv), P(argv + 2));
		if (!trap_cf)
			do_exit(99);
		SYS(244, 0L, P(argv[0]), P(&desc), P(argv), P(argv + 2));
		do_exit(98);
	}
	check("replaced", exit_status(pid), (1 | 8 | 16 | 32 | 64) << 8);

	attr.flags = MACOS11 ? 0x480 : 0x80;
	OK("suspended", 0, 244, P(&child), P(argv[0]), P(&desc), P(argv), P(argv + 2));
	{
		int status = 0;

		OK("wait for the stop", child, 7, CARG(child), P(&status), 2L, 0L);
		check("stopped", status, 17 << 8 | 0x7f);
		check("its own session", SYS(310, CARG(child)) == child, MACOS11);
		SYS(37, CARG(child), 19L);
		check("its status", exit_status(child),
		      (1 | (MACOS11 ? 2 : 0) | 8 | 16 | 32 | 64) << 8);
	}

	set_handler(2, 0, 0, 0);
	SYS(10, P("/tmp/spawn"));
	SYS(6, 21L);
	SYS(6, 22L);
	SYS(6, file);
}

static void test_shm(void)
{
	long a, b;
	char buf[4] = {};

	SYS(267, P("com.apple/shared"));
	FAIL("shm_open, missing", 2, 266, P("com.apple/shared"), 2L, 0L);
	a = SYS(266, P("com.apple/shared"), 0xa02L, 0600L);
	check("shm_open", trap_cf, 0);
	check("closed by exec", SYS(92, a, 1L, 0L), 1);
	FAIL("shm_open, exists", 17, 266, P("com.apple/shared"), 0xa02L, 0600L);
	OK("ftruncate", 0, 201, a, Q(PAGE));
	b = SYS(266, P("com.apple/shared"), 2L, 0L);
	check("shm_open, again", trap_cf, 0);
	{
		char *one = (char *)SYS(197, 0L, (long)PAGE, 3L, 1L, a, Q(0));
		char *two;

		check("mmap", trap_cf, 0);
		two = (char *)SYS(197, 0L, (long)PAGE, 3L, 1L, b, Q(0));
		check("mmap, again", trap_cf, 0);
		one[5] = 'z';
		check("shared", two[5], 'z');
		SYS(73, P(one), (long)PAGE);
		SYS(73, P(two), (long)PAGE);
	}
	FAIL("shm_open, another name", 2, 266, P("/com.apple/shared"), 2L, 0L);
	FAIL("shm_open, long name", 63, 266, P("1234567890123456789012345678901"), 0x202L, 0600L);
	OK("shm_unlink", 0, 267, P("com.apple/shared"));
	FAIL("shm_unlink, missing", MACOS11 ? 2 : 22, 267, P("com.apple/shared"));
	FAIL("shm_open, removed", 2, 266, P("com.apple/shared"), 2L, 0L);
	OK("still there", 1, 153, b, P(buf), 1L, Q(5));
	check("contents", buf[0], 'z');
	SYS(6, a);
	SYS(6, b);
}

static int wait_child(int pid)
{
	int status = -1;

	SYS(7, CARG(pid), P(&status), 0L, 0L);
	return status;
}

/* Each of these waits for the other one */
static void sem_turns(long mine, long other)
{
	for (int i = 0; i < 200; i++) {
		SYS(271, mine);
		SYS(273, other);
	}
}

static void test_named_semaphores(void)
{
	long a, b, c;
	int pid;

	SYS(270, P("/a sem"));
	SYS(270, P("b/sem"));
	FAIL("sem_open, missing", 2, 268, P("/a sem"), 0L, 0L, 0L);
	FAIL("sem_open, bad value", 22, 268, P("/a sem"), 0x200L, 0600L, 32768L);
	a = SYS(268, P("/a sem"), 0xa00L, 0600L, 2L);
	check("sem_open", trap_cf, 0);
	check("not closed by exec", SYS(92, a, 1L, 0L), 0);
	FAIL("sem_open, exists", 17, 268, P("/a sem"), 0xa00L, 0600L, 2L);
	b = SYS(268, P("/a sem"), 0x200L, 0600L, 7L);
	check("sem_open, again", trap_cf, 0);
	FAIL("sem_open, long name", 63, 268, P("1234567890123456789012345678901"), 0x200L,
	     0600L, 0L);
	OK("sem_wait", 0, 271, a);
	OK("sem_wait_nocancel", 0, 420, b);
	FAIL("sem_trywait", 35, 272, a);
	OK("sem_post", 0, 273, b);
	OK("sem_trywait", 0, 272, a);
	FAIL("sem_post, no semaphore", 9, 273, 1L);
	FAIL("sem_wait, not open", 9, 271, 99L);
	FAIL("sem_close, no semaphore", 9, 269, 1L);

	c = SYS(268, P("b/sem"), 0x200L, 0600L, 0L);
	pid = do_fork();
	if (!pid) {
		sem_turns(a, c);
		do_exit(5);
	}
	SYS(273, a);
	sem_turns(c, a);
	check("two processes", wait_child(pid), 5 << 8);
	OK("the last one", 0, 272, a);

	pid = do_fork();
	if (!pid) {
		set_handler(30, handler, 0, 0);
		SYS(271, c);
		do_exit(trap_cf ? 4 : 0);
	}
	msleep(50);
	SYS(37, CARG(pid), 30L);
	check("interrupted", wait_child(pid), 4 << 8);
	pid = do_fork();
	if (!pid) {
		int bad = 0;

		SYS(23, 1000L);
		SYS(268, P("/a sem"), 0L, 0L, 0L);
		bad |= trap_cf ? 0 : 1;
		SYS(270, P("/a sem"));
		bad |= trap_cf ? 0 : 2;
		do_exit(bad);
	}
	check("another user", wait_child(pid), 0);

	OK("sem_unlink", 0, 270, P("/a sem"));
	FAIL("sem_unlink, missing", 2, 270, P("/a sem"));
	OK("sem_post, no name", 0, 273, a);
	OK("sem_close", 0, 269, a);
	FAIL("sem_post, closed", 9, 273, a);
	OK("sem_trywait, no name", 0, 272, b);
	SYS(6, b);
	SYS(6, c);
	OK("sem_unlink", 0, 270, P("b/sem"));
}

static void test_waitid(void)
{
	struct { int signo, error, code, pid; u32 uid; int status; long rest[20]; } info;
	int pid;

	pid = do_fork();
	if (!pid)
		do_exit(300 & 0xff);
	OK("waitid, leave it", 0, 173, 1L, CARG(pid), P(&info), 0x24L);
	check("signal", info.signo, 20);
	check("code", info.code, 1);
	check("pid", info.pid, pid);
	check("status", info.status, 44);
	OK("waitid", 0, 173, 0L, 0L, P(&info), 4L);
	check("pid", info.pid, pid);
	FAIL("waitid, no child", 10, 416, 0L, 0L, P(&info), 4L);

	pid = do_fork();
	if (!pid)
		for (;;)
			msleep(1000);
	OK("waitid, nothing yet", 0, 173, 1L, CARG(pid), P(&info), 5L);
	check("nothing", info.signo | info.pid, 0);
	SYS(37, CARG(pid), 17L);
	OK("waitid, stopped", 0, 173, 1L, CARG(pid), P(&info), 8L);
	check("code", info.code, 5);
	check("signal", info.status, 17);
	SYS(37, CARG(pid), 19L);
	OK("waitid, continued", 0, 173, 1L, CARG(pid), P(&info), 0x10L);
	check("code", info.code, 6);
	SYS(37, CARG(pid), 30L);
	OK("waitid, killed", 0, 173, 1L, CARG(pid), P(&info), 4L);
	check("code", info.code, 2);
	check("signal", info.status, 30);
	FAIL("waitid, no state", 22, 173, 0L, 0L, P(&info), 0L);
	FAIL("waitid, bad flag", 22, 173, 0L, 0L, P(&info), 0x44L);
	FAIL("waitid, bad type", 22, 173, 3L, 0L, P(&info), 4L);
}

static void test_mounts(void)
{
	static u8 list[8][2168];
	long count, small = 0;

	count = SYS(347, 0L, 0L, 2L);
	check("getfsstat64 carry", trap_cf, 0);
	check("root, proc and tmp", count >= 3, 1);
	OK("getfsstat64", count, 347, P(list), CARG(sizeof(list)), 2L);
	check("root", same((char *)list[0] + 88, "/"), 1);
	for (int i = 0; i < count; i++)
		small += same((char *)list[i] + 88, "/tmp") && same((char *)list[i] + 72, "tmpfs");
	check("/tmp", small, 1);
	small = 0;
	for (int i = 0; i < count; i++)
		small += same((char *)list[i] + 88, "/bound");
	check("second mount of a file system", small, 0);
	OK("getfsstat64, cut", 1, 347, P(list), 2168L + 100, 2L);
	FAIL("getfsstat64, bad address", 14, 347, 1L, 2168L, 2L);
	OK("getfsstat", count, 18, P(list), CARG(sizeof(list)), 2L);
	check("root", same((char *)list + (sizeof(long) == 4 ? 75 : 119), "/"), 1);
}

/* What -[NSFileManager replaceItemAtURL:] calls */
static void test_access_extended(void)
{
	struct {
		struct { u32 name, flags, pad[2]; } entries[6];
		char names[64];
	} ask = { {
		{ 96, 0 }, { 0, 4 }, { 0, 1 << 9 | 1 << 12 }, { 96 + 16, 0 }, { 96 + 32, 1 << 12 },
		{ 0, 1 << 10 },
	}, "/tmp/acc" };
	int results[6], i, pid;

	for (i = 0; i < 9; i++) {
		ask.names[16 + i] = "/nothing"[i];
		ask.names[32 + i] = ask.names[i];
	}
	i = SYS(5, P("/tmp/acc"), 0x201L, 0600L);
	SYS(6, CARG(i));
	OK("access_extended", 0, 284, P(&ask), CARG(sizeof(ask)), P(results), 0L);
	for (i = 0; i < 6; i++)
		check("access_extended, root", results[i], i == 3 ? 2 : 0);
	pid = do_fork();
	if (!pid) {
		SYS(23, 10L);
		SYS(284, P(&ask), CARG(sizeof(ask)), P(results), 0L);
		if (trap_cf)
			SYS(1, 1L);
		/* It can be seen, but not read, nor deleted from a directory of root */
		SYS(1, !results[0] && results[1] == 13 && results[2] == 13 &&
		    results[3] == 2 && results[4] && results[5] == 13 ? 0L : 2L);
	}
	i = -1;
	SYS(7, CARG(pid), P(&i), 0L, 0L);
	check("access_extended, other user", i, 0);
	FAIL("access_extended, too large", 12, 284, P(&ask), 16385L, P(results), 0L);
	FAIL("access_extended, too small", 22, 284, P(&ask), 17L, P(results), 0L);
	FAIL("access_extended, bad result", 14, 284, P(&ask), CARG(sizeof(ask)), 1L, 0L);
	FAIL("access_extended, bad entries", 14, 284, 1L, CARG(sizeof(ask)), P(results), 0L);
	ask.entries[1].name = 16;
	FAIL("access_extended, name in an entry", 22, 284, P(&ask), CARG(sizeof(ask)),
	     P(results), 0L);
	ask.entries[1].name = 0;
	ask.entries[0].name = 0;
	FAIL("access_extended, no first name", 22, 284, P(&ask), CARG(sizeof(ask)), P(results), 0L);
	SYS(10, P("/tmp/acc"));
}

struct attrlist {
	u16 count, reserved;
	u32 common, volume, directory, file, fork;
};

static u32 attrs[600];

/* Returns the error */
static long get_attrs(const char *path, struct attrlist list, long options)
{
	long r;

	for (int i = 0; i < 600; i++)
		attrs[i] = 0xeeeeeeee;
	list.count = 5;
	r = SYS(220, P(path), P(&list), P(attrs), CARG(sizeof(attrs)), options);
	return trap_cf ? r : 0;
}

/* What a reference in the attributes points to */
static char *attr_string(int i)
{
	return (char *)(attrs + i) + (int)attrs[i];
}

/* Some of what lstat64() says */
static void stat_of(const char *path, long *access, long *modified, u32 *mode, u32 *uid)
{
	static union { u8 b[160]; long l[20]; u16 h[80]; u32 w[40]; } st;

	SYS(340, P(path), P(&st));
	*mode = st.h[2];
	*uid = st.w[4];
	/* After the device, mode, links, inode, owner, group and device */
	*access = *(long *)(st.b + (sizeof(long) == 4 ? 28 : 32));
	*modified = *(long *)(st.b + (sizeof(long) == 4 ? 36 : 48));
}

static void test_set_attributes(void)
{
	const int t = 2 * sizeof(long);
	struct attrlist list = { .count = 5 };
	struct { long sec, nsec; } times[4] = { { 1000, 5 }, { 2000, 6 }, { 3000, 7 }, { 4000, 8 } };
	struct { u32 uid, gid, mode, flags; } ids = { 7, 8, 04640, 0 };
	const char *path = "/tmp/setattr";
	long fd, access, modified;
	u32 mode, uid;
	int pid;

	fd = SYS(5, P(path), 0x202L, 0600L);
	SYS(57, P("setattr"), P("/tmp/setlink"));

	/* Creation, modification, change, access */
	list.common = 0x1e00;
	OK("setattrlist, times", 0, 221, P(path), P(&list), P(times), CARG(4 * t), 0L);
	stat_of(path, &access, &modified, &mode, &uid);
	check("access", access, 4000);
	check("modified", modified, 2000);
	list.common = 0x400;
	OK("setattrlist, one time", 0, 221, P(path), P(&list), P(times), CARG(t), 0L);
	stat_of(path, &access, &modified, &mode, &uid);
	check("access stays", access, 4000);
	check("modified", modified, 1000);
	OK("setattrlist, link", 0, 221, P("/tmp/setlink"), P(&list), P(times + 2), CARG(t), 1L);
	stat_of("/tmp/setlink", &access, &modified, &mode, &uid);
	check("modified link", modified, 3000);
	stat_of(path, &access, &modified, &mode, &uid);
	check("not its file", modified, 1000);
	times[0].nsec = 1000000000;
	FAIL("setattrlist, bad time", 22, 221, P(path), P(&list), P(times), CARG(t), 0L);
	FAIL("setattrlist, short", 22, 221, P(path), P(&list), P(times + 1), CARG(t - 1), 0L);
	FAIL("setattrlist, no file", 2, 221, P("/nope"), P(&list), P(times + 1), CARG(t), 0L);
	FAIL("setattrlist, bad address", 14, 221, P(path), P(&list), 1L, CARG(t), 0L);

	/* Owner, group, mode and flags */
	list.common = 0x78000;
	OK("fsetattrlist", 0, 229, fd, P(&list), P(&ids), 16L, 0L);
	stat_of(path, &access, &modified, &mode, &uid);
	check("mode", mode, 0104640);
	check("owner", uid, 7);
	list.common = 0x20000;
	ids.uid = 0604;
	OK("setattrlist, mode", 0, 221, P(path), P(&list), P(&ids), 4L, 1L);
	stat_of(path, &access, &modified, &mode, &uid);
	check("mode", mode, 0100604);

	list.common = 0x40000;
	ids.uid = 2;
	FAIL("setattrlist, flags", 45, 221, P(path), P(&list), P(&ids), 4L, 0L);
	list.common = 0x800000;
	FAIL("setattrlist, not here", 45, 221, P(path), P(&list), P(&ids), 16L, 0L);
	list.common = 1;
	FAIL("setattrlist, not to change", 22, 221, P(path), P(&list), P(&ids), 16L, 0L);
	list.common = 0;
	OK("setattrlist, nothing", 0, 221, P(path), P(&list), 0L, 0L, 0L);
#ifdef __aarch64__
	list.common = 0x400;
	OK("setattrlistat", 0, 524, -2L, P(path), P(&list), P(times + 3), CARG(t), 0L);
	stat_of(path, &access, &modified, &mode, &uid);
	check("modified", modified, 4000);
#endif

	OK("chflags, none", 0, 34, P(path), 0L);
	FAIL("chflags", 45, 34, P(path), 2L);
	OK("fchflags, none", 0, 35, fd, 0L);
	FAIL("fchflags, not open", 9, 35, 99L, 0L);
	pid = do_fork();
	if (!pid) {
		int bad;

		SYS(23, 1000L);
		SYS(34, P(path), 0L);
		bad = trap_cf ? 0 : 1;
		list.common = 0x400;
		SYS(221, P(path), P(&list), P(times + 3), CARG(t), 0L);
		bad |= trap_cf ? 0 : 2;
		do_exit(bad);
	}
	check("another user", wait_child(pid), 0);
	SYS(6, fd);
	SYS(10, P(path));
	SYS(10, P("/tmp/setlink"));

	OK("mknod, fifo", 0, 14, P("/tmp/fifo"), 0010600L, 0L);
	stat_of("/tmp/fifo", &access, &modified, &mode, &uid);
	check("mode", mode, 0010600);
	SYS(10, P("/tmp/fifo"));
	FAIL("mknod, device", 1, 14, P("/tmp/dev"), 0020600L, 0L);
}

/* Pipes and sockets have no link, as they have no name */
static void test_links(void)
{
	static union { u8 b[160]; u16 h[80]; } st;
	int fds[2];
	long fd;

	fds[0] = SYS(42);
	fds[1] = trap_rval2;
	for (int i = 0; i < 2; i++) {
		st.h[3] = 9;
		OK("fstat64, pipe", 0, 339, CARG(fds[i]), P(&st));
		check("type", st.h[2] & 0170000, 0010000);
		check("links", st.h[3], 0);
		SYS(6, CARG(fds[i]));
	}
	OK("socketpair", 0, 135, 1L, 1L, 0L, P(fds));
	OK("fstat64, socket", 0, 339, CARG(fds[0]), P(&st));
	check("links", st.h[3], 0);
	SYS(6, CARG(fds[0]));
	SYS(6, CARG(fds[1]));

	SYS(14, P("/tmp/fifo"), 0010600L, 0L);
	fd = SYS(5, P("/tmp/fifo"), 2L, 0L);
	OK("fstat64, fifo", 0, 339, fd, P(&st));
	check("links", st.h[3], 1);
	SYS(6, fd);
	SYS(10, P("/tmp/fifo"));
	FAIL("fstat64, not open", 9, 339, fd, P(&st));
}

static void test_set_time(void)
{
#ifdef __i386__
	struct { int sec, usec; } then, now, bad = { -1, 0 };
#else
	struct { s64 sec; int usec, pad; } then, now, bad = { -1, 0, 0 };
#endif
	int zone[2] = {};
	int pid;

	SYS(116, P(&then), 0L, 0L);
	then.sec += 3600;
	OK("settimeofday", 0, 122, P(&then), 0L);
	SYS(116, P(&now), 0L, 0L);
	then.sec -= 3600;
	OK("settimeofday, back", 0, 122, P(&then), P(zone));
	check("an hour later", now.sec - then.sec >= 3600 && now.sec - then.sec < 3610, 1);
	SYS(116, P(&now), 0L, 0L);
	check("as before", now.sec - then.sec >= 0 && now.sec - then.sec < 10, 1);

	OK("settimeofday, nothing", 0, 122, 0L, 0L);
	FAIL("settimeofday, before 1970", 1, 122, P(&bad), 0L);
	FAIL("settimeofday, bad address", 14, 122, 1L, 0L);
	FAIL("settimeofday, bad zone", 14, 122, P(&then), 1L);
	pid = do_fork();
	if (!pid) {
		SYS(23, 1000L);
		SYS(122, P(&then), 0L);
		do_exit(trap_cf ? 0 : 1);
	}
	check("settimeofday, another user", wait_child(pid), 0);
}

/* A little of a large area must not take a huge page, which can have 32M */
static void test_small_pages(void)
{
#if MACOS11
	const long huge = 32L << 20;
	long area = SYS(197, 0L, 2 * huge, 3L, 0x1002L, -1L, Q(0));
	long start = (area + huge - 1) & -huge;
	u8 there[2] = { 9, 9 };
	int pid;

	check("mmap", trap_cf, 0);
	*(volatile char *)start = 1;
	OK("mincore", 0, 78, start, 2L * PAGE, P(there));
	check("touched", there[0] & 1, 1);
	check("not touched", there[1] & 1, 0);
	SYS(73, area, 2 * huge);

	/* This is for a child as well */
	pid = do_fork();
	if (!pid) {
		area = SYS(197, 0L, 2 * huge, 3L, 0x1002L, -1L, Q(0));
		start = (area + huge - 1) & -huge;
		*(volatile char *)start = 1;
		SYS(78, start, 2L * PAGE, P(there));
		do_exit((there[0] & 1) == 1 && !(there[1] & 1) ? 0 : 1);
	}
	check("in a child", wait_child(pid), 0);
#endif
}

static void test_pathconf(void)
{
	int ends[2];
	long fd;

	OK("pathconf, name", 255, 191, P("/tmp"), 4L);
	OK("pathconf, path", 1024, 191, P("/tmp"), 5L);
	OK("pathconf, case", 1, 191, P("/tmp"), 11L);
	OK("pathconf, size", 64, 191, P("/tmp"), 18L);
	FAIL("pathconf, terminal", 22, 191, P("/tmp"), 2L);
	FAIL("pathconf, unknown", 22, 191, P("/tmp"), 99L);
	FAIL("pathconf, no file", 2, 191, P("/nope"), 4L);
	fd = SYS(5, P("/dev/ptmx"), 2L, 0L);
	OK("fpathconf, terminal", 255, 192, fd, 9L);
	SYS(6, fd);
	ends[0] = SYS(42);
	ends[1] = trap_rval2;
	OK("fpathconf, pipe", 512, 192, CARG(ends[0]), 6L);
	FAIL("fpathconf, not for a pipe", 22, 192, CARG(ends[0]), 4L);
	SYS(6, CARG(ends[0]));
	SYS(6, CARG(ends[1]));
	FAIL("fpathconf, not open", 9, 192, 99L, 4L);
}

static void test_sigwait(void)
{
	u32 set = 1U << 29 | 1U << 30, mask, old;
	int sig = 0, parent = SYS(20), pid;

	mask = 1U << 29;
	SYS(48, 1L, P(&mask), P(&old));
	SYS(37, CARG(parent), 30L);
	OK("sigwait, blocked and pending", 0, 330, P(&set), P(&sig));
	check("signal", sig, 30);
	SYS(48, 3L, P(&old), 0L);

	/* Not blocked: it would end the process. The other one comes after. */
	set_handler(16, handler, 0, 0);
	pid = do_fork();
	if (!pid) {
		int before = sig_count, ok;

		SYS(330, P(&set), P(&sig));
		ok = !trap_cf && sig == 31;
		do_exit((ok ? 1 : 0) | (sig_count == before + 1 ? 2 : 0));
	}
	msleep(50);
	SYS(37, CARG(pid), 16L);
	SYS(37, CARG(pid), 17L);
	msleep(20);
	SYS(37, CARG(pid), 19L);
	msleep(20);
	SYS(37, CARG(pid), 31L);
	check("sigwait, not blocked", wait_child(pid), 3 << 8);
	set_handler(16, 0, 0, 0);
	set = 0;
	FAIL("sigwait, nothing", 22, 422, P(&set), P(&sig));
	FAIL("sigwait, no set", 22, 330, 0L, P(&sig));
	FAIL("sigwait, bad address", 14, 330, 1L, P(&sig));
}

static void test_attributes(void)
{
	const int t = sizeof(long) == 4 ? 2 : 4;	/* size of a time */
	static u8 st[160] __attribute__((aligned(8)));
	struct attrlist list = { .common = 0x1 };
	u32 ino;
	long fd;

	SYS(136, P("/tmp/at"), 0755L);
	fd = SYS(5, P("/tmp/at/file"), 0xa02L, 0640L);
	SYS(4, fd, P("12345"), 5L);
	SYS(57, P("file"), P("/tmp/at/link"));
	OK("stat64", 0, 338, P("/tmp/at/file"), P(st));
	ino = *(u32 *)(st + 8);

	/* What the fonts of Mac OS X 10.7 ask about /System */
	check("directory", get_attrs("/tmp/at", (struct attrlist){
	      .common = 0x6040a, .directory = 0x4 }, 0), 0);
	check("size", attrs[0], (6 + t) * 4);
	check("device", attrs[1], *(u32 *)st);
	check("type", attrs[2], 2);
	check("mode", attrs[3 + t], 040755);
	check("flags", attrs[4 + t], 0);
	check("not a mount point", attrs[5 + t], 0);
	check("end", attrs[6 + t], 0xeeeeeeee);
	check("flags only", get_attrs("/tmp/at", (struct attrlist){ .common = 0x40000 }, 0), 0);
	check("size", attrs[0], 8);
	check("mount point", get_attrs("/tmp", (struct attrlist){ .directory = 4 }, 0), 0);
	check("it is one", attrs[1], 1);

	/* realpath(): name, device, type, number */
	check("link", get_attrs("/tmp/at/link", (struct attrlist){ .common = 0x2b }, 1), 0);
	check("size", attrs[0], 28 + 8);
	check("name", same(attr_string(1), "link"), 1);
	check("name length", attrs[2], 5);
	check("type", attrs[4], 5);
	check("followed", get_attrs("/tmp/at/link", (struct attrlist){ .common = 0x2b }, 0), 0);
	check("name", same(attr_string(1), "file"), 1);
	check("type", attrs[4], 1);
	check("number", attrs[5], ino);

	check("sizes", get_attrs("/tmp/at/file", (struct attrlist){
	      .common = 0x0e200000, .directory = 1, .file = 0x3203 }, 0), 0);
	check("access", attrs[1], 6);
	check("number", attrs[2], ino);
	check("path", same(attr_string(6), "/tmp/at/file"), 1);
	check("links", attrs[8], 1);
	check("size", attrs[9], 5);
	check("data", attrs[11], 5);
	check("resource fork", attrs[13] | attrs[14] | attrs[15] | attrs[16], 0);
	check("parent", get_attrs("/tmp/at", (struct attrlist){ .common = 0x20 }, 0), 0);
	ino = attrs[1];
	check("parent", get_attrs("/tmp/at/file", (struct attrlist){ .common = 0x80 }, 0), 0);
	check("same", attrs[1], ino);

	/* Missing: a failure, nothing, or zeroes */
	check("added time", get_attrs("/tmp/at", (struct attrlist){ .common = 0x10000008 }, 0), 22);
	check("told", get_attrs("/tmp/at", (struct attrlist){ .common = 0x90000008 }, 0), 0);
	check("size", attrs[0], 28);
	check("those", attrs[1], 0x80000008);
	check("type", attrs[6], 2);
	check("zeroes", get_attrs("/tmp/at", (struct attrlist){ .common = 0x90000008 }, 8), 0);
	check("size", attrs[0], (7 + t) * 4);
	check("those", attrs[1], 0x80000008);
	check("time", attrs[7], 0);
	check("zeroes, not told", get_attrs("/tmp/at", (struct attrlist){ .common = 8 }, 8), 22);
	check("unknown", get_attrs("/tmp/at", (struct attrlist){ .common = 0x00080000 }, 0), 22);
	check("both", get_attrs("/tmp", (struct attrlist){ .volume = 4, .file = 1 }, 0), 22);
	check("no file", get_attrs("/tmp/none", (struct attrlist){ .common = 8 }, 0), 2);

	/* Volumes */
	check("not a volume", get_attrs("/tmp/at", (struct attrlist){ .volume = 4 }, 0), 22);
	check("volume", get_attrs("/tmp", (struct attrlist){
	      .common = 0x9, .volume = 0x2302c }, 0), 0);
	check("name", same(attr_string(1), "tmp"), 1);
	check("type", attrs[3], 0);
	check("blocks", attrs[4] % PAGE == 0 && (attrs[4] || attrs[5]), 1);
	check("free", attrs[6] % PAGE, 0);
	check("block size", attrs[8], PAGE);
	check("mount point", same(attr_string(10), "/tmp"), 1);
	check("name", same(attr_string(12), "tmp"), 1);
	check("formats", attrs[14], 0x306);
	check("getattrlist", attrs[15] & 2, 2);
	check("known", attrs[18] & ~attrs[14], 0x4001);
	check("root", get_attrs("/", (struct attrlist){ .common = 0x81, .volume = 0x80000000 }, 0), 0);
	check("name", same(attr_string(1), "/"), 1);
	check("what is valid", get_attrs("/tmp", (struct attrlist){ .volume = 0x40000000 }, 0), 0);
	check("size", attrs[0], 44);
	check("all of them", get_attrs("/tmp", (struct attrlist){
	      .common = attrs[1] & ~0x0e000000, .volume = attrs[2] }, 0), 0);
	check("count of files", get_attrs("/tmp", (struct attrlist){ .volume = 0x200 }, 0), 22);

	/* A buffer that is too small */
	list.count = 5;
	attrs[2] = 0;
	OK("cut", 0, 220, P("/tmp/at/file"), P(&list), P(attrs), 8L, 0L);
	check("size", attrs[0], 8);
	check("not written", attrs[2], 0);
	OK("cut, told", 0, 220, P("/tmp/at/file"), P(&list), P(attrs), 8L, 4L);
	check("whole size", attrs[0], 20);
	OK("fgetattrlist", 0, 228, fd, P(&list), P(attrs), 64L, 0L);
	check("name", same(attr_string(1), "file"), 1);
	FAIL("bad address", 14, 220, P("/tmp"), P(&list), 1L, 64L, 0L);
	FAIL("bad list", 14, 220, P("/tmp"), 1L, P(attrs), 64L, 0L);
	list.count = 4;
	FAIL("bad count", 22, 220, P("/tmp"), P(&list), P(attrs), 64L, 0L);
	list.count = 5;
	SYS(10, P("/tmp/at/file"));
	FAIL("no more name", 2, 228, fd, P(&list), P(attrs), 64L, 0L);
	SYS(6, fd);
	FAIL("fgetattrlist, closed", 9, 228, fd, P(&list), P(attrs), 64L, 0L);
	fd = SYS(42);
	SYS(6, CARG(trap_rval2));
	FAIL("fgetattrlist, pipe", 22, 228, fd, P(&list), P(attrs), 64L, 0L);
	SYS(6, fd);
	SYS(10, P("/tmp/at/link"));
	OK("rmdir", 0, 137, P("/tmp/at"));
}

static void test_mac(void)
{
	u64 answer = 5, words[4] = { (unsigned long)&answer, SYS(20) };

	OK("sandbox", 0, 381, P("Sandbox"), 0L, P("(version 1)"));
	FAIL("sandbox, no profile", 14, 381, P("Sandbox"), 0L, 0L);
	FAIL("sandbox, another call", 78, 381, P("Sandbox"), 3L, P(""));

	OK("sandbox_check", 0, 381, P("Sandbox"), 2L, P(words));
	check("allowed", answer, 0);
	answer = 5;
	words[1] = 99999;
	FAIL("sandbox_check, no such process", 3, 381, P("Sandbox"), 2L, P(words));
	words[1] |= 1ULL << 32;
	FAIL("sandbox_check, bad process", 22, 381, P("Sandbox"), 2L, P(words));
	check("no answer", answer, 5);
	words[0] = 1;
	words[1] = SYS(20);
	FAIL("sandbox_check, bad address", 14, 381, P("Sandbox"), 2L, P(words));
	FAIL("sandbox_check, bad words", 14, 381, P("Sandbox"), 2L, 1L);
	FAIL("another policy", 78, 381, P("Quarantine"), 0L, P(""));
	FAIL("bad address", 14, 381, 1L, 0L, 0L);
}

static void test_initgroups(void)
{
	static u32 many[17];
	u32 groups[16] = { 97, 12 }, got_groups[16] = {};
	int pid = do_fork();

	if (pid) {
		check("groups of a child", exit_status(pid), 0);
		return;
	}
	pid = failures;
	OK("initgroups", 0, 243, 2L, P(groups), 0x61L);
	OK("getgroups", 2, 79, 16L, P(got_groups));
	check("both", (got_groups[0] == 97 && got_groups[1] == 12) ||
	      (got_groups[0] == 12 && got_groups[1] == 97), 1);
	FAIL("initgroups, too many", 22, 243, 17L, P(many), 0x61L);
	FAIL("initgroups, bad address", 14, 243, 2L, 1L, 0x61L);
	SYS(23, 1000L);
	FAIL("initgroups, no permission", 1, 243, 2L, P(groups), 0x61L);
	do_exit(failures != pid);
}

/* openpty(), login_tty() and forkpty() of Libc */
static void test_pty(void)
{
	static unsigned long tio[18];
	unsigned short win[4] = { 30, 100 }, got[4] = {};
	struct { void *base; unsigned long len; } iov;
	char name[128], buf[16] = {};
	long master, slave, r;
	int pid, group = 0, len = 0;

	master = SYS(5, P("/dev/ptmx"), 0x20002L, 0L);
	check("open /dev/ptmx", trap_cf, 0);
	OK("TIOCPTYGRANT", 0, 54, master, 0x20007454L);
	OK("TIOCPTYGNAME", 0, 54, master, 0x40807453L, P(name));
	name[9] = 0;
	check("name", same(name, "/dev/pts/"), 1);
	FAIL("TIOCPTYGNAME, bad address", 14, 54, master, 0x40807453L, 1L);
	OK("TIOCPTYGNAME", 0, 54, master, 0x40807453L, P(name));
	SYS(5, P(name), 0x20002L, 0L);
	check("open the slave, locked", trap_cf, 1);
	OK("TIOCPTYUNLK", 0, 54, master, 0x20007452L);
	slave = SYS(5, P(name), 0x20002L, 0L);
	check("open the slave", trap_cf, 0);
	FAIL("TIOCPTYGRANT, slave", 25, 54, slave, 0x20007454L);
	FAIL("TIOCPTYUNLK, slave", 25, 54, slave, 0x20007452L);
	FAIL("TIOCPTYGNAME, slave", 25, 54, slave, 0x40807453L, P(name));
	FAIL("TIOCPTYGRANT, bad file", 9, 54, 99L, 0x20007454L);

	OK("TIOCGETA", 0, 54, slave, (long)TIOCGETA, P(tio));
	tio[3] &= ~8UL;	/* ECHO */
	OK("TIOCSETAF", 0, 54, slave, (long)(u32)(TIOCSETAW + 1), P(tio));
	OK("TIOCGETA, master", 0, 54, master, (long)TIOCGETA, P(tio));
	check("no echo", tio[3] & 8, 0);
	OK("TIOCSWINSZ", 0, 54, slave, (long)(u32)0x80087467, P(win));
	OK("TIOCGWINSZ, master", 0, 54, master, 0x40087468L, P(got));
	check("columns", got[1], 100);

	pid = do_fork();
	if (!pid) {
		int before = failures;
		long tty;

		SYS(6, master);
		FAIL("TIOCSCTTY, not a leader", 1, 54, slave, 0x20007461L);
		pid = SYS(147);
		OK("TIOCSCTTY", 0, 54, slave, 0x20007461L);
		OK("TIOCGPGRP", 0, 54, slave, 0x40047477L, P(&group));
		check("group", group, pid);
		tty = SYS(5, P("/dev/tty"), 2L, 0L);
		check("open /dev/tty", trap_cf, 0);
		FAIL("TIOCNOTTY, leader", 22, 54, tty, 0x20007471L);
		pid = do_fork();
		if (!pid) {
			OK("TIOCNOTTY", 0, 54, tty, 0x20007471L);
			FAIL("open /dev/tty, none", 6, 5, P("/dev/tty"), 2L, 0L);
			do_exit(failures != before);
		}
		check("the child of a leader", exit_status(pid), 0);
		OK("read", 3, 3, slave, P(buf), 16L);
		check("line", buf[0] == 'a' && buf[1] == 'b' && buf[2] == '\n', 1);
		OK("write", 3, 4, slave, P("hi\n"), 3L);
		do_exit(failures != before);
	}
	SYS(6, slave);
	OK("write to the master", 3, 4, master, P("ab\n"), 3L);
	/* The end of the line can come later */
	while (len < 4) {
		r = SYS(3, master, P(buf + len), 16L - len);
		if (trap_cf || r <= 0)
			break;
		len += r;
	}
	check("read the master", len, 4);
	check("output", buf[0] == 'h' && buf[1] == 'i' && buf[2] == '\r' && buf[3] == '\n', 1);
	check("the session", exit_status(pid), 0);
	OK("read the master, slave closed", 0, 3, master, P(buf), 16L);
	OK("again", 0, 396, master, P(buf), 16L);
	iov.base = buf;
	iov.len = sizeof(buf);
	OK("readv the master", 0, 120, master, P(&iov), 1L);
	SYS(6, master);
}

static int io_policy(int scope)
{
	int param[3] = { scope, 0, -1 };

	return SYS(322, 1L, P(param)) || trap_cf ? -1 : param[2];
}

static void set_io_policy(int scope, int policy)
{
	int param[3] = { scope, 0, policy };

	OK("iopolicysys, set", 0, 322, 2L, P(param));
	check("iopolicysys, get", io_policy(scope), policy);
}

static void test_io_policy(void)
{
	int param[3] = { 0, 0, 3 };
	int pid;

	check("process, at first", io_policy(0), 1);
	check("thread, at first", io_policy(1), 1);
	for (int i = 0; i < 4; i++) {
		set_io_policy(0, i);
		set_io_policy(1, 3 - i);
		check("process, still", io_policy(0), i);
	}
	set_io_policy(1, 2);

	pid = do_fork();
	if (!pid)
		do_exit(io_policy(0) << 4 | io_policy(1));
	check("a child has that of the process", exit_status(pid), 0x31 << 8);

	FAIL("iopolicysys, command", 22, 322, 0L, P(param));
	FAIL("iopolicysys, bad address", 14, 322, 1L, 1L);
	param[2] = 4;
	FAIL("iopolicysys, policy", 22, 322, 2L, P(param));
	param[2] = -1;
	FAIL("iopolicysys, policy", 22, 322, 2L, P(param));
	param[0] = 2;
	FAIL("iopolicysys, scope", 22, 322, 1L, P(param));
	param[0] = 0;
	param[1] = 1;
	FAIL("iopolicysys, type", 22, 322, 1L, P(param));
	set_io_policy(0, 1);
	set_io_policy(1, 1);
}

static void test_xattrs(void)
{
	static char big[65537];
	const long file = P("/tmp/x"), text = P("com.apple.TextEncoding");
	const long info = P("com.apple.FinderInfo"), fork = P("com.apple.ResourceFork");
	char name[130], buf[64] = {};
	int fds[2];
	long fd = SYS(5, file, 0x602L, 0600L);

	OK("listxattr, none", 0, 240, file, 0L, 0L, 1L);
	OK("setxattr", 0, 236, file, text, P("utf-8"), 5L, 0L, 0L);
	OK("getxattr, size", 5, 234, file, text, 0L, 0L, 0L, 0L);
	OK("getxattr, size -1", 5, 234, file, text, P(buf), -1L, 0L, 0L);
	OK("getxattr", 5, 234, file, text, P(buf), 64L, 0L, 0L);
	check("value", same(buf, "utf-8"), 1);
	OK("fgetxattr", 5, 235, fd, text, P(buf), 5L, 0L, 0L);
	FAIL("getxattr, too small", 34, 234, file, text, P(buf), 4L, 0L, 0L);
	FAIL("getxattr, position", 22, 234, file, text, P(buf), 64L, 1L, 0L);
	FAIL("getxattr, bad address", 14, 234, file, text, 1L, 64L, 0L, 0L);
	FAIL("getxattr, not there", 93, 234, file, P("other"), P(buf), 64L, 0L, 0L);
	FAIL("getxattr, no file", 2, 234, P("/tmp/none"), text, P(buf), 64L, 0L, 0L);
	FAIL("getxattr, options", 22, 234, file, text, P(buf), 64L, 0L, 8L);
	FAIL("getxattr, no name", 22, 234, file, P(""), P(buf), 64L, 0L, 0L);
	FAIL("getxattr, system name", 1, 234, file, P("com.apple.system.Security"),
	     P(buf), 64L, 0L, 0L);

	FAIL("setxattr, create", 17, 236, file, text, P("a"), 1L, 0L, 2L);
	FAIL("setxattr, replace", 93, 236, file, P("other"), P("a"), 1L, 0L, 4L);
	FAIL("setxattr, both", 22, 236, file, text, P("a"), 1L, 0L, 6L);
	FAIL("setxattr, no value", 22, 236, file, text, 0L, 1L, 0L, 0L);
	FAIL("setxattr, too big", 7, 236, file, text, P(big), 65537L, 0L, 0L);
	OK("fsetxattr, empty", 0, 237, fd, P("empty"), 0L, 0L, 0L, 0L);
	OK("fgetxattr, empty", 0, 235, fd, P("empty"), P(buf), 64L, 0L, 0L);
	FAIL("fsetxattr, bad file", 9, 237, 99L, text, P("a"), 1L, 0L, 0L);
	FAIL("fsetxattr, options", 22, 237, fd, text, P("a"), 1L, 0L, 1L);

	for (int i = 0; i < 128; i++)
		name[i] = 'n';
	name[128] = 0;
	FAIL("name, too long", 63, 236, file, P(name), P("a"), 1L, 0L, 0L);
	name[127] = 0;
	OK("name, longest", 0, 236, file, P(name), P("a"), 1L, 0L, 0L);
	OK("removexattr", 0, 238, file, P(name), 0L);
	FAIL("removexattr, not there", 93, 238, file, P(name), 0L);
	OK("fremovexattr", 0, 239, fd, P("empty"), 0L);

	OK("listxattr, size", 23, 240, file, 0L, 0L, 0L);
	FAIL("listxattr, too small", 34, 240, file, P(buf), 22L, 0L);
	OK("listxattr", 23, 240, file, P(buf), 64L, 0L);
	check("name", same(buf, "com.apple.TextEncoding"), 1);
	OK("flistxattr", 23, 241, fd, P(buf), 23L, 0L);
	FAIL("flistxattr, options", 22, 241, fd, P(buf), 64L, 1L);
	FAIL("listxattr, options", 22, 240, file, P(buf), 64L, 16L);

	/* 32 bytes, and zeros are the same as none */
	FAIL("Finder information, size", 34, 236, file, info, P(big), 31L, 0L, 0L);
	OK("Finder information, zeros", 0, 236, file, info, P(big), 32L, 0L, 0L);
	FAIL("Finder information, none", 93, 234, file, info, P(buf), 64L, 0L, 0L);
	big[0] = 'T';
	OK("Finder information", 0, 236, file, info, P(big), 32L, 0L, 2L);
	OK("Finder information, read", 32, 234, file, info, P(buf), 64L, 0L, 0L);
	big[0] = 0;
	OK("Finder information, removed", 0, 236, file, info, P(big), 32L, 0L, 0L);
	FAIL("Finder information, none", 93, 234, file, info, P(buf), 64L, 0L, 0L);

	/* The resource fork is read and written like a file */
	OK("resource fork", 0, 236, file, fork, P("abcdef"), 6L, 0L, 0L);
	OK("resource fork, in it", 0, 236, file, fork, P("XY"), 2L, 2L, 0L);
	OK("resource fork, after it", 0, 236, file, fork, P("gh"), 2L, 7L, 0L);
	OK("resource fork, start", 4, 234, file, fork, P(buf), 4L, 0L, 0L);
	check("start", buf[1] == 'b' && buf[2] == 'X' && buf[3] == 'Y', 1);
	OK("resource fork, end", 4, 234, file, fork, P(buf), 64L, 5L, 0L);
	check("end", buf[0] == 'f' && !buf[1] && buf[2] == 'g' && buf[3] == 'h', 1);
	OK("resource fork, past the end", 0, 234, file, fork, P(buf), 64L, 100L, 0L);

	SYS(57, file, P("/tmp/xl"));
	OK("getxattr of a link", 5, 234, P("/tmp/xl"), text, P(buf), 64L, 0L, 0L);
	FAIL("getxattr, no follow", 93, 234, P("/tmp/xl"), text, P(buf), 64L, 0L, 1L);
	OK("listxattr, no follow", 0, 240, P("/tmp/xl"), P(buf), 64L, 1L);
	SYS(10, P("/tmp/xl"));
	OK("setxattr of a directory", 0, 236, P("/tmp"), text, P("a"), 1L, 0L, 0L);
	OK("removexattr of a directory", 0, 238, P("/tmp"), text, 0L);
	make_pipe(fds);
	FAIL("flistxattr of a pipe", 1, 241, (long)fds[0], P(buf), 64L, 0L);
	SYS(6, (long)fds[0]);
	SYS(6, (long)fds[1]);
	SYS(6, fd);
	SYS(10, file);
}

static void test_removal(void)
{
	long fd;
	int status = -1;

	SYS(136, P("/tmp/dir"), 0700L);
	FAIL("unlink of a directory", 1, 10, P("/tmp/dir"));
	FAIL("delete of a directory", 1, 226, P("/tmp/dir"));
	SYS(137, P("/tmp/dir"));

	fd = SYS(5, P("/tmp/del"), 0x602L, 0600L);
	FAIL("delete, open", 16, 226, P("/tmp/del"));
	SYS(6, fd);
	OK("delete", 0, 226, P("/tmp/del"));
	FAIL("delete, not there", 2, 226, P("/tmp/del"));

	FAIL("quotactl, get", 22, 165, P("/"), 0x30000L, 0L, P(&status));
	OK("quotactl, status", 0, 165, P("/"), 0x70000L, 0L, P(&status));
	check("no quotas", status, 0);
	FAIL("quotactl, status, bad address", 14, 165, P("/"), 0x70000L, 0L, 1L);
	OK("quotactl, sync", 0, 165, P("/"), 0x60001L, 0L, 0L);
	FAIL("quotactl, kind", 22, 165, P("/"), 0x70002L, 0L, P(&status));
	FAIL("quotactl, on", 45, 165, P("/"), 0x10000L, 0L, P("/tmp/q"));
	FAIL("quotactl, no file", 2, 165, P("/none"), 0x30000L, 0L, P(&status));
	if (!do_fork()) {
		int before = failures;

		SYS(23, 1000L);
		FAIL("quotactl, other user", 1, 165, P("/"), 0x30000L, 0L, P(&status));
		FAIL("quotactl, own", 22, 165, P("/"), 0x30000L, 1000L, P(&status));
		do_exit(failures != before);
	}
	SYS(7, -1L, P(&status), 0L, 0L);
	check("quotactl, a user", status, 0);
}

static void test_no_sigpipe(void)
{
	int fds[2], sockets[2], pid;

	make_pipe(fds);
	OK("F_GETNOSIGPIPE", 0, 92, (long)fds[1], 74L, 0L);
	OK("F_SETNOSIGPIPE", 0, 92, (long)fds[1], 73L, 1L);
	OK("F_GETNOSIGPIPE", 1, 92, (long)fds[1], 74L, 0L);
	OK("F_SETFL", 0, 92, (long)fds[1], 4L, 4L);
	OK("F_GETNOSIGPIPE after F_SETFL", 1, 92, (long)fds[1], 74L, 0L);
	OK("F_GETNOSIGPIPE, other end", 0, 92, (long)fds[0], 74L, 0L);
	FAIL("F_SETNOSIGPIPE, bad file", 9, 92, 99L, 73L, 1L);
	FAIL("F_GETNOSIGPIPE, bad file", 9, 92, 99L, 74L, 0L);
	SYS(6, (long)fds[0]);

	pid = do_fork();
	if (!pid) {
		SYS(4, (long)fds[1], P("a"), 1L);
		do_exit(trap_cf && SYS(92, (long)fds[1], 74L, 0L) == 1 ? 7 : 8);
	}
	check("no signal", exit_status(pid), 7 << 8);
	pid = do_fork();
	if (!pid) {
		SYS(92, (long)fds[1], 73L, 0L);
		SYS(4, (long)fds[1], P("a"), 1L);
		do_exit(7);
	}
	check("a signal", exit_status(pid), 13);
	SYS(6, (long)fds[1]);

	OK("socketpair", 0, 135, 1L, 1L, 0L, P(sockets));
	OK("F_SETNOSIGPIPE, socket", 0, 92, (long)sockets[1], 73L, 1L);
	OK("F_GETNOSIGPIPE, socket", 1, 92, (long)sockets[1], 74L, 0L);
	SYS(6, (long)sockets[0]);
	FAIL("write to a closed socket", 32, 4, (long)sockets[1], P("a"), 1L);
	SYS(6, (long)sockets[1]);
}

static void test_open_flags(void)
{
	char buf[4] = {};
	long fd, other;

	fd = SYS(5, P("/tmp/o"), 0xa02L | 0x20, 0600L);
	check("open O_EXLOCK", trap_cf, 0);
	SYS(4, fd, P("abc"), 3L);
	FAIL("open O_SHLOCK, locked", 35, 5, P("/tmp/o"), 0x10L | 4, 0L);
	FAIL("open O_EXLOCK, no truncation", 35, 5, P("/tmp/o"), 0x422L | 4, 0L);
	OK("contents", 3, 153, fd, P(buf), 4L, Q(0));
	SYS(6, fd);
	fd = SYS(5, P("/tmp/o"), 0x10L | 4, 0L);
	check("open O_SHLOCK", trap_cf, 0);
	other = SYS(5, P("/tmp/o"), 0x10L | 4, 0L);
	check("open O_SHLOCK, both", trap_cf, 0);
	SYS(6, fd);
	SYS(6, other);
	fd = SYS(5, P("/tmp/o"), 0x422L, 0L);
	check("open O_EXLOCK, truncate", trap_cf, 0);
	OK("no contents", 0, 153, fd, P(buf), 4L, Q(0));
	SYS(6, fd);

	SYS(57, P("/tmp/o"), P("/tmp/l"));
	fd = SYS(5, P("/tmp/l"), 0x200000L, 0L);
	check("open O_SYMLINK", trap_cf, 0);
	{
		static u8 st[256];

		OK("fstat64", 0, 339, fd, P(st));
		check("a link", *(u16 *)(st + 4) & 0170000, 0120000);
	}
	SYS(6, fd);
	fd = SYS(5, P("/tmp/o"), 0x200002L, 0L);
	check("open O_SYMLINK, a file", trap_cf, 0);
	OK("write", 1, 4, fd, P("a"), 1L);
	SYS(6, fd);
	fd = SYS(5, P("/tmp/o"), 0x8000L, 0L);
	check("open O_EVTONLY", trap_cf, 0);
	FAIL("read O_EVTONLY", 9, 3, fd, P(buf), 1L);
	SYS(6, fd);
	SYS(10, P("/tmp/l"));
	SYS(10, P("/tmp/o"));
}

#define NOTE_FORK	0x40000000U
#define NOTE_EXEC	0x20000000U

static void test_kevent_exec(void)
{
	char *argv[] = { "/init", "spawned", 0 };
	int go[2], pid, child, status;

	kq = SYS(362);
	make_pipe(go);
	pid = do_fork();
	if (!pid) {
		char c;

		SYS(3, CARG(go[0]), P(&c), 1L);
		child = do_fork();
		if (!child)
			do_exit(0);
		SYS(7, CARG(child), P(&status), 0L, 0L);
		SYS(3, CARG(go[0]), P(&c), 1L);
		SYS(59, P(argv[0]), P(argv), P(argv + 2));
		do_exit(99);
	}
	check("unknown note", change(pid, PROC, ADD, 1, 0), 45);
	check("add", change(pid, PROC, ADD, NOTE_FORK | NOTE_EXEC | NOTE_EXIT, 0), 0);
	check("nothing yet", events(4, 20), 0);
	SYS(4, CARG(go[1]), P("a"), 1L);
	check("fork", events(4, 5000), 1);
	check("fork notes", got[0].fflags, NOTE_FORK);
	check("fork flags", got[0].flags, ADD | CLEAR);
	check("only once", events(4, 20), 0);
	SYS(4, CARG(go[1]), P("a"), 1L);
	check("exec", events(4, 5000), 1);
	check("exec notes", got[0].fflags & ~NOTE_EXIT, NOTE_EXEC);
	if (!(got[0].fflags & NOTE_EXIT)) {
		check("exit", events(4, 5000), 1);
		check("exit notes", got[0].fflags, NOTE_EXIT);
	}
	check("exit flags", got[0].flags, ADD | CLEAR | ONESHOT | EV_EOF);
	check("status", exit_status(pid), 1 << 8);
	SYS(6, CARG(go[0]));
	SYS(6, CARG(go[1]));
	SYS(6, CARG(kq));
}

static void test_kevent_signals(void)
{
	long self = SYS(20);
	int pid;

	kq = SYS(362);
	set_handler(30, (void *)1, 0, 0);
	check("signal 0", change(0, SIGNAL, ADD, 0, 0), 22);
	check("signal 32", change(32, SIGNAL, ADD, 0, 0), 22);
	check("add", change(30, SIGNAL, ADD, 0, 0), 0);
	check("nothing yet", events(4, 0), 0);
	SYS(37, self, 30L);
	SYS(37, self, 30L);
	check("ignored signal", events(4, 0), 1);
	check("its number", got[0].ident, 30);
	check("times", got[0].data, 2);
	check("flags", got[0].flags, ADD | CLEAR);
	check("only once", events(4, 0), 0);
	set_handler(30, 0, 0, 0);

	/* No zombie, but the parent can know */
	set_handler(20, (void *)1, 0, 0);
	check("add SIGCHLD", change(20, SIGNAL, ADD, 0, 0), 0);
	pid = do_fork();
	if (!pid)
		do_exit(0);
	check("SIGCHLD", events(4, 5000), 1);
	check("its number", got[0].ident, 20);
	set_handler(20, 0, 0, 0);
	SYS(6, CARG(kq));
}

struct auditinfo_addr {
	u32 auid, mask[2];
	int port;
	u32 type, addr[4];
	int asid;
	u64 flags;
};

static void test_login(void)
{
	struct auditinfo_addr info = {}, other = {};
	struct { u32 auid, mask[2]; int port; u32 addr; int asid; } old = {};
	static char name[400], longest[400];
	int first, pid;
	u32 auid = 0;

	/* Each run changes them for good: do this in a child */
	pid = do_fork();
	if (pid) {
		check("login checks of a child", exit_status(pid), 0);
		return;
	}
	pid = failures;
	name[0] = 'x';
	OK("getlogin, none", 0, 49, P(name), 255L);
	check("empty", name[0], 0);
	OK("setlogin", 0, 50, P("fred"));
	name[2] = name[3] = 'x';
	OK("getlogin", 0, 49, P(name), 400L);
	check("name", same(name, "fred"), 1);
	for (int i = 0; i < 399; i++)
		longest[i] = 'a';
	FAIL("setlogin, too long", 22, 50, P(longest));
	FAIL("setlogin, bad address", 14, 50, 0L);

	OK("getaudit_addr", 0, 357, P(&info), 48L);
	check("no user", info.auid, ~0U);
	check("no session", info.asid, 0);
	check("IPv4", info.type, 4);
	FAIL("no port for no session", 22, 428);
	info.auid = 501;
	info.asid = -1;
	info.flags = 0x10;
	info.type = 5;
	FAIL("unknown type", 22, 358, P(&info), 48L);
	info.type = 4;
	OK("setaudit_addr", 0, 358, P(&info), 48L);
	first = info.asid;
	check("new session", first >= 100000, 1);
	OK("getaudit_addr", 0, 357, P(&other), 48L);
	check("user", other.auid, 501);
	check("same session", other.asid, first);
	check("session flags", other.flags, 0x10);
	OK("getauid", 0, 353, P(&auid));
	check("user", auid, 501);
	auid = 502;
	OK("setauid", 0, 354, P(&auid));
	OK("getaudit", 0, 355, P(&old));
	check("user", old.auid, 502);
	check("same session", old.asid, first);
	old.asid = 0;
	OK("setaudit", 0, 356, P(&old));
	check("another session", old.asid > first, 1);
	FAIL("port of an unknown session", 22, 432, 5L, P(&auid));

	/* A session lasts as long as there is a process in it */
	other = (struct auditinfo_addr){ .asid = old.asid };
	OK("auditon", 0, 351, 32L, P(&other), 48L);
	check("user", other.auid, 502);
	check("same session", other.asid, old.asid);
	check("mask", other.mask[0], 0);
	other.asid = first;
	FAIL("auditon, no one is there", 22, 351, 32L, P(&other), 48L);
	other.asid = -1;
	FAIL("auditon, unknown session", 22, 351, 32L, P(&other), 48L);
	FAIL("auditon, bad length", 22, 351, 32L, P(&other), 47L);
	FAIL("auditon, bad address", 14, 351, 32L, 1L, 48L);
	FAIL("auditon, another command", 78, 351, 33L, P(&other), 48L);

	/* Inherited, and private to the child afterwards */
	first = do_fork();
	if (!first) {
		SYS(357, P(&other), 48L);
		SYS(49, P(name), 255L);
		if (other.asid != old.asid || !same(name, "fred"))
			do_exit(1);
		SYS(50, P("other"));
		do_exit(0);
	}
	check("inherited", exit_status(first), 0);
	SYS(49, P(name), 255L);
	check("name after the child", same(name, "fred"), 1);

	SYS(23, 1000L);
	FAIL("setlogin, no permission", 1, 50, P("root"));
	FAIL("setaudit_addr, no permission", 1, 358, P(&info), 48L);
	OK("getaudit_addr", 0, 357, P(&other), 48L);
	check("hidden mask", other.mask[0], ~0U);
	other = (struct auditinfo_addr){ .asid = old.asid };
	OK("auditon, no permission needed", 0, 351, 32L, P(&other), 48L);
	check("user", other.auid, 502);
	check("hidden mask", other.mask[0], ~0U);
	do_exit(failures != pid);
}

#ifdef __aarch64__
#include "macos11.c"
#endif

static void run(const char *name, long (*fn)(long nr, ...))
{
	int before = failures, before_checks = checks;

	variant = name;
	trap = fn;
#ifdef __aarch64__
	section("new program");
	test_new_program();
#endif
	section("convention");
	test_convention();
	section("errors");
	test_errors();
	section("files");
	test_files();
	section("mmap");
	test_mmap();
	section("fcntl");
	test_fcntl();
	section("directories");
	test_directories();
	section("sysctl");
	test_sysctl();
	section("ioctl");
	test_ioctl();
	section("processes");
	test_processes();
	section("thread data");
	test_thread_data();
#ifndef MACHO
	section("mach");
	test_mach();
#endif
	section("signals");
	test_signals();
	section("signal handlers");
	test_handlers();
	section("time");
	test_time();
	section("limits");
	test_limits();
	section("common page");
	test_commpage();
	test_commpage_time();
	test_events_and_threads();
	test_sockets();
	section("sendfile");
	test_sendfile();
	section("interfaces");
	test_interfaces();
	section("timers");
	test_itimer();
	test_csops();
	test_gethostuuid();
	test_proc_info();
	section("spawn");
	test_spawn();
	section("process events");
	test_kevent_exec();
	test_kevent_signals();
	section("shared memory");
	test_shm();
	section("named semaphores");
	test_named_semaphores();
	section("waitid");
	test_waitid();
	section("mounts");
	test_mounts();
	test_access_extended();
	section("attributes");
	test_attributes();
	section("setting attributes");
	test_set_attributes();
	section("links");
	test_links();
	section("setting the time");
	test_set_time();
	section("small pages");
	test_small_pages();
	section("pathconf");
	test_pathconf();
	section("sigwait");
	test_sigwait();
	test_xattrs();
	section("pseudo-terminals");
	test_pty();
	section("I/O policy");
	test_io_policy();
	section("removal and quotas");
	test_removal();
	section("SIGPIPE");
	test_no_sigpipe();
	section("security modules");
	test_mac();
	section("groups");
	test_initgroups();
	section("open flags");
	test_open_flags();
	section("identities");
	test_identity();
	section("extended modes");
	test_chmod_extended();
#ifdef __aarch64__
	test_macos11();
#endif
	section("login");
	test_login();
	if (failures == before) {
		put("ok ");
		put(name);
		put(", ");
		put_num(checks - before_checks, 10);
		put(" checks\n");
	}
}

/* Linux system calls, to get started */
static long linux_call(long nr, long a, long b, long c)
{
	long ret;

#ifdef __i386__
	asm volatile("int $0x80" : "=a" (ret)
		     : "a" (nr), "b" (a), "c" (b), "d" (c) : "memory");
#elif defined(__aarch64__)
	register long x0 asm("x0") = a, x1 asm("x1") = b, x2 asm("x2") = c, x8 asm("x8") = nr;

	asm volatile("svc #0" : "+r" (x0) : "r" (x1), "r" (x2), "r" (x8) : "memory");
	ret = x0;
#else
	asm volatile("syscall" : "=a" (ret)
		     : "a" (nr), "D" (a), "S" (b), "d" (c)
		     : "rcx", "r11", "memory");
#endif
	return ret;
}

void start_c(void)
{
#ifdef MACHO
	/* The loader has already set up the Darwin interface */
#elif defined(__i386__)
	long fd = linux_call(5, P("/proc/darwin_test"), 1, 0);

	if (linux_call(4, fd, P("1"), 1) != 1)
		linux_call(1, 2, 0, 0);
#elif defined(__aarch64__)
	long fd = linux_call(56, -100, P("/proc/darwin_test"), 1);

	if (linux_call(64, fd, P("1"), 1) != 1)
		linux_call(93, 2, 0, 0);
#else
	long fd = linux_call(2, P("/proc/darwin_test"), 1, 0);

	if (linux_call(1, fd, P("1"), 1) != 1)
		linux_call(60, 2, 0, 0);
#endif

#ifdef __i386__
	run("i386 int 0x80", trap_int80);
	run("i386 sysenter", trap_sysenter);
#elif defined(__aarch64__)
	run("arm64 svc", trap_svc);
#else
	run("x86_64 syscall", trap_syscall);
#endif
	do_exit(failures ? 1 : 0);
}
