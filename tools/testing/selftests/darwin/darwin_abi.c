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
	FAIL("unknown call", 78, 500);
	FAIL("open O_EXLOCK", 45, 5, P("/tmp/f"), 0x20L, 0L);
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
	check("SEEK_DATA", result64(r), big - 4096);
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
	static u8 page[4096];
	long fd, r;
	u8 *p;

	/* MAP_PRIVATE | MAP_ANON, with a VM tag instead of a descriptor */
	r = SYS(197, 0L, 8192L, 3L, 0x1002L, 0x3c000000L, Q(0));
	check("mmap anon", trap_cf, 0);
	p = (u8 *)r;
	p[8191] = 7;
	OK("mprotect", 0, 74, r, 4096L, 1L);
	OK("munmap", 0, 73, r, 8192L);

	fd = SYS(5, P("/m"), 0x602L, 0600L);
	for (int i = 0; i < 3; i++) {
		page[0] = 'a' + i;
		SYS(4, fd, P(page), 4096L);
	}
	r = SYS(197, 0L, 4096L, 1L, 1L, fd, Q(8192));
	check("mmap file", trap_cf, 0);
	check("mmap offset", *(u8 *)r, 'c');
	FAIL("mmap unaligned", 22, 197, 0L, 4096L, 1L, 1L, fd, Q(100));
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
		asm volatile("ud2");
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

/* The data of a thread, reached through GS */
static void test_thread_data(void)
{
	static long data[2][2] = { { 0x1234, 0 }, { 0x5678, 0 } };
	int pid, status;
	long value;

#define GS_LONG(value)	asm volatile("mov %%gs:0, %0" : "=r" (value))
	check("unknown machdep call", MACHDEP(99, 0L), 4);
	for (int i = 0; i < 2; i++) {
		MACHDEP(3, P(data[i]));
		GS_LONG(value);
		check("thread data", value, data[i][0]);
	}

	/* The kernel keeps it across a context switch, and for the child */
	pid = do_fork();
	if (!pid) {
		GS_LONG(value);
		do_exit(value == 0x5678 ? 0 : 1);
	}
	OK("wait4", pid, 7, (long)pid, P(&status), 0L, 0L);
	check("thread data of the child", status, 0);
	GS_LONG(value);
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

	page = SYS(197, 0L, 4096L, 3L, 0x1002L, -1L, Q(0));
	*(volatile char *)page = 1;
	check("mprotect from a module", trap(MACH(1002), page), 0);
#ifdef __i386__
	/* The other way to do Mach traps, up to Mac OS X 10.4 */
	check("int 0x81, unknown trap", trap_int81(MACH(28), 0L), 4);
	check("int 0x81, result", trap_int81(MACH(1001), 0L), before + 2);
	check("int 0x81, argument", trap_int81(MACH(1002), page), 0);
	check("int 0x81, bad argument", trap_int81(MACH(1002), 1L), -22);
#else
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
	OK("munmap", 0, 73, page, 4096L);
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
	asm volatile("pxor %%xmm3, %%xmm3" : : : "memory");
}

/* Skips the three byte instruction that has faulted */
static void fault_handler(int sig, void *info, long *uctx)
{
#ifdef __i386__
	int *mctx = (int *)uctx[7];

	mctx[13] += 3;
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
	asm volatile("movb $1, (%0)" : : "a" (addr) : "memory");
}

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
	asm volatile("movd %0, %%xmm3" : : "r" (0x1234567));
	r = SYS(37, (long)self, 30L);
	asm volatile("movd %%xmm3, %0" : "=r" (xmm));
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
	page = SYS(197, 0L, 4096L, 1L, 0x1002L, -1L, Q(0));
	set_handler(10, fault_handler, 0, 0x40);
	set_handler(11, fault_handler, 0, 0x40);
	store(page + 5);
	check("read-only page: SIGBUS", sig_number, 10);
	check("fault address", sig_info.addr, (unsigned long)page + 5);
	OK("munmap", 0, 73, page, 4096L);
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

	OK("gettimeofday", 0, 116, P(&tv), 0L, 0L);
	check("seconds", tv.sec > 0, 1);
	check("microseconds", tv.usec >= 0 && tv.usec < 1000000, 1);
}

static void run(const char *name, long (*fn)(long nr, ...))
{
	int before = failures, before_checks = checks;

	variant = name;
	trap = fn;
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
#else
	long fd = linux_call(2, P("/proc/darwin_test"), 1, 0);

	if (linux_call(1, fd, P("1"), 1) != 1)
		linux_call(60, 2, 0, 0);
#endif

#ifdef __i386__
	run("i386 int 0x80", trap_int80);
	run("i386 sysenter", trap_sysenter);
#else
	run("x86_64 syscall", trap_syscall);
#endif
	do_exit(failures ? 1 : 0);
}
