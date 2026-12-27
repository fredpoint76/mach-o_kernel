// SPDX-License-Identifier: GPL-2.0
/*
 * What macOS 11 has and Mac OS X 10.7 has not. Part of darwin_abi.c.
 */

#define AT_FDCWD	(-2L)
#define AT_EACCESS	0x10L
#define AT_NOFOLLOW	0x20L
#define AT_FOLLOW	0x40L
#define AT_REMOVEDIR	0x80L
#define AT_FDONLY	0x400L

#define O_RDWR_CREAT	0x202L
#define O_CLOEXEC	0x1000000L
#define O_DIRECTORY	0x100000L

static int wait_child(int pid)
{
	int status = -1;

	SYS(7, CARG(pid), P(&status), 0L, 0L);
	return status;
}

static void test_at_calls(void)
{
	struct { u32 fields[36]; } st, other;	/* 144 bytes */
	static char buf[64];
	struct {
		u16 count, reserved;
		u32 common, vol, dir, file, fork;
	} list = { 5, 0, 1, 0, 0, 0, 0 };	/* ATTR_CMN_NAME */
	long dir, fd;

	dir = SYS(5, P("/tmp"), O_DIRECTORY, 0L);
	check("open directory", trap_cf, 0);

	fd = SYS(463, dir, P("at1"), O_RDWR_CREAT, 0640L);
	check("openat", trap_cf, 0);
	OK("write", 3, 4, fd, P("abc"), 3L);
	OK("fstatat64", 0, 470, dir, P("at1"), P(&st), 0L);
	check("mode", st.fields[1] & 0xffff, 0100640);
	check("size", st.fields[24], 3);
	OK("fstatat64 of a descriptor", 0, 470, fd, 0L, P(&other), AT_FDONLY);
	check("same inode", other.fields[2], st.fields[2]);
	OK("fstatat64, whole path", 0, 470, AT_FDCWD, P("/tmp/at1"), P(&other), AT_NOFOLLOW);
	check("same inode", other.fields[2], st.fields[2]);
	OK("fstatat", 0, 469, dir, P("at1"), P(&other), 0L);
	check("inode of 32 bits", other.fields[1], st.fields[2]);
	FAIL("fstatat64, bad flag", 22, 470, dir, P("at1"), P(&st), 1L);
	/* What means the current directory for Linux means nothing here */
	FAIL("openat, bad descriptor", 9, 463, -100L, P("at1"), 0L, 0L);
	OK("close", 0, 6, fd);

	OK("faccessat", 0, 466, dir, P("at1"), 4L, AT_EACCESS);
	FAIL("faccessat, bad flag", 22, 466, dir, P("at1"), 4L, AT_FOLLOW);
	OK("fchmodat", 0, 467, dir, P("at1"), 0600L, 0L);
	OK("fchownat", 0, 468, dir, P("at1"), 3L, 4L, 0L);
	OK("fstatat64", 0, 470, dir, P("at1"), P(&st), 0L);
	check("new mode", st.fields[1] & 0xffff, 0100600);
	check("new user", st.fields[4], 3);
	check("new group", st.fields[5], 4);

	OK("symlinkat", 0, 474, P("at1"), dir, P("at2"));
	OK("readlinkat", 3, 473, dir, P("at2"), P(buf), (long)sizeof(buf));
	check("link", same(buf, "at1"), 1);
	OK("fstatat64 of a link", 0, 470, dir, P("at2"), P(&st), AT_NOFOLLOW);
	check("link mode", st.fields[1] & 0170000, 0120000);
	OK("linkat", 0, 471, dir, P("at2"), dir, P("at3"), AT_FOLLOW);
	OK("fstatat64", 0, 470, dir, P("at3"), P(&st), AT_NOFOLLOW);
	check("linked file", st.fields[1] >> 16, 2);
	OK("mkdirat", 0, 475, dir, P("at4"), 0700L);

	OK("getattrlistat", 0, 476, dir, P("at1"), P(&list), P(buf), (long)sizeof(buf), 0L);
	check("name", same(buf + 12, "at1"), 1);

	OK("renameat", 0, 465, dir, P("at3"), dir, P("at5"));
	FAIL("renameatx_np, exclusive", 17, 488, dir, P("at5"), dir, P("at1"), 4L);
	OK("renameatx_np, swap", 0, 488, dir, P("at5"), dir, P("at4"), 2L);
	FAIL("renameatx_np, bad flag", 22, 488, dir, P("at5"), dir, P("at4"), 16L);

	/* The two of them have been swapped */
	FAIL("unlinkat of a directory", 1, 472, dir, P("at5"), 0L);
	OK("unlinkat, directory", 0, 472, dir, P("at5"), AT_REMOVEDIR);
	OK("unlinkat", 0, 472, dir, P("at4"), 0L);
	OK("unlinkat", 0, 472, dir, P("at2"), 0L);

	fd = SYS(216, P("/tmp/at1"), 2L, 4L, 0L, 0L);
	check("open_dprotected_np", trap_cf, 0);
	{
		struct { char *base; long len; } iov[2] = { { "12", 2 }, { "345", 3 } };

		OK("pwritev", 5, 541, fd, P(iov), 2L, 10L);
		iov[0].base = buf;
		iov[1].base = buf + 2;
		OK("preadv", 5, 540, fd, P(iov), 2L, 10L);
		check("what was read", buf[0] == '1' && buf[4] == '5', 1);
	}
	OK("close", 0, 6, fd);
	FAIL("clonefileat", 45, 462, dir, P("at1"), dir, P("at6"), 0L);
	OK("unlinkat", 0, 472, dir, P("at1"), 0L);
	OK("close", 0, 6, dir);
}

static void test_guards(void)
{
	u64 guard = 77, none = 0;
	int flags = -1;
	long fd;

	fd = SYS(441, P("/tmp/guarded"), P(&guard), 3L, O_RDWR_CREAT | O_CLOEXEC, 0600L);
	check("guarded_open_np", trap_cf, 0);
	OK("close on exec", 1, 92, fd, 1L, 0L);
	FAIL("guarded_open_np, not for exec", 22, 441, P("/tmp/guarded"), P(&guard), 3L, 2L, 0L);
	FAIL("guarded_open_np, no guard", 22, 441, P("/tmp/guarded"), P(&none), 3L,
	     2L | O_CLOEXEC, 0L);
	OK("guarded_write_np", 2, 485, fd, P(&guard), P("ab"), 2L);
	OK("guarded_pwrite_np", 1, 486, fd, P(&guard), P("c"), 1L, 9L);
	OK("lseek", 10, 199, fd, 0L, 2L);

	/* The flags come back when the guard goes */
	OK("fcntl", 0, 92, fd, 2L, 0L);
	OK("change_fdguard_np", 0, 444, fd, 0L, 0L, P(&guard), 3L, P(&flags));
	check("old flags", flags, 0);
	OK("close on exec", 1, 92, fd, 1L, 0L);
	OK("change_fdguard_np", 0, 444, fd, P(&guard), 3L, 0L, 0L, P(&flags));
	OK("not any more", 0, 92, fd, 1L, 0L);
	OK("guarded_close_np", 0, 442, fd, P(&guard));
	OK("unlink", 0, 10, P("/tmp/guarded"));

	fd = SYS(443, P(&guard), 3L);
	check("guarded_kqueue_np", trap_cf, 0);
	OK("close", 0, 6, fd);
}

static void test_macos11_calls(void)
{
	struct { long sec, nsec; } ts = { 0, 20000000 };
	struct { s64 sec; int usec, pad; } tv;
	static char buf[300];
	u32 config = 0, mask;
	u64 before, at, after;
	int pid, value = 0;
	long size, me = SYS(20);

	size = sizeof(buf);
	OK("sysctlbyname", 0, 274, P("kern.osproductversion"), 21L, P(buf), P(&size), 0L, 0L);
	check("version", same(buf, "11.7.10"), 1);
	size = 4;
	OK("sysctlbyname", 0, 274, P("hw.optional.arm64"), 17L, P(&value), P(&size), 0L, 0L);
	check("arm64", value, 1);
	FAIL("sysctlbyname, no such name", 2, 274, P("hw.nothing"), 10L, P(&value), P(&size), 0L, 0L);
	size = sizeof(buf);
	OK("sysctlbyname", 0, 274, P("hw.machine"), 10L, P(buf), P(&size), 0L, 0L);
	check("machine", same(buf, "arm64"), 1);

	for (int i = 0; i < 32; i++)
		buf[i] = 0;
	OK("getentropy", 0, 500, P(buf), 32L);
	for (int i = 0; i < 32; i++)
		value |= buf[i] << 8;
	check("some entropy", value != 1, 1);
	FAIL("getentropy, too much", 22, 500, P(buf), 257L);

	before = trap(MACH(3), 0L);
	OK("gettimeofday", tv.sec, 116, P(&tv), 0L, P(&at));
	after = trap(MACH(3), 0L);
	check("the time of both", before <= at && at <= after, 1);

	OK("csrctl", 0, 483, 1L, P(&config), 4L);
	check("configuration", config, 0x6f);
	mask = 2;
	OK("csrctl, allowed", 0, 483, 0L, P(&mask), 4L);
	mask = 0x10;
	FAIL("csrctl, not allowed", 1, 483, 0L, P(&mask), 4L);

	check("thread_selfusage", SYS(482) > 0, 1);
	OK("kdebug_trace", 0, 180, 1L, 2L, 3L, 4L, 5L);
	check("proc_info_extended_id", SYS(545, 2L, me, 13L, 0L, 0L, 0L, P(buf), 64L), 64);

	/* The mask is only for the time of the call */
	mask = 1 << 29;
	set_handler(30, handler, 0, 0);
	OK("pselect", 0, 394, 0L, 0L, 0L, 0L, P(&ts), P(&mask));
	OK("sigprocmask", 0, 48, 1L, P(&mask), 0L);
	sig_count = 0;
	OK("kill", 0, 37, me, 30L);
	check("blocked", sig_count, 0);
	mask = 0;
	FAIL("pselect, interrupted", 4, 394, 0L, 0L, 0L, 0L, 0L, P(&mask));
	check("not blocked", sig_count, 1);
	OK("sigprocmask", 0, 48, 1L, 0L, P(&mask));
	check("mask is back", mask, 1 << 29);
	OK("sigprocmask", 0, 48, 2L, P(&mask), 0L);
	set_handler(30, 0, 0, 0);

	pid = do_fork();
	if (!pid) {
		SYS(521, 1L, 0x1234L, 0L, 0L, P("test\n"), 0L);
		do_exit(3);
	}
	check("abort_with_payload", wait_child(pid) & 0x7f, 6);
	pid = do_fork();
	if (!pid) {
		me = SYS(20);
		SYS(520, me, 1L, 2L, 0L, 0L, 0L, 0L);
		do_exit(3);
	}
	check("terminate_with_payload", wait_child(pid), 9);
}

/*
 * Threads, with what Libc and the kernel tell each other since OS X 10.10
 */

#define TSD_OFFSET	0xe0
#define PORT_OFFSET	24

struct registration {
	u64 version, dispatch_queue, priority;
	u32 tsd_offset, return_to_kernel, port_offset;
	u64 stack_hint;
	u32 mutex_policy, joinable;
} __attribute__((packed));

static volatile struct {
	u32 word;
	u64 wide __attribute__((aligned(8)));
	u32 entered, done;
	long results[4];
	u32 ports[4];
	u64 data, port_slot;
	long flags, sp, stack;
} m11;

static char m11_stacks[4][8192] __attribute__((aligned(16)));

#define COMPARE_AND_WAIT	1L
#define UNFAIR_LOCK		2L
#define WAIT_SHARED		3L
#define WAIT64			5L
#define WAKE_ALL		0x100L
#define WAKE_THREAD		0x200L
#define NO_ERRNO		0x1000000L

/* In threads: @arg is a number, and what to wait for above it */
static void macos11_thread(long self, long port, long arg, long stack, long flags, long sp)
{
	int nr = arg & 3;
	u64 data;

	asm volatile("mrs %0, tpidrro_el0" : "=r" (data));
	m11.data = data & ~7ULL;
	m11.port_slot = *(u64 *)(self + TSD_OFFSET + PORT_OFFSET);
	m11.flags = flags;
	m11.sp = sp;
	m11.stack = stack;
	m11.ports[nr] = port;
	__atomic_add_fetch(&m11.entered, 1, __ATOMIC_SEQ_CST);
	switch (arg >> 4) {
	case 1:
		m11.results[nr] = TSYS(515, COMPARE_AND_WAIT, P(&m11.word), 1L, 0L);
		break;
	case 2:
		m11.results[nr] = TSYS(515, UNFAIR_LOCK | NO_ERRNO, P(&m11.word), 1L, 0L);
		break;
	case 3:
		m11.results[nr] = TSYS(544, WAIT64, P(&m11.wide), 1L << 40, 0L, 0L);
		break;
	}
	__atomic_add_fetch(&m11.done, 1, __ATOMIC_SEQ_CST);
}

static void m11_start(int count, int what)
{
	m11.entered = m11.done = 0;
	for (int i = 0; i < count; i++) {
		long pthread = P(m11_stacks[i] + 4096);

		OK("bsdthread_create", pthread, 360, 5L, CARG(what << 4 | i), pthread, pthread,
		   0x01000000L);
		check("thread starts", wait_for(&m11.entered, i + 1), i + 1);
		/* It is about to sleep, in the same order as the others */
		msleep(20);
	}
}

static void test_ulock(void)
{
	long ret;

	m11.word = 1;
	OK("ulock_wait, other value", 0, 515, COMPARE_AND_WAIT, P(&m11.word), 2L, 0L);
	FAIL("ulock_wait, bad operation", 22, 515, 9L, P(&m11.word), 1L, 0L);
	FAIL("ulock_wait, bad flag", 22, 515, COMPARE_AND_WAIT | WAKE_ALL, P(&m11.word), 1L, 0L);
	FAIL("ulock_wait, bad address", 22, 515, COMPARE_AND_WAIT, P(&m11.word) + 1, 1L, 0L);
	FAIL("ulock_wait, no address", 22, 515, COMPARE_AND_WAIT, 0L, 1L, 0L);
	FAIL("ulock_wait, no memory", 14, 515, COMPARE_AND_WAIT, 64L, 1L, 0L);
	FAIL("ulock_wait, too late", 60, 515, COMPARE_AND_WAIT, P(&m11.word), 1L, 5000L);
	ret = SYS(515, COMPARE_AND_WAIT | NO_ERRNO, P(&m11.word), 1L, 5000L);
	check("no error", trap_cf, 0);
	check("negative error", (int)ret, -60);
	FAIL("ulock_wait2, too late", 60, 544, COMPARE_AND_WAIT, P(&m11.word), 1L, 5000000L, 0L);
	FAIL("ulock_wake, nobody", 2, 516, COMPARE_AND_WAIT, P(&m11.word), 0L);

	/* One at a time: each is told how many others there are */
	m11_start(3, 1);
	FAIL("ulock_wake, other operation", 33, 516, UNFAIR_LOCK, P(&m11.word), 0L);
	OK("ulock_wake", 0, 516, COMPARE_AND_WAIT, P(&m11.word), 0L);
	check("one is awake", wait_for(&m11.done, 1), 1);
	check("two are left", m11.results[0], 2);
	OK("ulock_wake of a thread", 0, 516, COMPARE_AND_WAIT | WAKE_THREAD, P(&m11.word),
	   CARG(m11.ports[2]));
	check("two are awake", wait_for(&m11.done, 2), 2);
	check("one is left", m11.results[2], 1);
	FAIL("ulock_wake of no thread", 3, 516, COMPARE_AND_WAIT | WAKE_THREAD, P(&m11.word), 1L);
	OK("ulock_wake", 0, 516, COMPARE_AND_WAIT | WAKE_ALL, P(&m11.word), 0L);
	check("all are awake", wait_for(&m11.done, 3), 3);
	check("none is left", m11.results[1], 0);

	m11_start(3, 2);
	OK("ulock_wake, all", 0, 516, UNFAIR_LOCK | WAKE_ALL, P(&m11.word), 0L);
	check("all are awake", wait_for(&m11.done, 3), 3);

	m11.wide = 1ULL << 40;
	m11_start(1, 3);
	OK("ulock_wake, 64 bits", 0, 516, WAIT64, P(&m11.wide), 0L);
	check("awake", wait_for(&m11.done, 1), 1);
	check("result", m11.results[0], 0);

	/* A signal, then the same for a child */
	set_handler(30, handler, 0, 2);
	m11_start(1, 1);
	OK("pthread_kill", 0, 328, CARG(m11.ports[0]), 30L);
	check("interrupted", wait_for(&m11.done, 1), 1);
	check("result", m11.results[0], -4);
	set_handler(30, 0, 0, 0);
}

static void test_ulock_shared(void)
{
	volatile u32 *shared;
	int pid;

	shared = (void *)SYS(197, 0L, (long)PAGE, 3L, 0x1001L, -1L, 0L);
	check("mmap", trap_cf, 0);
	shared[0] = 1;
	pid = do_fork();
	if (!pid) {
		shared[1] = 1;
		SYS(515, WAIT_SHARED, P(shared), 1L, 0L);
		do_exit(trap_cf ? 1 : 2);
	}
	check("child", wait_for(&shared[1], 1), 1);
	msleep(20);
	FAIL("ulock_wake, only in this process", 2, 516, COMPARE_AND_WAIT, P(shared), 0L);
	OK("ulock_wake, another process", 0, 516, WAIT_SHARED, P(shared), 0L);
	check("child is awake", wait_child(pid), 2 << 8);
	SYS(73, P(shared), (long)PAGE);
}

static void test_macos11_threads(void)
{
	struct registration data = {
		.version = sizeof(data), .dispatch_queue = 0xa0, .tsd_offset = TSD_OFFSET,
		.port_offset = PORT_OFFSET, .stack_hint = 1, .mutex_policy = 1,
	};
	long pthread = P(m11_stacks[0] + 4096);

	data.version--;
	FAIL("register, bad version", 22, 366, P(thread_entry), P(workq_entry), PTHREAD_SIZE,
	     P(&data), (long)sizeof(data), 0L);
	data.version++;
	OK("register", 0x4000001f, 366, P(thread_entry), P(workq_entry), PTHREAD_SIZE,
	   P(&data), (long)sizeof(data), 0L);
	check("version", data.version, 52);
	check("priority of this thread", data.priority, 0x8ff);
	check("stack hint", data.stack_hint, 0);
	check("mutex policy", data.mutex_policy, 0);

	FAIL("bad priority", 22, 360, 5L, 0L, pthread, pthread, 0x09000000L);
	m11_start(1, 0);
	check("thread ends", wait_for(&m11.done, 1), 1);
	check("thread data", m11.data, pthread + TSD_OFFSET);
	check("thread port", m11.port_slot, m11.ports[0]);
	check("thread flags", m11.flags, 0x11000000);
	check("thread sp", m11.sp, pthread);
	check("thread stack", m11.stack, pthread);

	OK("set self", 0, 478, 0x100L, 0x8ffL, 0L, 1L);
	FAIL("set self, bad priority", 22, 478, 0x100L, 0L, 0L, 1L);
	FAIL("set self, no work queue", 22, 478, 0x100L, 0L, 0L, 0x10L);
	OK("override", 0, 478, 0x40L, trap(MACH(27), 0L), 0x8ffL, P(&data));
	FAIL("override, no thread", 3, 478, 0x40L, 1L, 0x8ffL, P(&data));
	OK("override ends", 0, 478, 0x80L, trap(MACH(27), 0L), P(&data), 0L);
	FAIL("override reset", 1, 478, 0x200L, 0L, 0L, 0L);
	check("parallelism", SYS(478, 0x800L, 4L, 0L, 0L) > 0, 1);
	FAIL("parallelism, bad priority", 22, 478, 0x800L, 7L, 0L, 0L);
	FAIL("no longer supported", 45, 478, 0x401L, 0L, 0L, 0L);
	FAIL("bad command", 22, 478, 1L, 0L, 0L, 0L);
}

/*
 * Work queues: the kernel only knows how many threads there should be
 */

#define REQUEST		0x20L
#define PRIORITY(qos)	((1L << (7 + (qos))) | 0xff)
#define OVERCOMMIT	0x80000000L

static volatile int pool_mode;
static volatile u32 pool_entered, pool_left, pool_ended;
static volatile struct {
	long self, port, stack, flags, sp, narrow, override;
	u64 data;
} pool;

static void macos11_workq(long self, long port, long stack, long flags, long count, long sp)
{
	int mode = pool_mode;
	u64 data;

	if (count == -1) {
		pool.flags = flags;
		__atomic_add_fetch(&pool_ended, 1, __ATOMIC_SEQ_CST);
		TSYS(361, stack - GUARD, GUARD + WORKQ_STACK + PTHREAD_SIZE, port, 0L);
	}
	if (mode == 1) {
		asm volatile("mrs %0, tpidrro_el0" : "=r" (data));
		pool.data = data & ~7ULL;
		pool.self = self;
		pool.port = port;
		pool.stack = stack;
		pool.flags = flags;
		pool.sp = sp;
		pool.narrow = TSYS(368, 0x200L, 0L, PRIORITY(4), 0L);
		pool.override = TSYS(478, 0x200L, 0L, 0L, 0L);
	}
	__atomic_add_fetch(&pool_entered, 1, __ATOMIC_SEQ_CST);
	if (mode == 2) {
		/* Each needs the others, without giving up the processor */
		while (pool_entered < 3)
			asm volatile("yield");
	}
	if (mode == 3) {
		/* All but the first one can go once this one is not counted any more */
		if (pool_entered == 1)
			TSYS(478, 0x100L, PRIORITY(4) | OVERCOMMIT, 0L, 1L);
		while (pool_entered < 2)
			asm volatile("yield");
	}
	__atomic_add_fetch(&pool_left, 1, __ATOMIC_SEQ_CST);
	TSYS(368, 4L, 0L, 0L, 0L);
}

static void pool_start(int mode)
{
	pool_entered = pool_left = 0;
	pool_mode = mode;
}

static void test_macos11_workq(void)
{
	struct { u32 version, flags; u64 serial, label; } config = { 2, 0, 8, 16 };

	OK("setup dispatch", 0, 368, 0x400L, P(&config), (long)sizeof(config), 0L);
	config.flags = 1;
	FAIL("setup dispatch, unknown flag", 45, 368, 0x400L, P(&config), (long)sizeof(config), 0L);
	FAIL("request too early", 22, 368, REQUEST, 0L, 1L, PRIORITY(4));
	OK("workq open", 0, 367, 0L);
	FAIL("request, no priority", 22, 368, REQUEST, 0L, 1L, 0L);
	FAIL("request, no thread", 22, 368, REQUEST, 0L, 0L, PRIORITY(4));
	OK("manager priority", 0, 368, 0x80L, 0L, PRIORITY(5), 0L);

	pool_start(1);
	OK("request", 0, 368, REQUEST, 0L, 1L, PRIORITY(5));
	check("thread runs", wait_for(&pool_left, 1), 1);
	check("flags", pool.flags, 0x244005);
	check("stack", pool.self - pool.stack, WORKQ_STACK);
	check("sp", pool.sp, pool.self);
	check("data", pool.data, pool.self + TSD_OFFSET);
	check("port", pool.port != 0, 1);
	check("not to be stopped", pool.narrow, 0);
	check("can reset its override", pool.override, 0);
	msleep(20);
	OK("request", 0, 368, REQUEST, 0L, 1L, PRIORITY(2));
	check("thread runs", wait_for(&pool_left, 2), 2);
	check("flags", pool.flags, 0x64002);
	check("data stays", pool.data, pool.self + TSD_OFFSET);

	pool_start(2);
	OK("request, overcommit", 0, 368, REQUEST, 0L, 3L, PRIORITY(4) | OVERCOMMIT);
	check("three at once", wait_for(&pool_left, 3), 3);
	pool_start(3);
	OK("request two", 0, 368, REQUEST, 0L, 2L, PRIORITY(4));
	check("one makes room", wait_for(&pool_left, 2), 2);
	pool_start(0);
	OK("request many", 0, 368, REQUEST, 0L, 500L, PRIORITY(3));
	OK("request many", 0, 368, REQUEST, 0L, 500L, PRIORITY(6));
	check("many threads", wait_for(&pool_left, 1000), 1000);

	/* After five seconds without a request */
	msleep(5300);
	check("idle threads end", pool_ended > 0, 1);
	check("flags", pool.flags, 0x64004);
	OK("request again", 0, 368, REQUEST, 0L, 1L, PRIORITY(4));
	check("thread runs", wait_for(&pool_left, 1001), 1001);
}

static void test_macos11(void)
{
	int pid;

	section("calls of macOS 11");
	test_at_calls();
	test_guards();
	test_macos11_calls();
	section("threads of macOS 11");
	test_ulock_shared();
	/* This process has registered in the other way */
	pid = do_fork();
	if (!pid) {
		int before = failures, count = checks;

		test_macos11_threads();
		test_ulock();
		test_macos11_workq();
		do_exit(failures != before ? 1 : checks - count > 100 ? 2 : 3);
	}
	check("threads", wait_child(pid), 2 << 8);
}
