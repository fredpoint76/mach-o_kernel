// SPDX-License-Identifier: GPL-2.0
/*
 * Exercise the Mach traps as an i386, x86_64 or arm64 program for Mac OS X does.
 *
 * No libc and no kernel headers: every number here is Darwin's.
 */
typedef unsigned char u8;
typedef unsigned long long u64;
typedef unsigned int u32;
typedef int s32;

extern unsigned long trap_rval2;
static long (*trap)(long nr, ...);

#define P(x)		((long)(x))
#define ARRAY_SIZE(x)	(sizeof(x) / sizeof((x)[0]))
/* A 64-bit value in a message */
#define L64(x)		(u32)(x), (u32)((unsigned long long)(x) >> 32)
#define GET64(p)	((p)[0] | (unsigned long long)(p)[1] << 32)

#ifdef __aarch64__
#define PAGE		16384
#define CPU_TYPE	0x100000c
#define relax()		asm volatile("yield")
#else
#define PAGE		4096
#define CPU_TYPE	7
#define relax()		asm volatile("pause")
#endif

/*
 * OOL is a descriptor of out-of-line memory, and ADDR an address or a size in
 * the memory requests.
 */
#ifdef __i386__
long trap_int80(long nr, ...);
long trap_int81(long nr, ...);
long trap_sysenter(long nr, ...);
#define UNIX_TRAP	trap_int80
#define MACH_NR(nr)	(-(nr))
#define UNIX_NR(nr)	(nr)
#define OOL(address, size, flags) P(address), size, flags
#define OOL_ADDRESS(p)	((p)[0])
#define OOL_SIZE(p)	((p)[1])
#define OOL_FLAGS(p)	((p)[2])
#define OOL_WORDS	3
#define ADDR(x)		(u32)(x)
#define GET_ADDR(p)	((p)[0])
enum { VM_ALLOCATE = 3801, VM_DEALLOCATE, VM_PROTECT, VM_INHERIT, VM_COPY = 3808, VM_OVERWRITE,
       VM_REGION = 3824, VM_READ = 3805, VM_MSYNC = 3810, VM_MAP = 3812,
       ENTRY = 3825, PURGABLE = 3830, VM_REMAP = 3814 };
#define ADDR_WORDS	1
#define FREE		0x50000000UL
/* The other ways into the kernel have global variables */
#define THREAD_TRAP	trap_int81
#else
#ifdef __aarch64__
long trap_svc(long nr, ...);
#define UNIX_TRAP	trap_svc
#define MACH_NR(nr)	(-(nr))
#define UNIX_NR(nr)	(nr)
#else
long trap_syscall(long nr, ...);
#define UNIX_TRAP	trap_syscall
#define MACH_NR(nr)	(0x1000000 + (nr))
#define UNIX_NR(nr)	(0x2000000 + (nr))
#endif
#define OOL(address, size, flags) L64(P(address)), flags, size
#define OOL_ADDRESS(p)	GET64(p)
#define OOL_SIZE(p)	((p)[3])
#define OOL_FLAGS(p)	((p)[2])
#define OOL_WORDS	4
#define ADDR(x)		L64((unsigned long)(x))
#define GET_ADDR(p)	GET64(p)
enum { VM_ALLOCATE = 4800, VM_DEALLOCATE, VM_PROTECT, VM_INHERIT, VM_COPY = 4807, VM_OVERWRITE,
       VM_REGION = 4816, VM_READ = 4804, VM_MSYNC = 4809, VM_MAP = 4811,
       ENTRY = 4817, PURGABLE, VM_REMAP = 4813 };
#define ADDR_WORDS	2
#define FREE		0x500000000UL
#define THREAD_TRAP	trap_simple
#endif
#define MACH(nr, ...)	trap(MACH_NR(nr), ##__VA_ARGS__, 0L, 0L, 0L, 0L)
#define UNIX(nr, ...)	UNIX_TRAP(UNIX_NR(nr), ##__VA_ARGS__, 0L, 0L, 0L, 0L)

enum { SEND = 0, RECEIVE = 1, SEND_ONCE = 2, PORT_SET = 3, DEAD_NAME = 4 };
#define TYPE(right)	(1U << (16 + (right)))
enum { MOVE_RECEIVE = 16, MOVE_SEND, MOVE_SEND_ONCE, COPY_SEND, MAKE_SEND, MAKE_SEND_ONCE };
#define COMPLEX		0x80000000U
enum { SEND_MSG = 1, RCV_MSG = 2, RCV_LARGE = 4, SEND_TIMEOUT = 0x10, RCV_TIMEOUT = 0x100 };

struct msg {
	u32	bits, size, remote, local, reserved, id;
	u32	body[250];
};

struct timeval {
	long	sec;
	int	usec;
};

static const char *variant;
static int failures, checks;

static void put(const char *s)
{
	long n = 0;

	while (s[n])
		n++;
	UNIX(4, 1L, P(s), n);
}

static void put_num(unsigned long v, unsigned int base)
{
	char buf[24], *p = buf + sizeof(buf) - 1;

	*p = 0;
	do
		*--p = "0123456789abcdef"[v % base];
	while (v /= base);
	put(base == 16 ? "0x" : "");
	put(p);
}

static void check(const char *name, unsigned long got, unsigned long want)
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

#ifndef __aarch64__
/* gcc needs it for initializers */
void *memset(void *p, int c, __SIZE_TYPE__ n)
{
	u8 *d = p;

	while (n--)
		*d++ = c;
	return p;
}
#endif

static int do_fork(void)
{
	int pid = UNIX(2);

	return trap_rval2 ? 0 : pid;
}

static void do_exit(int code)
{
	UNIX(1, (long)code);
}

static int wait_for(int pid)
{
	int status = -1;

	UNIX(7, (long)pid, P(&status), 0L, 0L);
	return status;
}

static u32 task, reply_port;

#ifndef __i386__
#define trap_simple(...) trap_simple_(__VA_ARGS__, 0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L)
#define trap_simple_(nr, a, b, c, d, e, f, g, h, ...) trap_simple8(nr, a, b, c, d, e, f, g, h)
static long trap_simple8(long nr, long a, long b, long c, long d, long e, long f, long g, long h);

/* What the message is sent to */
#define TO_KERNEL	0x200000000L
#define TO_QUEUE	0x400000000L
#define TO_ANY		0x800000000L
#define VECTOR		0x100000000L
#define PAIR(low, high)	((long)((u32)(low) | (u64)(u32)(high) << 32))

/* mach_msg2_trap(), as mach_msg() does since macOS 13: the header is not read */
static u32 mach_msg2(void *data, long option, const struct msg *msg, u32 send, u32 rcv,
		     u32 port, u32 timeout)
{
	u32 count = option & SEND_MSG && msg->bits & COMPLEX ? msg->body[0] : 0;

	return trap_simple(MACH_NR(47), P(data), option, PAIR(msg->bits, send),
			   PAIR(msg->remote, msg->local), PAIR(msg->reserved, msg->id),
			   PAIR(count, port), PAIR(rcv, 0), (long)timeout);
}
#endif

static u32 mach_msg(void *msg, u32 option, u32 send, u32 rcv, u32 port, u32 timeout)
{
#ifdef MSG2
	/* Null and the like: this program can't read the header either */
	if (P(msg) > 0 && P(msg) < PAGE)
		return MACH(31, P(msg), (long)option, (long)send, (long)rcv, (long)port,
			    (long)timeout, 0L);
	return mach_msg2(msg, option | TO_QUEUE, msg, send, rcv, port, timeout);
#else
	return MACH(31, P(msg), (long)option, (long)send, (long)rcv, (long)port, (long)timeout, 0L);
#endif
}

/*
 * A request to the kernel, with a port in it if @disposition is not 0. The
 * results are in reply.body after the NDR record and the return value.
 */
static struct msg reply;

static s32 rpc_port(u32 port, u32 id, u32 disposition, u32 right, u32 nr, const u32 *args)
{
	u32 *p = reply.body, i, err;

	reply.bits = COPY_SEND | MAKE_SEND_ONCE << 8;
	if (disposition) {
		reply.bits |= COMPLEX;
		*p++ = 1;
		*p++ = right;
		*p++ = 0;
		*p++ = disposition << 16;
	}
	if (nr) {
		*p++ = 0;
		*p++ = 1;
	}
	for (i = 0; i < nr; i++)
		*p++ = args[i];
	reply.remote = port;
	reply.local = reply_port;
	reply.id = id;
	err = mach_msg(&reply, SEND_MSG | RCV_MSG, P(p) - P(&reply), sizeof(reply), reply_port, 0);
	if (err)
		return err;
	if (reply.id != id + 100 || reply.local != reply_port || reply.remote)
		return -1;
	return reply.bits & COMPLEX ? 0 : reply.body[2];
}

#define RPC(port, id, ...) ({					\
	const u32 args_[] = { __VA_ARGS__ };			\
	rpc_port(port, id, 0, 0, ARRAY_SIZE(args_), args_);	\
})
#define RPC_RIGHT(port, id, disposition, right, ...) ({		\
	const u32 args_[] = { __VA_ARGS__ };			\
	rpc_port(port, id, disposition, right, ARRAY_SIZE(args_), args_); \
})
#define RESULT(n)	(reply.body[3 + (n)])
#define RESULT_ADDR	GET_ADDR(&reply.body[3])
#define RESULT_PORT	(reply.body[1])

static u32 port_type(u32 name)
{
	return RPC(task, 3201, name) ? 0 : RESULT(0);
}

static u32 port_refs(u32 name, u32 right)
{
	return RPC(task, 3207, name, right) ? ~0U : RESULT(0);
}

static u32 new_port(void)
{
	return RPC(task, 3204, RECEIVE) ? 0 : RESULT(0);
}

static u32 new_semaphore(int value)
{
	return RPC(task, 3418, 0, value) ? 0 : RESULT_PORT;
}

/* On a semaphore that nobody signals: this also tests timeouts */
static u32 never;

static void msleep(int ms)
{
	if (!never)
		never = new_semaphore(0);
	check("sleep", MACH(38, (long)never, ms / 1000L, ms % 1000 * 1000000L), 49);
}

/* A message without rights but the one it is sent to */
static u32 send_simple(u32 port, u32 disposition, u32 id, u32 option, u32 timeout)
{
	struct msg msg = { .bits = disposition, .remote = port, .id = id, .body = { id } };

	return mach_msg(&msg, SEND_MSG | option, 28, 0, 0, timeout);
}

static struct msg in;
static u32 task_clock;

/* The last word of the audit trailer that comes after a message */
#define PID_VERSION	(in.body[(in.size - 24) / 4 + 12])
enum { RCV_AUDIT = 3 << 24 };

static u32 receive(u32 port, u32 option, u32 size, u32 timeout)
{
	in.id = 0;
	return mach_msg(&in, RCV_MSG | option, 0, size, port, timeout);
}

static void test_self(void)
{
	u32 thread = MACH(27), host = MACH(29), info[2] = {}, port;

	check("task_self again", MACH(28), task);
	check("task_self type", port_type(task), TYPE(SEND));
	check("thread_self", thread && thread != task && thread != host, 1);
	check("thread_self again", MACH(27), thread);
	check("pthread_kill", UNIX(328, (long)thread, 0L), 0);
	check("pthread_kill, not a thread", UNIX(328, (long)task, 0L), 3);
	check("pthread_kill, no port", UNIX(328, 0x7777L, 0L), 3);
	check("thread_self refs", port_refs(thread, SEND), 2);
	check("host_self again", MACH(29), host);
	port = MACH(26);
	check("mach_reply_port", port_type(port), TYPE(RECEIVE));
	check("mach_reply_port again", (u32)MACH(26) != port, 1);
	check("timebase", MACH(89, P(info)), 0);
	check("timebase numerator", info[0], 1);
	check("timebase denominator", info[1], 1);
	check("timebase, bad address", MACH(89, 1L), 5);
#ifdef __i386__
	check("unknown trap", MACH(120), 4);
#else
	check("unknown trap", MACH(120), 0x10000003);
#endif
}

static void set_thread_data(unsigned long address)
{
#ifdef __aarch64__
	register long x0 asm("x0") = address;
	register long x3 asm("x3") = 2;
	register long x16 asm("x16") = 0x80000000L;

	asm volatile("svc #0x80" : "+r" (x0) : "r" (x3), "r" (x16) : "x1", "memory", "cc");
#elif defined(__i386__)
	long ax;

	asm volatile("push %1; push $0; int $0x82; add $8, %%esp"
		     : "=a" (ax) : "r" (address), "0" (3) : "edx", "ecx", "memory", "cc");
#else
	long ax;

	asm volatile("syscall"
		     : "=a" (ax) : "D" (address), "0" (0x3000003L)
		     : "rdx", "rcx", "r11", "memory", "cc");
#endif
}

static u64 result64(unsigned int i)
{
	return RESULT(i) | (u64)RESULT(i + 1) << 32;
}

static void test_thread_identifier(unsigned long queue)
{
	static u32 data[4] __attribute__((aligned(8)));
	u32 thread = MACH(27);

	set_thread_data(P(data));
	check("thread identifier", RPC(thread, 3612, 4, 6), 0);
	check("thread identifier, count", RESULT(0), 6);
	check("thread identifier, id", result64(1), UNIX(372));
	check("thread identifier, not null", result64(1) != 0, 1);
	check("thread identifier, handle", result64(3), P(data));
	check("thread identifier, queue", result64(5), P(data) + queue);
	set_thread_data(0);
	check("thread identifier again", RPC(thread, 3612, 4, 12), 0);
	check("thread identifier, no handle", result64(3), 0);
	check("thread identifier, too short", RPC(thread, 3612, 4, 5), 4);
	check("thread priorities", RPC(thread, 3612, 10, 5), 0);
	check("thread priorities, count", RESULT(0), 5);
	check("thread priorities, base", RESULT(2), 31);
	check("thread, round robin", RPC(thread, 3612, 11, 5), 28);
	check("thread, first in first out", RPC(thread, 3612, 12, 5), 28);
}

/* Times, sizes and counts of the process */
#ifdef __aarch64__
enum { TASK_BASIC = 18 };
#else
enum { TASK_BASIC = 5 };
#endif

static void test_task_info(void)
{
	u64 user, system;

	check("task_info", RPC(task, 3405, TASK_BASIC, 10), 0);
	check("task_info, count", RESULT(0), 10);
	check("task_info, not suspended", RESULT(1), 0);
	check("task_info, resident", result64(4) > PAGE && result64(4) <= result64(2), 1);
	check("task_info, size", result64(2) % PAGE, 0);
	check("task_info, policy", RESULT(10), 1);
	check("task_info, 32 bits", RPC(task, 3405, 4, 8), 0);
	check("task_info, 32 bits, count", RESULT(0), 8);
	check("task_info, 32 bits, resident", RESULT(3) > PAGE && RESULT(3) <= RESULT(2), 1);
	check("task_info, 32 bits, policy", RESULT(8), 1);
	check("task_info, most", RPC(task, 3405, 6, 8), 0);
	check("task_info, too short", RPC(task, 3405, TASK_BASIC, 9), 4);
	check("task_info, unknown", RPC(task, 3405, 99, 32), 4);
	check("task_info of a thread", RPC(MACH(27), 3405, TASK_BASIC, 10), 4);
	check("task_info, times", RPC(task, 3405, 1, 8), 0);
	user = result64(1);
	system = result64(3);
	check("task_info, times, total", user >= result64(5) && system >= result64(7), 1);
	check("task_info, has run", user + system > 0, 1);
	check("task_info, threads", RPC(task, 3405, 3, 4), 0);
	check("task_info, threads, times", RESULT(2) < 1000000 && RESULT(4) < 1000000, 1);
	check("task_info, events", RPC(task, 3405, 2, 8), 0);
	check("task_info, faults", RESULT(1) > 0 && RESULT(8) > 0, 1);
}

/* What came after Lion, and the identity */
static void test_task_info_new(void)
{
	static const u8 sizes[][2] = {
		{ 36, 36 }, { 37, 36 }, { 38, 38 }, { 42, 42 }, { 83, 42 },
		{ 84, 84 }, { 86, 86 }, { 87, 87 }, { 88, 87 }, { 89, 89 }, { 100, 89 },
	};
	u32 i, bad = 0;
	u64 resident;

	check("task_info 20", RPC(task, 3405, 20, 12), 0);
	check("task_info 20, count", RESULT(0), 12);
	resident = result64(3);
	check("task_info 20, resident", resident > PAGE && resident <= result64(1), 1);
	check("task_info 20, most", result64(5) >= resident, 1);
	check("task_info 20, times", RESULT(8) < 1000000 && RESULT(10) < 1000000, 1);
	check("task_info 20, policy", RESULT(11), 1);
	check("task_info 20, not suspended", RESULT(12), 0);
	check("task_info 20, too short", RPC(task, 3405, 20, 11), 4);

	check("task_info 22, too short", RPC(task, 3405, 22, 35), 4);
	for (i = 0; i < ARRAY_SIZE(sizes); i++)
		bad += RPC(task, 3405, 22, sizes[i][0]) || RESULT(0) != sizes[i][1];
	check("task_info 22, sizes", bad, 0);
	check("task_info 22", RPC(task, 3405, 22, 87), 0);
	check("task_info 22, regions", RESULT(3) > 1 && RESULT(3) < 1000, 1);
	check("task_info 22, page", RESULT(4), PAGE);
	check("task_info 22, resident", result64(5), result64(13) + result64(17));
	check("task_info 22, internal", result64(13) > 0, 1);
	check("task_info 22, most", result64(7) >= result64(5), 1);
	check("task_info 22, footprint", result64(37), result64(13) + result64(31));
	check("task_info 22, addresses", result64(41) > P(&reply), 1);
	check("task_info 23", RPC(task, 3405, 23, 36), 0);

	check("task_info 28", RPC(task, 3405, 28, 1), 0);
	check("task_info 28, 64 bits", RESULT(1), sizeof(long) == 8 ? 3 : 0);
#ifdef __aarch64__
	check("task_info 5, for 32 bits", RPC(task, 3405, 5, 10), 0);
	check("task_info 5, count", RESULT(0), 8);
#else
	check("task_info 18, only on arm64", RPC(task, 3405, 18, 10), 4);
#endif
	/* This program has no dynamic linker */
	check("task_info 17", RPC(task, 3405, 17, 5), 0);
	check("task_info 17, count", RESULT(0), 5);
	check("task_info 17, address", result64(1) | result64(3), 0);
	check("task_info 17, 64 bits", RESULT(5), sizeof(long) == 8);
	check("task_info 17, first form", RPC(task, 3405, 17, 4), 0);
	check("task_info 17, first count", RESULT(0), 4);
	check("task_info 17, too short", RPC(task, 3405, 17, 3), 4);
	check("task_info 16, not known", RPC(task, 3405, 16, 5), 4);

	check("task_info 13", RPC(task, 3405, 13, 2), 0);
	check("task_info 13, user and group", RESULT(1) == UNIX(25) && RESULT(2) == UNIX(43), 1);
	check("task_info 15", RPC(task, 3405, 15, 8), 0);
	check("task_info 15, audit user", RESULT(1), -1U);
	check("task_info 15, effective", RESULT(2) == UNIX(25) && RESULT(3) == UNIX(43), 1);
	check("task_info 15, real", RESULT(4) == UNIX(24) && RESULT(5) == UNIX(47), 1);
	check("task_info 15, process", RESULT(6), UNIX(20));
	check("task_info 15, version of the pid", RESULT(8) != 0, 1);
	check("task_info 15, too short", RPC(task, 3405, 15, 7), 4);
}

static void test_host_statistics(void)
{
	const u32 host = MACH(29);
	u32 i, idle, pages, free, total;

	check("memory", RPC(host, 219, 4, 24), 0);
	check("memory, count", RESULT(0), 24);
	free = RESULT(1);
	pages = RESULT(1) + RESULT(2) + RESULT(3) + RESULT(4);
	check("memory, free", free > 0 && RESULT(4) > 0, 1);
	check("memory, faults", result64(13) > 0, 1);
	check("memory, too short", RPC(host, 219, 4, 23), 5);
	check("memory, 32 bits", RPC(host, 216, 2, 15), 0);
	check("memory, 32 bits, count", RESULT(0), 15);
	total = RESULT(1) + RESULT(2) + RESULT(3) + RESULT(4);
	check("memory, same size", total, pages);
	check("memory, 32 bits, faults", RESULT(9) > 0, 1);
	check("memory, first layout", RPC(host, 219, 2, 13), 0);
	check("memory, first layout, count", RESULT(0), 12);
	check("memory, second layout", RPC(host, 216, 2, 14), 0);
	check("memory, second layout, count", RESULT(0), 14);
	check("memory, 64 bits in the old request", RPC(host, 216, 4, 24), 4);
	check("host_info, memory", RPC(host, 200, 1, 12), 0);
	check("memory, all of it", pages, (RESULT(11) | (u64)RESULT(12) << 32) / PAGE);

	check("processors", RPC(host, 216, 3, 4), 0);
	check("processors, count", RESULT(0), 4);
	for (i = total = 0; i < 4; i++)
		total += RESULT(1 + i);
	idle = RESULT(3);
	check("processors, have run", total > 0, 1);
	msleep(100);
	RPC(host, 216, 3, 4);
	check("processors, idle", RESULT(3) >= idle, 1);
	for (i = 0; i < 4; i++)
		total -= RESULT(1 + i);
	/* 100 ms for each, in units of 10 ms */
	check("processors, unit", -total >= 5 && -total <= 2000, 1);
	check("load", RPC(host, 216, 1, 6), 0);
	check("load, count", RESULT(0), 6);
	check("load, rest", RESULT(4) > 0, 1);
	check("load, too short", RPC(host, 216, 1, 5), 5);
	check("statistics, unknown", RPC(host, 219, 77, 40), 4);
}

static void test_ports(void)
{
	u32 port = new_port(), dead, other;

	check("type", port_type(port), TYPE(RECEIVE));
	check("insert_right", RPC_RIGHT(task, 3214, MAKE_SEND, port, port), 0);
	check("insert_right again", RPC_RIGHT(task, 3214, MAKE_SEND, port, port), 0);
	check("insert_right, other name", RPC_RIGHT(task, 3214, MAKE_SEND, port, 0x5003), 21);
	check("insert_right, name in use", RPC_RIGHT(task, 3214, MAKE_SEND_ONCE, port, task), 13);
	check("insert_right, no right", RPC_RIGHT(task, 3214, MAKE_SEND, 0, 0x5003), 20);
	check("insert_right, chosen name", RPC_RIGHT(task, 3214, MAKE_SEND_ONCE, port, 0x5003), 0);
	check("type of send-once", port_type(0x5003), TYPE(SEND_ONCE));
	check("type of both", port_type(port), TYPE(SEND) | TYPE(RECEIVE));
	check("send refs", port_refs(port, SEND), 2);
	check("receive refs", port_refs(port, RECEIVE), 1);
	check("send-once refs", port_refs(port, SEND_ONCE), 0);
	check("mod_refs", RPC(task, 3208, port, SEND, 3), 0);
	check("mod_refs result", port_refs(port, SEND), 5);
	check("mod_refs, too few", RPC(task, 3208, port, SEND, -6), 18);
	check("mod_refs, too many", RPC(task, 3208, port, SEND, 0x10000), 19);
	check("mod_refs, most", RPC(task, 3208, port, SEND, 0xfffe - 5), 0);
	check("mod_refs, one more", RPC(task, 3208, port, SEND, 1), 19);
	check("mod_refs, back", RPC(task, 3208, port, SEND, 5 - 0xfffe), 0);
	check("mod_refs, wrong right", RPC(task, 3208, port, DEAD_NAME, 1), 17);
	check("mod_refs, bad right", RPC(task, 3208, port, 9, 1), 18);
	check("deallocate", RPC(task, 3206, port), 0);
	check("deallocate result", port_refs(port, SEND), 4);

	/* Dropping a send-once right sends a notification */
	check("deallocate send-once", RPC(task, 3206, 0x5003), 0);
	check("send-once notification", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("send-once notification id", in.id, 71);
	check("send-once notification size", in.size, 24);
	check("send-once notification bits", in.bits, MOVE_SEND_ONCE << 8);

	check("receive right off", RPC(task, 3208, port, RECEIVE, -1), 0);
	check("dead name", port_type(port), TYPE(DEAD_NAME));
	check("dead name refs", port_refs(port, DEAD_NAME), 4);
	check("dead name, most refs", RPC(task, 3208, port, DEAD_NAME, 0xffff - 4), 0);
	check("dead name, one more", RPC(task, 3208, port, DEAD_NAME, 1), 19);
	check("dead name, back", RPC(task, 3208, port, DEAD_NAME, 4 - 0xffff), 0);
	check("send to a dead name", send_simple(port, COPY_SEND, 1, 0, 0), 0x10000003);
	check("destroy", RPC(task, 3205, port), 0);
	check("destroy again", RPC(task, 3205, port), 15);
	check("type of nothing", RPC(task, 3201, port), 15);
	check("deallocate nothing", RPC(task, 3206, port), 15);
	check("deallocate null", RPC(task, 3206, 0), 0);

	check("allocate dead name", RPC(task, 3204, DEAD_NAME), 0);
	dead = RESULT(0);
	check("type of dead name", port_type(dead), TYPE(DEAD_NAME));
	check("free dead name", RPC(task, 3206, dead), 0);
	check("allocate, bad right", RPC(task, 3204, 7), 18);
	check("deallocate a receive right", RPC(task, 3206, reply_port), 17);
	other = new_port();
	check("destroy receive right", RPC(task, 3205, other), 0);
}

static void test_messages(void)
{
	u32 port = new_port(), other = new_port(), i, err;
	struct msg msg;

	/* A right for the reply, and data */
	msg = (struct msg){ .bits = MAKE_SEND | MAKE_SEND_ONCE << 8, .remote = port,
			    .local = other, .id = 1234, .body = { 5, 6, 7 } };
	check("send", mach_msg(&msg, SEND_MSG, 36, 0, 0, 0), 0);
	/* 3 is all of the audit trailer */
	check("receive", receive(port, 3 << 24, sizeof(in), 0), 0);
	check("received bits", in.bits, MOVE_SEND_ONCE | MOVE_SEND << 8);
	check("received size", in.size, 36);
	check("received port", in.local, port);
	check("received id", in.id, 1234);
	check("received data", in.body[2], 7);
	check("reply right", port_type(in.remote), TYPE(SEND_ONCE));
	check("trailer type", in.body[3], 0);
	check("trailer size", in.body[4], 52);
	check("trailer sequence", in.body[5], 0);
	check("trailer pid", in.body[13], UNIX(20));
	check("trailer, no audit user", in.body[8], -1U);
	check("trailer, version of the pid", RPC(task, 3405, 15, 8) ?: RESULT(8), in.body[15]);
	check("trailer, no session", in.body[14], 0);
	check("reply", send_simple(in.remote, MOVE_SEND_ONCE, 9, 0, 0), 0);
	check("reply uses the right", port_type(in.remote), 0);
	check("receive reply", receive(other, 0, sizeof(in), 0), 0);
	check("receive reply id", in.id, 9);
	check("no send right left", port_type(port), TYPE(RECEIVE));

	/* Errors */
	check("receive, timeout", receive(port, RCV_TIMEOUT, sizeof(in), 20), 0x10004003);
	check("receive, bad name", receive(0x7777, 0, sizeof(in), 0), 0x10004002);
	check("receive, send right", receive(task, 0, sizeof(in), 0), 0x10004002);
	check("send, too small", mach_msg(&msg, SEND_MSG, 20, 0, 0, 0), 0x10000008);
	check("send, bad address", mach_msg((void *)4, SEND_MSG, 24, 0, 0, 0), 0x10000002);
	check("send, no right", send_simple(port, COPY_SEND, 1, 0, 0), 0x10000003);
	check("send, null", send_simple(0, COPY_SEND, 1, 0, 0), 0x10000003);
	check("send, bad disposition", send_simple(port, 5, 1, 0, 0), 0x10000010);
	msg.local = 0x7777;
	check("send, bad reply", mach_msg(&msg, SEND_MSG, 36, 0, 0, 0), 0x10000009);
	check("send, bad reply, no change", port_type(port), TYPE(RECEIVE));

	/* Too large, with and without a second chance */
	send_simple(port, MAKE_SEND, 1, 0, 0);
	check("receive, too large", receive(port, RCV_LARGE, 30, 0), 0x10004004);
	check("receive, size needed", in.size, 28);
	check("receive, exact size", receive(port, RCV_LARGE, 36, 0), 0);
	send_simple(port, MAKE_SEND, 2, 0, 0);
	check("receive, lost", receive(port, 0, 32, 0), 0x10004004);
	check("receive, lost header", in.id, 2);
	check("receive, lost size", in.size, 24);
	check("receive, empty", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0x10004003);

	/* The limit, and the message given back */
	for (i = 0; i < 5; i++)
		check("fill", send_simple(port, MAKE_SEND, i, SEND_TIMEOUT, 0), 0);
	msg = (struct msg){ .bits = MAKE_SEND | MAKE_SEND << 8, .remote = port,
			    .local = other, .id = 77 };
	err = mach_msg(&msg, SEND_MSG | SEND_TIMEOUT, 24, 0, 0, 10);
	check("send, full", err, 0x10000004);
	check("send, given back", msg.bits, MOVE_SEND | MOVE_SEND << 8);
	check("send, given back port", msg.remote, port);
	check("send, given back right", port_refs(port, SEND), 1);
	check("receive one", receive(port, 0, sizeof(in), 0), 0);
	check("receive one, id", in.id, 0);
	check("send again", mach_msg(&msg, SEND_MSG | SEND_TIMEOUT, 24, 0, 0, 0), 0);
	for (i = 1; i < 5; i++)
		receive(port, 0, sizeof(in), 0);
	check("receive last", receive(port, 0, sizeof(in), 0), 0);
	check("receive last, id", in.id, 77);
	check("receive last, reply", in.remote, other);

	RPC(task, 3205, port);
	RPC(task, 3205, other);
}

static void test_complex(void)
{
	u32 port = new_port(), carried = new_port(), other = new_port(), i;
	static u8 data[10000];
	struct msg msg = {
		.bits = MAKE_SEND | COMPLEX, .remote = port, .id = 1,
		.body = {
			2,
			carried, 0, MOVE_RECEIVE << 16,
			OOL(data, sizeof(data), 1 << 24 | 1 << 8),
			0xabcd,
		},
	};
	const u32 size = 24 + 4 * (5 + OOL_WORDS);
	const u8 *mapped;

	for (i = 0; i < sizeof(data); i++)
		data[i] = i * 7;
	check("carried port", send_simple(carried, MAKE_SEND, 55, 0, 0), 0);
	check("send complex", mach_msg(&msg, SEND_MSG, size, 0, 0, 0), 0);
	check("right gone", port_type(carried), 0);
	check("receive complex", receive(port, 0, sizeof(in), 0), 0);
	check("complex bits", in.bits, COMPLEX | MOVE_SEND << 8);
	check("complex message size", in.size, size);
	check("complex data", in.body[4 + OOL_WORDS], 0xabcd);
	check("complex right", port_type(in.body[1]), TYPE(RECEIVE));
	check("complex disposition", in.body[3], MOVE_RECEIVE << 16);
	check("complex size", OOL_SIZE(&in.body[4]), sizeof(data));
	/* The receiver has to free it, although the sender keeps its own */
	check("complex flags", OOL_FLAGS(&in.body[4]), 1 << 24 | 1 << 8 | 1);
	mapped = (u8 *)OOL_ADDRESS(&in.body[4]);
	check("out-of-line is a copy", mapped && mapped != data, 1);
	for (i = 0; mapped && i < sizeof(data) && mapped[i] == data[i]; i++)
		;
	check("out-of-line data", i, sizeof(data));
	check("free out-of-line", RPC(task, VM_DEALLOCATE, ADDR(mapped), ADDR(sizeof(data))), 0);
	carried = in.body[1];
	check("queue moves with the port", receive(carried, 0, sizeof(in), 0), 0);
	check("queue moves, id", in.id, 55);

	/* Errors take the rights along */
	msg.body[1] = 0x7777;
	check("bad right", mach_msg(&msg, SEND_MSG, size, 0, 0, 0), 0x1000000a);
	msg.body[1] = 0;
	msg.body[4] = 4;
	check("bad memory", mach_msg(&msg, SEND_MSG, size, 0, 0, 0), 0x1000000c);
	msg.body[4] = P(data);
	OOL_SIZE(&msg.body[4]) = 0x7fffffff;
	check("too much memory", mach_msg(&msg, SEND_MSG, size, 0, 0, 0), 0x1000000d);
	msg.body[0] = 0x20000000;
	check("too many descriptors", mach_msg(&msg, SEND_MSG, size, 0, 0, 0), 0x10000008);
	msg.body[0] = 1;
	msg.body[3] = 9 << 24;
	check("bad descriptor", mach_msg(&msg, SEND_MSG, size, 0, 0, 0), 0x1000000f);

	/* A port in its own queue, directly or through another */
	msg = (struct msg){ .bits = MAKE_SEND | COMPLEX, .remote = port, .id = 1,
			    .body = { 1, port, 0, MOVE_RECEIVE << 16 } };
	check("port in itself", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0x1000000a);
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	msg.remote = carried;
	check("port in another", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0);
	msg.bits = COPY_SEND | COMPLEX;
	msg.remote = port;
	msg.body[1] = carried;
	check("port in a circle", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0x1000000a);
	check("port not in a circle", port_type(carried), TYPE(RECEIVE));

	/* A long chain of ports in ports, freed at once */
	for (i = 0; i < 500; i++) {
		msg = (struct msg){ .bits = MAKE_SEND | COMPLEX, .remote = other, .id = 1,
				    .body = { 1, carried, 0, MOVE_RECEIVE << 16 } };
		if (mach_msg(&msg, SEND_MSG, 40, 0, 0, 0))
			break;
		carried = other;
		other = new_port();
	}
	check("chain of ports", i, 500);
	check("free the chain", RPC(task, 3205, carried), 0);
	check("chain is dead", port_type(port), TYPE(DEAD_NAME));
	RPC(task, 3205, port);
	RPC(task, 3205, other);
}

/* What a new process does before anything else */
static void start_task(void)
{
	never = 0;
	task = MACH(28);
	reply_port = MACH(26);
}

/* mach_ports_lookup(): an array, or three ports for macOS 14 */
static u32 lookup(u32 *names)
{
	u32 i, err = rpc_port(task, 3404, 0, 0, 0, 0);
	const u32 *array = (const u32 *)OOL_ADDRESS(&reply.body[1]);

	if (err)
		return err;
#ifdef MSG2
	if (reply.body[0] != 3 || reply.size != 24 + 4 + 3 * 12)
		return 100;
	for (i = 0; i < 3; i++) {
		names[i] = reply.body[1 + 3 * i];
		if (reply.body[3 + 3 * i] != MOVE_SEND << 16)
			return 101;
	}
#else
	if (OOL_SIZE(&reply.body[1]) != 3 || reply.body[3 + OOL_WORDS] != 3)
		return 100;
	for (i = 0; i < 3; i++)
		names[i] = array[i];
	return RPC(task, VM_DEALLOCATE, ADDR(array), ADDR(12));
#endif
	return 0;
}

/* Attributes of a port, and arrays of ports */
static void test_port_state(void)
{
	u32 port = new_port(), other = new_port(), set, *names, kept[3], i;
	u32 array[3];
	struct msg msg;

	check("get_context", RPC(task, 3228, port), 0);
	check("get_context, unset", RESULT(0) | RESULT(1), 0);
	check("set_context", RPC(task, 3229, port, 0x1234, 0x5678), 0);
	check("get_context", RPC(task, 3228, port), 0);
	check("get_context, low", RESULT(0), 0x1234);
	check("get_context, high", RESULT(1), 0x5678);
	check("set_context, send right", RPC(task, 3229, task, 1, 0), 17);
	check("set_context, null", RPC(task, 3229, 0, 1, 0), 17);
	check("set_context, bad name", RPC(task, 3229, 0x7777, 1, 0), 15);
	send_simple(port, MAKE_SEND, 1, 0, 0);
	/* What CoreFoundation asks for */
	send_simple(port, MAKE_SEND, 6, 0, 0);
	check("policy trailer", receive(port, 7 << 24, sizeof(in), 0), 0);
	check("policy trailer size", in.body[2], 68);
	check("policy trailer, pid", in.body[11], UNIX(20));
	check("policy trailer, result", in.body[16] | in.body[17], 0);
	check("context trailer", receive(port, 4 << 24, sizeof(in), 0), 0);
	check("context trailer, size", in.body[2], 60);
	check("context trailer, low", in.body[14], 0x1234);
	check("context trailer, high", in.body[15], 0x5678);

	RPC(task, 3205, port);
	port = new_port();
	send_simple(port, MAKE_SEND, 1, 0, 0);
	send_simple(port, MAKE_SEND, 1, 0, 0);
	send_simple(port, MAKE_SEND_ONCE, 1, 0, 0);
	RPC_RIGHT(task, 3214, MAKE_SEND_ONCE, port, 0x50003);
	RPC(task, 3204, PORT_SET);
	set = RESULT(0);
	RPC(task, 3226, port, set);
	receive(set, 0, sizeof(in), 0);
	check("receive_status", RPC(task, 3217, port, 2, 10), 0);
	check("receive_status, count", RESULT(0), 10);
	check("receive_status, sets", RESULT(1), 1);
	check("receive_status, sequence", RESULT(2), 1);
	check("receive_status, make-send count", RESULT(3), 2);
	check("receive_status, limit", RESULT(4), 5);
	check("receive_status, messages", RESULT(5), 2);
	check("receive_status, send-once", RESULT(6), 2);
	check("receive_status, send rights", RESULT(7), 1);
	check("receive_status, requests", RESULT(8) | RESULT(9) | RESULT(10), 0);
	receive(port, 0, sizeof(in), 0);
	receive(port, 0, sizeof(in), 0);
	RPC_RIGHT(task, 3213, MAKE_SEND_ONCE, port, port, 70, 9);
	RPC(task, 3217, port, 2, 10);
	check("receive_status, no message", RESULT(5), 0);
	check("receive_status, two send-once", RESULT(6), 2);
	check("receive_status, no send right", RESULT(7), 0);
	check("receive_status, no-senders request", RESULT(9), 1);
	check("set_mscount", RPC(task, 3210, port, 7), 0);
	RPC(task, 3217, port, 2, 10);
	check("set_mscount, result", RESULT(3), 7);
	check("set_mscount, send right", RPC(task, 3210, task, 7), 17);
	check("receive_status, too short", RPC(task, 3217, port, 2, 9), 5);
	check("receive_status, send right", RPC(task, 3217, task, 2, 10), 17);
	RPC(task, 3205, 0x50003);
	receive(port, 0, sizeof(in), 0);
	RPC(task, 3205, set);
	check("get_attributes", RPC(task, 3217, port, 1, 1), 0);
	check("get_attributes, count", RESULT(0), 1);
	check("get_attributes, limit", RESULT(1), 5);
	check("set_attributes", RPC(task, 3218, port, 1, 1, 7), 0);
	for (i = 0; i < 7; i++)
		check("fill to the limit", send_simple(port, MAKE_SEND, i, SEND_TIMEOUT, 0), 0);
	check("over the limit", send_simple(port, MAKE_SEND, i, SEND_TIMEOUT, 0), 0x10000004);
	check("set_attributes, too much", RPC(task, 3218, port, 1, 1, 1025), 18);
	check("set_attributes, nothing", RPC(task, 3218, port, 1, 0), 5);
	check("set_attributes, unknown", RPC(task, 3218, port, 9, 1, 1), 4);
	/* What HIToolbox sets for the port of the events */
	for (i = 4; i <= 6; i++) {
		check("set_attributes, priority", RPC(task, 3218, port, i, 0), 0);
		check("set_attributes, send right", RPC(task, 3218, task, i, 0), 17);
	}
	check("set_attributes, bad count", RPC(task, 3218, port, 1, 2, 1), -304);

	check("thread_policy", RPC(MACH(27), 3616, 1, 1, 31, 0), 0);
	check("thread_policy, bad count", RPC(MACH(27), 3616, 2, 1, 31, 0), 4);
	check("thread_policy, unknown", RPC(MACH(27), 3616, 3, 1, 31, 0), 28);

	/* Rights on two ports and none, taken along */
	RPC(task, 3205, port);
	port = new_port();
	array[0] = port;
	array[1] = 0;
	array[2] = other;
	msg = (struct msg){ .bits = MAKE_SEND | COMPLEX, .remote = other,
			    .body = { 1, OOL(array, 3, MAKE_SEND << 16 | 2 << 24) } };
	check("send ports", mach_msg(&msg, SEND_MSG, 28 + 4 * OOL_WORDS, 0, 0, 0), 0);
	check("receive ports", receive(other, 0, sizeof(in), 0), 0);
	names = (u32 *)OOL_ADDRESS(&in.body[1]);
	check("receive ports, count", OOL_SIZE(&in.body[1]), 3);
	check("receive ports, kind", OOL_FLAGS(&in.body[1]) & 0xffff0000, MOVE_SEND << 16 | 2 << 24);
	check("receive ports, first", names[0], port);
	check("receive ports, null", names[1], 0);
	check("receive ports, last", names[2], other);
	check("receive ports, rights", port_type(port), TYPE(SEND) | TYPE(RECEIVE));
	RPC(task, VM_DEALLOCATE, ADDR(names), ADDR(12));
	array[1] = 0x7777;
	check("send ports, bad one", mach_msg(&msg, SEND_MSG, 28 + 4 * OOL_WORDS, 0, 0, 0), 0x1000000a);
	OOL_SIZE(&msg.body[1]) = 0x40000001;
	check("send ports, too many", mach_msg(&msg, SEND_MSG, 28 + 4 * OOL_WORDS, 0, 0, 0), 0x1000000d);

	/* 32 ports, then the masks, behaviors and flavors that are in use */
	check("get_exception_ports", RPC(task, 3414, 0x7fe), 0);
	check("exception ports size", reply.size, 24 + 4 + 32 * 12 + 8 + 4 + 12);
	check("exception ports, ports", reply.body[0], 32);
	check("exception ports, no port", reply.body[1], 0);
	check("exception ports, count", reply.body[99], 1);
	check("exception ports, mask", reply.body[100], 0x7fe);
	check("get_exception_ports, nothing", RPC(task, 3414, 0), 0);
	check("exception ports, no count", reply.body[99], 0);
	check("get_exception_ports, bad mask", RPC(task, 3414, 1), 4);

	/* mach_ports_register() and mach_ports_lookup(), which a child inherits */
	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8 | COMPLEX, .remote = task,
			    .local = reply_port, .id = 3403,
			    .body = { 1, OOL(array, 2, COPY_SEND << 16 | 2 << 24), 0, 1, 2 } };
	array[1] = other;
	check("ports_register", mach_msg(&msg, SEND_MSG | RCV_MSG, 40 + 4 * OOL_WORDS, sizeof(msg),
					 reply_port, 0), 0);
	check("ports_register, id", msg.id, 3503);
	check("ports_register, result", msg.body[2], 0);
	names = kept;
	check("ports_lookup", lookup(names), 0);
	check("ports_lookup, first", names[0], port);
	check("ports_lookup, second", names[1], other);
	check("ports_lookup, third", names[2], 0);

	/* The same in the form of macOS 14, in another order */
	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8 | COMPLEX, .remote = task,
			    .local = reply_port, .id = 3403,
			    .body = { 3, other, 0, COPY_SEND << 16, port, 0, COPY_SEND << 16,
				      0, 0, COPY_SEND << 16 } };
	check("ports_register3", mach_msg(&msg, SEND_MSG | RCV_MSG, 64, sizeof(msg), reply_port,
					  0) ?: msg.body[2], 0);
	check("ports_lookup again", lookup(names), 0);
	check("ports_lookup again, ports", names[0] == other && names[1] == port && !names[2], 1);
	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8 | COMPLEX, .remote = task,
			    .local = reply_port, .id = 3403,
			    .body = { 2, other, 0, COPY_SEND << 16, port, 0, COPY_SEND << 16 } };
	check("ports_register3, too few", mach_msg(&msg, SEND_MSG | RCV_MSG, 52, sizeof(msg),
						   reply_port, 0) ?: msg.body[2], -304U);

	/* Those that are only kept */
	check("no debug port", RPC(task, 3409, 10) ?: RESULT_PORT, 0);
	check("set the debug port", RPC_RIGHT(task, 3410, COPY_SEND, other, 10), 0);
	check("debug port", RPC(task, 3409, 10) ?: RESULT_PORT, other);
	check("unset the debug port", RPC_RIGHT(task, 3410, COPY_SEND, 0, 10), 0);
	check("no debug port again", RPC(task, 3409, 10) ?: RESULT_PORT, 0);
	check("set the access port", RPC_RIGHT(task, 3410, COPY_SEND, other, 9), 0);
	check("set an unknown port", RPC_RIGHT(task, 3410, COPY_SEND, other, 12), 4);
	if (!do_fork()) {
		start_task();
		if (lookup(names))
			do_exit(1);
		if (RPC(task, 3409, 9) || !RESULT_PORT)
			do_exit(3);
		names[1] = names[0];
		do_exit(send_simple(names[1], COPY_SEND, 321, 0, 0) ? 2 : 0);
	}
	check("ports_lookup in a child", wait_for(-1), 0);
	receive(other, RCV_TIMEOUT, sizeof(in), 0);
	check("message of the child", in.id, 321);
	RPC(task, 3205, port);
	RPC(task, 3205, other);
}

static void test_memory(void)
{
	unsigned long address, fixed;

	check("vm_allocate", RPC(task, VM_ALLOCATE, ADDR(0), ADDR(3 * PAGE - 100), 1), 0);
	address = RESULT_ADDR;
	check("vm_allocate, zero", *(u32 *)(address + 2 * PAGE), 0);
#ifdef __i386__
	check("vm_allocate, from the bottom", address >> 28 && address < 0x40000000, 1);
#endif
	*(u32 *)(address + 2 * PAGE) = 5;
	check("vm_protect", RPC(task, VM_PROTECT, ADDR(address), ADDR(PAGE), 0, 1), 0);
	check("vm_protect, read only", UNIX(116, (long)address, 0L), 14);
	check("vm_protect, bad", RPC(task, VM_PROTECT, ADDR(address), ADDR(PAGE), 0, 0x40), 4);
	check("vm_protect, maximum", RPC(task, VM_PROTECT, ADDR(address), ADDR(PAGE), 1, 7), 0);
	check("vm_deallocate", RPC(task, VM_DEALLOCATE, ADDR(address), ADDR(PAGE)), 0);
	check("vm_protect, not mapped", RPC(task, VM_PROTECT, ADDR(address), ADDR(PAGE), 0, 1), 1);
	fixed = address + PAGE;
	check("vm_allocate, in use", RPC(task, VM_ALLOCATE, ADDR(fixed), ADDR(PAGE), 0), 3);
	check("vm_allocate, fixed", RPC(task, VM_ALLOCATE, ADDR(address), ADDR(PAGE), 0), 0);
	check("vm_allocate, fixed address", RESULT_ADDR, address);
	check("vm_allocate, overwrite",
	      RPC(task, VM_ALLOCATE, ADDR(address), ADDR(3 * PAGE), 0x4000), 0);
	check("vm_allocate, overwritten", *(u32 *)(address + 2 * PAGE), 0);
	check("vm_deallocate, all", RPC(task, VM_DEALLOCATE, ADDR(address), ADDR(3 * PAGE)), 0);
	check("vm_allocate, nothing", RPC(task, VM_ALLOCATE, ADDR(0), ADDR(0), 1), 0);
	check("vm_allocate, too much", RPC(task, VM_ALLOCATE, ADDR(0), ADDR(-2L * PAGE), 1), 3);
	check("vm_deallocate, overflow", RPC(task, VM_DEALLOCATE, ADDR(-(long)PAGE), ADDR(2 * PAGE)), 4);

	/* Aligned on 1 MB, shared with a child */
	check("vm_map", RPC_RIGHT(task, VM_MAP, COPY_SEND, 0, ADDR(0), ADDR(PAGE), ADDR(0xfffff), 1,
				  ADDR(0), 0, 3, 7, 0), 0);
	address = RESULT_ADDR;
	check("vm_map, aligned", address & 0xfffff, 0);
	if (!do_fork()) {
		*(u32 *)address = 99;
		do_exit(0);
	}
	wait_for(-1);
	check("vm_map, shared", *(u32 *)address, 99);
	check("vm_map, free", RPC(task, VM_DEALLOCATE, ADDR(address), ADDR(PAGE)), 0);
	check("vm_map, with an object",
	      RPC_RIGHT(task, VM_MAP, COPY_SEND, task, ADDR(0), ADDR(PAGE), ADDR(0), 1,
			ADDR(0), 0, 3, 7, 1), 29);
}

/* The requests with 64-bit addresses are for all programs */
#ifdef __i386__
#define LARGE	0x60000000UL
#else
#define LARGE	0x400000000UL
#endif

static void test_read(void)
{
	static u8 data[9000];
	const u8 *copy;
	u32 i;

	for (i = 0; i < sizeof(data); i++)
		data[i] = i * 5;
	check("vm_read", RPC(task, VM_READ, ADDR(data + 1), ADDR(8999)), 0);
	copy = (u8 *)OOL_ADDRESS(&reply.body[1]);
	check("vm_read, size", OOL_SIZE(&reply.body[1]), 8999);
	check("vm_read, count", reply.body[3 + OOL_WORDS], 8999);
	for (i = 0; i < 8999 && copy[i] == data[i + 1]; i++)
		;
	check("vm_read, data", i, 8999);
	RPC(task, VM_DEALLOCATE, ADDR(copy), ADDR(8999));
	check("vm_read, nothing", RPC(task, VM_READ, ADDR(data), ADDR(0)), 0);
	check("vm_read, nothing, address", OOL_ADDRESS(&reply.body[1]), 0);
	check("vm_read, not there", RPC(task, VM_READ, ADDR(PAGE), ADDR(8)), 1);
	check("vm_read, too large", RPC(task, VM_READ, ADDR(data), ADDR(0x7f000000)), 6);

	check("vm_msync", RPC(task, VM_MSYNC, ADDR(data), ADDR(sizeof(data)), 2), 0);
	check("vm_msync, contiguous", RPC(task, VM_MSYNC, ADDR(data), ADDR(8192), 0x22), 0);
	check("vm_msync, hole", RPC(task, VM_MSYNC, ADDR(FREE), ADDR(8192), 1), 0);
	check("vm_msync, hole, contiguous", RPC(task, VM_MSYNC, ADDR(FREE), ADDR(8192), 0x22), 1);
	check("vm_msync, both", RPC(task, VM_MSYNC, ADDR(data), ADDR(8192), 3), 4);
	/* A file, which memory that is shared has */
	RPC(task, VM_ALLOCATE, ADDR(0), ADDR(2 * PAGE), 1);
	copy = (u8 *)RESULT_ADDR;
	RPC_RIGHT(task, ENTRY, COPY_SEND, 0, L64(2 * PAGE), L64(P(copy)), 3);
	RPC(task, 3205, RESULT_PORT);
	check("vm_msync, file", RPC(task, VM_MSYNC, ADDR(copy), ADDR(2 * PAGE), 0x22), 0);
	RPC(task, VM_DEALLOCATE, ADDR(copy), ADDR(2 * PAGE));
}

static void test_region(void)
{
	/* After the object, which is null, and the NDR record */
	const u32 *info = &reply.body[7 + 2 * ADDR_WORDS];
	const u32 *address = &reply.body[6], *size = address + ADDR_WORDS;

	RPC(task, VM_ALLOCATE, ADDR(FREE), ADDR(3 * PAGE), 0);
	RPC(task, VM_PROTECT, ADDR(FREE + 2 * PAGE), ADDR(PAGE), 0, 1);
	check("region", RPC(task, VM_REGION, ADDR(FREE + 0x1234), 9, 9), 0);
	check("region, object", reply.body[1], 0);
	check("region, address", GET_ADDR(address), FREE);
	check("region, size", GET_ADDR(size), 2 * PAGE);
	check("region, count", info[-1], 9);
	check("region, protection", info[0] == 3 && info[1] == 7, 1);
	check("region, private", info[2] == 1 && !info[3], 1);
	check("region, other", info[4] | info[5] | info[6] | info[7] | info[8], 0);
	check("region, old name", RPC(task, VM_REGION, ADDR(FREE + 2 * PAGE), 10, 10), 0);
	check("region, next", GET_ADDR(address), FREE + 2 * PAGE);
	check("region, next, size", GET_ADDR(size), PAGE);
	check("region, next, protection", info[0], 1);
	check("region, old name, count", info[-1], 9);
	check("region, free before", RPC(task, VM_REGION, ADDR(FREE - 3 * PAGE), 9, 9), 0);
	check("region, after", GET_ADDR(address), FREE);
	check("region, extended", RPC(task, VM_REGION, ADDR(FREE), 11, 8), 0);
	check("region, extended, count", info[-1], 8);
	check("region, extended, private", info[7], 2 << 24);
	check("region, top", RPC(task, VM_REGION, ADDR(FREE), 12, 5), 0);
	check("region, top, private", info[4], 2);
	check("region, too short", RPC(task, VM_REGION, ADDR(FREE), 9, 8), 4);
	check("region, unknown", RPC(task, VM_REGION, ADDR(FREE), 8, 10), 4);
	check("region, nothing", RPC(task, VM_REGION, ADDR(-2L * PAGE), 9, 9), 1);
#ifdef __i386__
	check("vm_region", RPC(task, 3800, FREE, 10, 8), 0);
	check("vm_region, count", info[-1], 8);
	check("vm_region, protection", info[0], 3);
#endif
	RPC_RIGHT(task, ENTRY, COPY_SEND, 0, L64(PAGE), L64(FREE), 3);
	RPC(task, 3205, RESULT_PORT);
	check("region, shared", RPC(task, VM_REGION, ADDR(FREE), 9, 9), 0);
	check("region, shared, size", GET_ADDR(size), PAGE);
	check("region, shared, flags", info[2] == 0 && info[3], 1);
	RPC(task, VM_DEALLOCATE, ADDR(FREE), ADDR(3 * PAGE));
}

static void test_copy(void)
{
	const u32 size = 300000, n = size / 4;
	unsigned long address;
	u32 *p, i, bad = 0;

	RPC(task, VM_ALLOCATE, ADDR(0), ADDR(2 * size), 1);
	address = RESULT_ADDR;
	p = (u32 *)address;
	for (i = 0; i < n; i++)
		p[i] = i;
	check("vm_copy", RPC(task, VM_COPY, ADDR(address), ADDR(size - 1), ADDR(address + size)), 0);
	for (i = 0; i < n - 1; i++)
		bad += p[n + i] != i;
	check("vm_copy, data", bad, 0);
	check("vm_copy, odd end", p[2 * n - 1], (n - 1) & 0xffffff);
	/* Both ways, over itself */
	check("vm_copy, up", RPC(task, VM_COPY, ADDR(address), ADDR(size), ADDR(address + 400)), 0);
	for (i = 0; i < n; i++)
		bad += p[100 + i] != i;
	check("vm_copy, up, data", bad, 0);
	check("vm_copy, down", RPC(task, VM_COPY, ADDR(address + 400), ADDR(size), ADDR(address)), 0);
	for (i = 0; i < n; i++)
		bad += p[i] != i;
	check("vm_copy, down, data", bad, 0);
	check("vm_read_overwrite", RPC(task, VM_OVERWRITE, ADDR(address), ADDR(size),
				       ADDR(address + size)), 0);
	check("vm_read_overwrite, size", RESULT_ADDR, size);
	check("vm_read_overwrite, data", p[2 * n - 1], n - 1);
	check("vm_copy, nothing", RPC(task, VM_COPY, ADDR(1), ADDR(0), ADDR(1)), 0);
	check("vm_copy, bad source", RPC(task, VM_COPY, ADDR(1), ADDR(4), ADDR(address)), 1);
	check("vm_copy, bad destination", RPC(task, VM_COPY, ADDR(address), ADDR(4), ADDR(1)), 1);
	check("vm_copy, overflow", RPC(task, VM_COPY, ADDR(address), ADDR(-1L), ADDR(address)), 1);
	RPC(task, VM_PROTECT, ADDR(address), ADDR(PAGE), 0, 1);
	check("vm_copy, read only", RPC(task, VM_COPY, ADDR(address + size), ADDR(4),
					ADDR(address)), 1);
	check("vm_inherit", RPC(task, VM_INHERIT, ADDR(address), ADDR(PAGE), 1), 0);
	check("vm_inherit, shared", RPC(task, VM_INHERIT, ADDR(address), ADDR(PAGE), 0), 46);
	check("vm_inherit, bad", RPC(task, VM_INHERIT, ADDR(address), ADDR(PAGE), 3), 4);
	RPC(task, VM_DEALLOCATE, ADDR(address), ADDR(2 * size));
}

static void test_memory64(void)
{
	unsigned long address;

	check("mach_vm_allocate", RPC(task, 4800, L64(0), L64(2 * PAGE), 1), 0);
	address = GET64(&reply.body[3]);
	*(u32 *)(address + PAGE) = 7;
	check("mach_vm_protect", RPC(task, 4802, L64(address), L64(2 * PAGE), 0, 1), 0);
	check("mach_vm_protect, data", *(u32 *)(address + PAGE), 7);
	check("mach_vm_deallocate", RPC(task, 4801, L64(address), L64(2 * PAGE)), 0);
	check("mach_vm_allocate, fixed", RPC(task, 4800, L64(address), L64(PAGE), 0), 0);
	check("mach_vm_deallocate", RPC(task, 4801, L64(address), L64(PAGE)), 0);
	/* More than there is memory, as the garbage collector of Objective-C does */
	check("mach_vm_allocate, large", RPC(task, 4800, L64(0), L64(LARGE), 1), 0);
	address = GET64(&reply.body[3]);
	*(u32 *)(address + LARGE - PAGE) = 7;
	check("mach_vm_protect, large", RPC(task, 4802, L64(address), L64(LARGE), 0, 1), 0);
	check("mach_vm_protect, large again", RPC(task, 4802, L64(address), L64(LARGE), 0, 3), 0);
	check("mach_vm_deallocate, large", RPC(task, 4801, L64(address), L64(LARGE)), 0);
	check("mach_vm_allocate, too high", RPC(task, 4800, L64(1ULL << 60), L64(PAGE), 0), 3);
	check("mach_vm_allocate, overflow", RPC(task, 4800, L64(-1ULL), L64(PAGE), 0), 3);
	check("mach_vm_deallocate, too high", RPC(task, 4801, L64(1ULL << 60), L64(PAGE)), 4);
	check("mach_vm_map", RPC_RIGHT(task, 4811, COPY_SEND, 0, L64(0), L64(PAGE), L64(0xffff), 1,
				       L64(0), 0, 3, 7, 1), 0);
	address = GET64(&reply.body[3]);
	check("mach_vm_map, aligned", address & 0xffff, 0);
	check("mach_vm_deallocate", RPC(task, 4801, L64(address), L64(PAGE)), 0);
	check("mach_vm_map, no alignment", RPC_RIGHT(task, 4811, COPY_SEND, 0, L64(0), L64(PAGE),
						     L64(-1ULL), 1, L64(0), 0, 3, 7, 1), 3);
#ifndef __i386__
	check("vm_allocate with 32 bits", RPC(task, 3801, 0, PAGE, 1), 4);
#endif
}

static void test_host(void)
{
	u32 host = MACH(29), clock, sec, time;
	struct timeval now = {};

	check("host_info", RPC(host, 200, 1, 12), 0);
	check("host_info count", RESULT(0), 12);
	check("host_info cpus", RESULT(2), 2);
	check("host_info cpu type", RESULT(4), CPU_TYPE);
	check("host_info, old", RPC(host, 200, 1, 5), 0);
	check("host_info count, old", RESULT(0), 5);
	check("host_info, too small", RPC(host, 200, 1, 3), 5);
	check("host_info, priorities", RPC(host, 200, 5, 8), 0);
	check("host_info, unknown", RPC(host, 200, 99, 8), 4);
	check("host_page_size", rpc_port(host, 202, 0, 0, 0, 0), 0);
	check("host_page_size result", RESULT(0), PAGE);
	check("host_get_clock_service", RPC(host, 206, 1), 0);
	clock = RESULT_PORT;
	check("clock_get_time", rpc_port(clock, 1000, 0, 0, 0, 0), 0);
	sec = RESULT(0);
	/* The result is the time itself, for the stub of libSystem */
	time = UNIX(116, P(&now), 0L);
	check("gettimeofday", time, (u32)now.sec);
	check("clock_get_time, now", now.sec - sec <= 1, 1);
	check("host_get_clock_service, bad", RPC(host, 206, 2), 4);
	check("wrong port", RPC(host, 3204, 1), 4);
	check("unknown request", RPC(task, 3499, 1), -303);
	check("bad request", RPC(task, 3204, 1, 2), -304);
}

/* Wait with __semwait_signal() and check how long it took */
static void check_semwait(const char *name, u32 sem, long relative, long sec,
			  long slot5, long slot6, u32 want, u32 min_ms, u32 max_ms)
{
	struct timeval start, end;
	u32 ms;

	UNIX(116, P(&start), 0L);
#ifdef __i386__
	check(name, UNIX(334, (long)sem, 0L, 1L, relative, sec, slot5, slot6), want);
#else
	check(name, UNIX(334, (long)sem, 0L, 1L, relative, sec, slot6), want);
#endif
	UNIX(116, P(&end), 0L);
	ms = (end.sec - start.sec) * 1000 + end.usec / 1000 - start.usec / 1000;
	check("time it took", ms + 1 >= min_ms && ms <= max_ms, 1);
}

/* The BSD call behind sleep(). Its errors are those of BSD. */
static void test_semwait(void)
{
	u32 sem = new_semaphore(1), other = new_semaphore(0);
	struct timeval now;

	check("semwait", UNIX(334, (long)sem, 0L), 0);
	/* As Mac OS X 10.6 does: 64-bit seconds, then nanoseconds */
	check_semwait("semwait, 10.6", sem, 1, 0, 0, 20000000, 60, 20, 900);
	check_semwait("semwait, 10.6, 1 s", sem, 1, 1, 0, 0, 60, 1000, 1900);
#ifdef __i386__
	/* As 10.5 does: seconds, nanoseconds, and something unrelated */
	check_semwait("semwait, 10.5", sem, 1, 0, 20000000, 0xbffff000, 60, 20, 900);
	check_semwait("semwait, 10.5, 1 s", sem, 1, 1, 0, 0xbffff000, 60, 1000, 1900);
#endif

	UNIX(116, P(&now), 0L);
	check_semwait("semwait, until", sem, 0, now.sec + 1, 0, now.usec * 1000L, 60, 900, 1900);
	check_semwait("semwait, until the past", sem, 0, now.sec - 5, 0, 0, 60, 0, 500);
	check("semwait, bad time", UNIX(334, (long)sem, 0L, 1L, 1L, -1L, -1L, 0L), 22);

	check("signal", MACH(33, (long)sem), 0);
	check("semwait, signalled", UNIX(423, (long)sem, (long)other, 1L, 1L, 5L, 0L, 0L), 0);
	check("semwait, signals", MACH(36, (long)other), 0);
	check("semwait, bad name", UNIX(334, 0x7777L, 0L), 22);
	RPC(task, 3205, sem);
	RPC(task, 3205, other);
}

/*
 * Ask for a message to @notify. The right of the previous request, if any, is
 * in RESULT_PORT.
 */
static u32 request(u32 name, u32 id, u32 sync, u32 notify)
{
	return RPC_RIGHT(task, 3213, MAKE_SEND_ONCE, notify, name, id, sync);
}

enum { PORT_DELETED = 65, SEND_POSSIBLE, PORT_DESTROYED = 69, NO_SENDERS, SEND_ONCE_GONE,
       DEAD_NAME_ID };

static void check_notification(const char *name, u32 port, u32 id, u32 value)
{
	check(name, receive(port, RCV_TIMEOUT, sizeof(in), 0), 0);
	check(name, in.id, id);
	check(name, in.bits, MOVE_SEND_ONCE << 8);
	check(name, in.size, 36);
	check(name, in.body[2], value);
}

static u32 bootstrap(void);

static void test_notifications(void)
{
	u32 to = new_port(), port = new_port(), other = new_port(), sem, right, i;
	struct msg msg;

#define NONE(name) check(name, receive(to, RCV_TIMEOUT, sizeof(in), 0), 0x10004003)
	/* No more senders */
	check("no senders at once", request(port, NO_SENDERS, 0, to), 0);
	check_notification("no senders at once", to, NO_SENDERS, 0);
	check("no senders, later", request(port, NO_SENDERS, 1, to), 0);
	check("no senders, no previous", RESULT_PORT, 0);
	NONE("no senders, later");
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	RPC(task, 3206, port);
	NONE("one sender left");
	send_simple(port, COPY_SEND, 1, 0, 0);
	RPC(task, 3206, port);
	NONE("a message left");
	receive(port, 0, sizeof(in), 0);
	check_notification("no senders", to, NO_SENDERS, 2);

	/* A right that is in a message, then in another process, counts */
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	request(port, NO_SENDERS, 0, to);
	msg = (struct msg){ .bits = COMPLEX | MAKE_SEND, .remote = other, .id = 1,
			    .body = { 1, port, 0, MOVE_SEND << 16 } };
	check("send the send right", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0);
	NONE("send right in a message");
	receive(other, 0, sizeof(in), 0);
	NONE("send right received");
	RPC(task, 3205, other);
	NONE("other port");
	RPC(task, 3208, port, SEND, -1);
	check_notification("no senders after a message", to, NO_SENDERS, 3);

	/* Replacing and cancelling a request gives the right back */
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	request(port, NO_SENDERS, 0, to);
	check("replace a request", request(port, NO_SENDERS, 0, to), 0);
	right = RESULT_PORT;
	check("previous request", port_type(right), TYPE(SEND_ONCE));
	RPC(task, 3205, right);
	receive(to, RCV_TIMEOUT, sizeof(in), 0);
	check("previous right dropped", in.id, SEND_ONCE_GONE);
	check("cancel a request", RPC_RIGHT(task, 3213, MAKE_SEND_ONCE, 0, port, NO_SENDERS, 0), 0);
	right = RESULT_PORT;
	check("cancelled request", port_type(right), TYPE(SEND_ONCE));
	RPC(task, 3205, right);
	receive(to, RCV_TIMEOUT, sizeof(in), 0);
	request(port, NO_SENDERS, 0, to);
	RPC(task, 3205, port);
	check_notification("request of a destroyed port", to, NO_SENDERS, 4);
	/* It never had any */
	port = new_port();
	request(port, NO_SENDERS, 1, to);
	RPC(task, 3205, port);
	receive(to, RCV_TIMEOUT, sizeof(in), 0);
	check("request of a destroyed port, dropped", in.id, SEND_ONCE_GONE);

	/* Dead names */
	port = new_port();
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	check("dead name request", request(port, DEAD_NAME_ID, 0, to), 0);
	check("type with a request", port_type(port), TYPE(SEND) | TYPE(RECEIVE) | 0x80000000);
	RPC(task, 3208, port, RECEIVE, -1);
	check_notification("dead name", to, DEAD_NAME_ID, port);
	check("dead name type", port_type(port), TYPE(DEAD_NAME));
	check("dead name refs", port_refs(port, DEAD_NAME), 2);
	check("dead already", request(port, DEAD_NAME_ID, 0, to), 4);
	receive(to, RCV_TIMEOUT, sizeof(in), 0);
	check("dead already, right dropped", in.id, SEND_ONCE_GONE);
	check("dead already, at once", request(port, DEAD_NAME_ID, 1, to), 0);
	check_notification("dead already, at once", to, DEAD_NAME_ID, port);
	check("dead name refs again", port_refs(port, DEAD_NAME), 3);
	RPC(task, 3205, port);
	sem = new_semaphore(0);
	check("dead semaphore request", request(sem, DEAD_NAME_ID, 1, to), 0);
	NONE("semaphore lives");
	RPC_RIGHT(task, 3419, COPY_SEND, sem);
	check_notification("dead semaphore", to, DEAD_NAME_ID, sem);
	RPC(task, 3205, sem);
	port = new_port();
	request(port, DEAD_NAME_ID, 0, to);
	RPC(task, 3205, port);
	check_notification("name deleted", to, PORT_DELETED, port);

	/* Space in the queue */
	port = new_port();
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	check("send possible", request(port, SEND_POSSIBLE, 1, to), 0);
	check_notification("send possible at once", to, SEND_POSSIBLE, port);
	check("send possible, not armed", request(port, SEND_POSSIBLE, 0, to), 0);
	check("type, not armed", port_type(port), TYPE(SEND) | TYPE(RECEIVE) | 0x80000000);
	for (i = 0; i < 5; i++)
		send_simple(port, COPY_SEND, i, SEND_TIMEOUT, 0);
	receive(port, 0, sizeof(in), 0);
	NONE("not armed");
	send_simple(port, COPY_SEND, i, SEND_TIMEOUT, 0);
	/* 0x80 is MACH_SEND_NOTIFY */
	check("send that arms", send_simple(port, COPY_SEND, i, SEND_TIMEOUT | 0x80, 0), 0x10000004);
	check("type, armed", port_type(port), TYPE(SEND) | TYPE(RECEIVE) | 0x80000000);
	NONE("still full");
	receive(port, 0, sizeof(in), 0);
	check_notification("send possible", to, SEND_POSSIBLE, port);
	send_simple(port, COPY_SEND, i, SEND_TIMEOUT, 0);
	check("send possible, full", request(port, SEND_POSSIBLE, 1, to), 0);
	NONE("full");
	RPC(task, 3208, port, RECEIVE, -1);
	check_notification("send possible, dead", to, DEAD_NAME_ID, port);
	RPC(task, 3205, port);

	/* The receive right comes back, with its messages */
	port = new_port();
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	send_simple(port, COPY_SEND, 77, 0, 0);
	check("port destroyed, sync", request(port, PORT_DESTROYED, 1, to), 18);
	receive(to, 0, sizeof(in), 0);
	check("port destroyed", request(port, PORT_DESTROYED, 0, to), 0);
	RPC(task, 3208, port, RECEIVE, -1);
	check("not dead", port_type(port), TYPE(SEND));
	check("get port back", receive(to, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("port back, id", in.id, PORT_DESTROYED);
	check("port back, size", in.size, 40);
	check("port back, name", in.body[1], port);
	check("port back, kind", in.body[3], MOVE_RECEIVE << 16);
	check("port back, message", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("port back, message id", in.id, 77);
	/* To itself, and in a circle: this must not leak */
	check("port destroyed, itself", request(port, PORT_DESTROYED, 0, port), 0);
	RPC(task, 3205, port);
	port = new_port();
	other = new_port();
	request(port, PORT_DESTROYED, 0, other);
	request(other, PORT_DESTROYED, 0, port);
	request(port, NO_SENDERS, 1, port);
	request(port, DEAD_NAME_ID, 1, port);
	RPC(task, 3205, port);
	RPC(task, 3205, other);

	/* When the process that has the send right ends */
	port = new_port();
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	check("set bootstrap", RPC_RIGHT(task, 3410, MOVE_SEND, port, 4), 0);
	request(port, NO_SENDERS, 0, to);
	if (!do_fork()) {
		start_task();
		bootstrap();
		msleep(100);
		do_exit(0);
	}
	RPC_RIGHT(task, 3410, MOVE_SEND, 0, 4);
	NONE("child has the send right");
	wait_for(-1);
	check("child ended", receive(to, RCV_TIMEOUT, sizeof(in), 1000), 0);
	check("child ended, id", in.id, NO_SENDERS);
	RPC(task, 3205, port);

	check("request, bad id", request(to, 99, 0, to), 18);
	check("request, bad name", request(0x7777, NO_SENDERS, 0, to), 15);
	check("request, no name", request(0, NO_SENDERS, 0, to), 17);
	check("request, null", request(0, DEAD_NAME_ID, 0, to), 4);
	check("request, no receive right", request(task, NO_SENDERS, 0, to), 17);
	check("request, send right to notify",
	      RPC_RIGHT(task, 3213, COPY_SEND, task, to, NO_SENDERS, 0) == -304, 1);
	RPC(task, 3205, to);
}

static u32 insert_member(u32 port, u32 set)
{
	return RPC(task, 3226, port, set);
}

/* The names of the members, as a sum, and their number */
static u32 members(u32 set, u32 *sum)
{
	const u32 *names;
	u32 count, i;

	*sum = 0;
	if (RPC(task, 3211, set))
		return ~0U;
	count = reply.body[1 + OOL_WORDS + 2];
	names = (const u32 *)OOL_ADDRESS(&reply.body[1]);
	check("set status size", OOL_SIZE(&reply.body[1]), count * 4);
	check("set status type", OOL_FLAGS(&reply.body[1]) >> 24, 1);
	for (i = 0; i < count; i++)
		*sum += names[i];
	if (count)
		check("free the names", RPC(task, VM_DEALLOCATE, ADDR(names), ADDR(count * 4)), 0);
	return count;
}

/* The high bits are an index that is used again, as launchd expects */
static void test_names(void)
{
	u32 ports[20], port, first, i, max = 0;

	for (i = 0; i < 20; i++) {
		ports[i] = new_port();
		check("name, low bits", ports[i] & 3, 3);
		if (i)
			check("name, other index", ports[i] >> 8 != ports[i - 1] >> 8, 1);
		if (ports[i] >> 8 > max)
			max = ports[i] >> 8;
	}
	check("name, small index", max < 200, 1);
	first = ports[3];
	RPC(task, 3205, first);
	for (i = 0; i < 63; i++) {
		port = new_port();
		check("name, same index", port >> 8, first >> 8);
		check("name, not the same", port != first, 1);
		RPC(task, 3205, port);
	}
	port = new_port();
	check("name, last generation", port, first);

	/* A name chosen by the program keeps its index from others */
	RPC(task, 3205, port);
	port = first ^ 0x40;
	check("name, chosen", RPC_RIGHT(task, 3214, MAKE_SEND_ONCE, ports[0], port), 0);
	check("name, chosen, same index", RPC_RIGHT(task, 3214, MAKE_SEND_ONCE, ports[0], first), 0);
	ports[3] = new_port();
	check("name, another index", ports[3] >> 8 != first >> 8, 1);
	RPC(task, 3205, port);
	RPC(task, 3205, first);
	for (i = 0; i < 20; i++)
		RPC(task, 3205, ports[i]);
}

static void test_port_sets(void)
{
	u32 a = new_port(), b = new_port(), set, other, sum, i;
	struct msg msg;

	check("allocate set", RPC(task, 3204, PORT_SET), 0);
	set = RESULT(0);
	RPC(task, 3204, PORT_SET);
	other = RESULT(0);
	check("type of set", port_type(set), TYPE(PORT_SET));
	check("refs of set", port_refs(set, PORT_SET), 1);
	check("empty set", members(set, &sum), 0);
	check("insert member", insert_member(a, set), 0);
	check("insert member again", insert_member(a, set), 11);
	check("insert member, other set", insert_member(a, other), 0);
	check("insert second member", insert_member(b, set), 0);
	check("insert member, no name", insert_member(0x7777, set), 15);
	check("insert member, no set", insert_member(a, 0x7777), 15);
	check("insert member, null", insert_member(0, set), 17);
	check("insert member, null set", insert_member(a, 0), 17);
	check("insert member, set in set", insert_member(other, set), 17);
	check("insert member, port as set", insert_member(a, b), 17);
	check("members", members(set, &sum), 2);
	check("names of members", sum, a + b);
	check("status of a port", RPC(task, 3211, a), 17);

	check("send to set", send_simple(set, MAKE_SEND, 1, 0, 0), 0x10000003);
	check("deallocate set", RPC(task, 3206, set), 17);
	check("insert right for set", RPC_RIGHT(task, 3214, MAKE_SEND, set, 0x5003), 0x1000000a);
	/* The right to reply was dropped */
	check("reply right", receive(reply_port, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("reply right notification", in.id, 71);
	check("receive from empty set", receive(set, RCV_TIMEOUT, sizeof(in), 0), 0x10004003);

	/* No member keeps the others waiting */
	for (i = 0; i < 3; i++)
		check("send to a", send_simple(a, MAKE_SEND, 100 + i, 0, 0), 0);
	check("send to b", send_simple(b, MAKE_SEND, 200, 0, 0), 0);
	check("receive from set", receive(set, 0, sizeof(in), 0), 0);
	check("first is from a", in.local, a);
	check("first of a", in.id, 100);
	check("receive from set again", receive(set, 0, sizeof(in), 0), 0);
	check("second is from b", in.local, b);
	check("first of b", in.id, 200);
	check("receive, too large", receive(set, RCV_LARGE, 8, 0), 0x10004004);
	check("receive from other set", receive(other, 0, sizeof(in), 0), 0);
	check("name in other set", in.local, a);
	check("receive from member", receive(a, 0, sizeof(in), 0), 0);
	check("last of a", in.id, 102);
	check("set is empty", receive(set, RCV_TIMEOUT, sizeof(in), 10), 0x10004003);

	/* Only the last set remains after a move */
	check("move member", RPC(task, 3212, a, other), 0);
	check("members after move", members(set, &sum), 1);
	check("extract, not a member", RPC(task, 3227, a, set), 12);
	check("extract member", RPC(task, 3227, a, other), 0);
	check("move into set", RPC(task, 3212, a, set), 0);
	check("move, bad set", RPC(task, 3212, a, 0xffffffff), 17);
	check("move, no set", RPC(task, 3212, a, 0x7777), 15);
	check("move out of all", RPC(task, 3212, a, 0), 0);
	check("members after move out", members(set, &sum), 1);

	/* The port leaves when its receive right goes elsewhere, or away */
	insert_member(a, set);
	msg = (struct msg){ .bits = COMPLEX | MAKE_SEND, .remote = b, .id = 1,
			    .body = { 1, a, 0, MOVE_RECEIVE << 16 } };
	check("send receive right", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0);
	check("members after right left", members(set, &sum), 1);
	check("get receive right back", receive(set, 0, sizeof(in), 0), 0);
	a = in.body[1];
	check("members after right came back", members(set, &sum), 1);
	insert_member(a, set);
	check("destroy member", RPC(task, 3205, a), 0);
	check("members after destroy", members(set, &sum), 1);
	check("name of last member", sum, b);

	check("destroy set", RPC(task, 3205, set), 0);
	check("mod_refs of set", RPC(task, 3208, other, PORT_SET, 1), 18);
	check("destroy set by mod_refs", RPC(task, 3208, other, PORT_SET, -1), 0);
	check("no more set", RPC(task, 3201, other), 15);
	check("member of destroyed set", port_type(b), TYPE(RECEIVE));
	RPC(task, 3205, b);
}

/* What mach_absolute_time() gives */
static unsigned long long now(void)
{
	RPC(task_clock, 1000);
	return RESULT(0) * 1000000000ULL + RESULT(1);
}

#ifdef __i386__
#define TIME_ARG(x)	(long)(x), (long)((x) >> 32)
#else
#define TIME_ARG(x)	(long)(x)
#endif

static void test_timers(void)
{
	u32 timer, set, port, clock_right, i;
	unsigned long long start, when, armed;

	check("clock", RPC(MACH(29), 206, 0), 0);
	clock_right = RESULT_PORT;
	task_clock = clock_right;

	timer = MACH(91);
	check("timer type", port_type(timer), TYPE(RECEIVE));
	RPC(task, 3204, PORT_SET);
	set = RESULT(0);
	insert_member(timer, set);
	for (i = 0; i < 2; i++) {
		start = now();
		when = start + 30000000;
		check("arm", MACH(93, (long)timer, TIME_ARG(when)), 0);
		check("timer message", receive(i ? timer : set, RCV_TIMEOUT, sizeof(in), 5000), 0);
		check("not too early", now() >= when, 1);
		check("timer message name", in.local, timer);
		check("timer message bits", in.bits, MOVE_SEND << 8);
		check("timer message size", in.size, 48);
		check("timer message id", in.id, 0);
		check("timer message data", in.body[0] | in.body[5], 0);
	}
	check("no other message", receive(set, RCV_TIMEOUT, sizeof(in), 50), 0x10004003);

	/* In the past, and twice without receiving */
	MACH(93, (long)timer, TIME_ARG(start));
	msleep(20);
	MACH(93, (long)timer, TIME_ARG(start));
	msleep(20);
	check("late timer", receive(set, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("only one message", receive(set, RCV_TIMEOUT, sizeof(in), 0), 0x10004003);

	/* Later replaces sooner, which is far enough for a slow machine */
	MACH(93, (long)timer, TIME_ARG(now() + 500000000));
	when = now() + 3600000000000ULL;
	MACH(93, (long)timer, TIME_ARG(when));
	check("put off", receive(set, RCV_TIMEOUT, sizeof(in), 600), 0x10004003);
	armed = 1;
	check("cancel", MACH(94, (long)timer, P(&armed)), 0);
	check("cancelled time", armed == when, 1);
	check("cancel again", MACH(94, (long)timer, P(&armed)), 0);
	check("nothing to cancel", armed == 0, 1);
	check("cancel, no result", MACH(94, (long)timer, 0L), 0);
	check("cancel, bad address", MACH(94, (long)timer, 1L), 5);
	when = ~0ULL;
	check("arm for ever", MACH(93, (long)timer, TIME_ARG(when)), 0);
	check("not yet", receive(set, RCV_TIMEOUT, sizeof(in), 10), 0x10004003);

	port = new_port();
	check("arm a port", MACH(93, (long)port, TIME_ARG(when)), 4);
	check("cancel a port", MACH(94, (long)port, 0L), 4);
	check("destroy a port", MACH(92, (long)port), 4);
	check("destroy nothing", MACH(92, 0x7777L), 15);
	check("arm a set", MACH(93, (long)set, TIME_ARG(when)), 17);
	check("destroy timer", MACH(92, (long)timer), 0);
	check("no more timer", RPC(task, 3201, timer), 15);
	/* Races between the end of timers and their expiry; the last one stays */
	for (i = 0; i < 300; i++) {
		timer = MACH(91);
		MACH(93, (long)timer, TIME_ARG(now() + 50000 + i * 300));
		if (i % 2)
			receive(timer, RCV_TIMEOUT, sizeof(in), 0);
		if (i < 299)
			check("destroy armed timer", MACH(92, (long)timer), 0);
	}
	when = now() + 3600000000000ULL;
	MACH(93, (long)timer, TIME_ARG(when));

	when = now() + 20000000;
	check("wait_until", MACH(90, TIME_ARG(when)), 0);
	check("waited", now() >= when, 1);
	check("wait_until, past", MACH(90, TIME_ARG(start)), 0);
	when = now() + 20000000;
	check("thread_switch, wait", MACH(61, 0L, 2L, 20L), 0);
	check("thread_switch waited", now() >= when, 1);
	check("thread_switch, no wait", MACH(61, 0L, 2L, 0L), 0);
	check("thread_switch", MACH(61, 0L, 0L, 0L), 0);
	check("thread_switch, depress", MACH(61, 0L, 1L, 1L), 0);
	check("thread_switch, bad option", MACH(61, 0L, 3L, 0L), 4);
	check("swtch_pri", MACH(59, 0L), 0);
	check("swtch", MACH(60), 0);
	RPC(task, 3205, port);
	RPC(task, 3205, set);
}

static void test_semaphores(void)
{
	u32 sem = new_semaphore(1), other = new_semaphore(0);

	check("wait", MACH(36, (long)sem), 0);
	check("timedwait", MACH(38, (long)sem, 0L, 20000000L), 49);
	check("timedwait, bad time", MACH(38, (long)sem, 0L, 1000000000L), 18);
	check("signal", MACH(33, (long)sem), 0);
	check("signal_all, no waiter", MACH(34, (long)sem), 0);
	check("wait_signal", MACH(37, (long)sem, (long)other), 0);
	check("wait_signal, signalled", MACH(36, (long)other), 0);
	check("timedwait_signal", MACH(39, (long)sem, (long)sem, 1L, 0L), 0);
	check("wait_signal, bad signal", MACH(37, (long)sem, 0x7777L), 15);
	check("wait, bad name", MACH(36, 0x7777L), 15);
	check("wait, not a semaphore", MACH(36, (long)task), 4);
	check("wait, receive right", MACH(36, (long)reply_port), 17);
	check("create, bad value", RPC(task, 3418, 0, -1), 4);
	check("destroy", RPC_RIGHT(task, 3419, COPY_SEND, sem), 0);
	check("destroyed", MACH(33, (long)sem), 17);
	check("destroy again", RPC_RIGHT(task, 3419, COPY_SEND, sem), 4);
	check("destroy, not a semaphore", RPC_RIGHT(task, 3419, COPY_SEND, task), 4);
	RPC(task, 3205, other);
}

static u32 bootstrap(void)
{
	return RPC(task, 3409, 4) ? 0 : RESULT_PORT;
}

/* A child gets rights from its parent through the bootstrap port */
static void test_processes(void)
{
	u32 port = new_port(), sem = new_semaphore(0), done = new_semaphore(0), old = task, i, name;
	struct msg msg;
	int pid, pid2;

	check("no bootstrap port", bootstrap(), 0);
	check("set_special_port", RPC_RIGHT(task, 3410, MAKE_SEND, port, 4), 0);
	check("get_special_port", bootstrap(), port);
	check("set_special_port, kernel", RPC_RIGHT(task, 3410, MAKE_SEND, port, 1), 4);
	check("get_special_port, task", RPC(task, 3409, 1), 0);
	check("get_special_port, task", RESULT_PORT, task);
	RPC(task, 3206, port);

	/* The child asks for the semaphores */
	pid = do_fork();
	if (!pid) {
		start_task();
		name = bootstrap();
		msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8, .remote = name,
				    .local = reply_port, .id = 100 };
		if (mach_msg(&msg, SEND_MSG | RCV_MSG | 3 << 24, 24, sizeof(msg), reply_port, 0))
			do_exit(1);
		/* Whoever has the bootstrap port is process 1 for the others */
		if (msg.body[20] != 1)
			do_exit(6);
		/* Semaphores, then the port of the parent */
		if (msg.id != 200 || !(msg.bits & COMPLEX))
			do_exit(2);
		if (RPC(msg.body[7], 3204, RECEIVE) != 5)
			do_exit(3);
		if (RPC_RIGHT(task, 3419, COPY_SEND, msg.body[1]) != 4)
			do_exit(4);
		MACH(33, (long)msg.body[4]);
		do_exit(MACH(36, (long)msg.body[1]) ? 5 : 0);
	}
	check("request", receive(port, 3 << 24, sizeof(in), 0), 0);
	check("request id", in.id, 100);
	check("request pid", in.body[10], pid);
	check("request pid version, sign", in.body[12] >> 31, 0);
	msg = (struct msg){ .bits = MOVE_SEND_ONCE | COMPLEX, .remote = in.remote, .id = 200,
			    .body = { 3, sem, 0, COPY_SEND << 16, done, 0, COPY_SEND << 16,
				      old, 0, COPY_SEND << 16 } };
	check("answer", mach_msg(&msg, SEND_MSG, 24 + 40, 0, 0, 0), 0);
	check("child is ready", MACH(36, (long)done), 0);
	check("signal the child", MACH(33, (long)sem), 0);
	check("child", wait_for(pid), 0);

	/* A server that dies without an answer */
	pid = do_fork();
	if (!pid) {
		start_task();
		name = new_port();
		msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND << 8, .remote = bootstrap(),
				    .local = name, .id = 1 };
		mach_msg(&msg, SEND_MSG, 24, 0, 0, 0);
		receive(name, 0, sizeof(in), 0);
		do_exit(0);
	}
	receive(port, 0, sizeof(in), 0);
	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8, .remote = in.remote,
			    .local = reply_port, .id = 2 };
	check("server died", mach_msg(&msg, SEND_MSG | RCV_MSG, 24, sizeof(msg), reply_port, 0), 0);
	check("server died, id", msg.id, 71);
	wait_for(pid);
	check("server died, name", port_type(in.remote), TYPE(DEAD_NAME));

	/* Senders wait for room */
	pid = do_fork();
	if (!pid) {
		start_task();
		name = bootstrap();
		for (i = 0; i < 100; i++)
			if (send_simple(name, COPY_SEND, i, 0, 0))
				do_exit(1);
		do_exit(0);
	}
	msleep(20);
	for (i = 0; i < 100 && !receive(port, 0, sizeof(in), 0) && in.id == i; i++)
		;
	check("messages in order", i, 100);
	check("sender", wait_for(pid), 0);

	/* A stop interrupts the system call */
	pid = do_fork();
	if (!pid) {
		start_task();
		name = new_semaphore(0);
		send_simple(bootstrap(), COPY_SEND, 1, 0, 0);
		if (receive(reply_port, 0, sizeof(in), 0) != 0x10004005)
			do_exit(1);
		send_simple(bootstrap(), COPY_SEND, 2, 0, 0);
		if (MACH(36, (long)name) != 14)
			do_exit(2);
		send_simple(bootstrap(), COPY_SEND, 3, 0, 0);
		do_exit(UNIX(334, (long)name, 0L) == 4 ? 0 : 3);
	}
	for (i = 1; i <= 3; i++) {
		receive(port, 0, sizeof(in), 0);
		msleep(50);
		UNIX(37, (long)pid, 17L);
		msleep(50);
		UNIX(37, (long)pid, 19L);
	}
	check("interrupted", wait_for(pid), 0);

	/* Killed while it waits, and one that takes many names */
	pid = do_fork();
	if (!pid) {
		start_task();
		receive(reply_port, 0, sizeof(in), 0);
	}
	pid2 = do_fork();
	if (!pid2) {
		start_task();
		for (i = 0; i < 1000; i++)
			MACH(26);
		do_exit(0);
	}
	msleep(50);
	UNIX(37, (long)pid, 9L);
	check("killed", wait_for(pid), 9);
	check("many ports", wait_for(pid2), 0);

	check("clear the bootstrap port", RPC_RIGHT(task, 3410, COPY_SEND, 0, 4), 0);
	RPC_RIGHT(task, 3419, COPY_SEND, sem);
	RPC_RIGHT(task, 3419, COPY_SEND, done);
	RPC(task, 3205, port);
}

/* Several senders and receivers on both processors */
static void test_load(void)
{
	u32 port = new_port(), i, j, sum = 0;

	RPC_RIGHT(task, 3410, MAKE_SEND, port, 4);
	for (i = 0; i < 4; i++) {
		if (do_fork())
			continue;
		start_task();
		for (j = 0; j < 100; j++) {
			struct msg msg = { .bits = COPY_SEND | MAKE_SEND_ONCE << 8,
					   .remote = bootstrap(), .local = reply_port, .id = j };

			if (mach_msg(&msg, SEND_MSG | RCV_MSG, 24, sizeof(msg), reply_port, 0) ||
			    msg.id != j + 1)
				do_exit(1);
			RPC(task, 3206, bootstrap());
		}
		do_exit(0);
	}
	for (i = 0; i < 400; i++) {
		if (receive(port, 0, sizeof(in), 0))
			break;
		if (send_simple(in.remote, MOVE_SEND_ONCE, in.id + 1, 0, 0))
			break;
	}
	check("requests under load", i, 400);
	for (i = 0; i < 4; i++)
		sum += wait_for(-1);
	check("clients under load", sum, 0);
	RPC_RIGHT(task, 3410, COPY_SEND, 0, 4);
	RPC(task, 3205, port);
}

#ifdef __x86_64__
/* All eight arguments, two of them after a return address on the stack */
static long trap_simple8(long nr, long a, long b, long c, long d, long e, long f, long g, long h)
{
	register long r10 asm("r10") = d;
	register long r8 asm("r8") = e;
	register long r9 asm("r9") = f;
	long ret;

	asm volatile("push %[h]\n\t"
		     "push %[g]\n\t"
		     "push $0\n\t"
		     "syscall\n\t"
		     "add $24, %%rsp"
		     : "=a" (ret)
		     : "a" (nr), "D" (a), "S" (b), "d" (c), "r" (r10), "r" (r8), "r" (r9),
		       [g] "r" (g), [h] "r" (h)
		     : "rcx", "r11", "memory", "cc");
	return ret;
}
#endif

#ifdef __aarch64__
static long trap_simple8(long nr, long a, long b, long c, long d, long e, long f, long g, long h)
{
	register long x0 asm("x0") = a;
	register long x1 asm("x1") = b;
	register long x2 asm("x2") = c;
	register long x3 asm("x3") = d;
	register long x4 asm("x4") = e;
	register long x5 asm("x5") = f;
	register long x6 asm("x6") = g;
	register long x7 asm("x7") = h;
	register long x16 asm("x16") = nr;

	asm volatile("svc #0x80"
		     : "+r" (x0), "+r" (x1)
		     : "r" (x2), "r" (x3), "r" (x4), "r" (x5), "r" (x6), "r" (x7), "r" (x16)
		     : "memory", "cc");
	return x0;
}
#endif

/* mach_msg_overwrite_trap() has one more argument: where to receive */
static void test_overwrite(void)
{
	u32 port = new_port();
	struct msg msg = { .bits = MAKE_SEND, .remote = port, .id = 42 };

	in.id = 0;
#ifdef __i386__
	check("overwrite", MACH(32, P(&msg), (long)(SEND_MSG | RCV_MSG), 24L, (long)sizeof(in),
				(long)port, 0L, 0L, P(&in)), 0);
#else
	check("overwrite", trap_simple8(MACH_NR(32), P(&msg), SEND_MSG | RCV_MSG, 24, sizeof(in),
					port, 0, 0, P(&in)), 0);
#endif
	check("overwrite, received", in.id, 42);
	check("overwrite, sent", msg.remote, port);
	RPC(task, 3205, port);
}

/*
 * A second thread, to have something wait in the same process. It only uses
 * THREAD_TRAP(), which has no global variables.
 */
static volatile u32 thread_go, thread_done, thread_name, thread_wait, thread_result, thread_self;
static u32 thread_stack[4096] __attribute__((aligned(16)));

static u32 *volatile counter;
static void test_suspend(void);

/* Returns how many times what was written is not there */
static u32 count_in_memory(void)
{
	volatile u32 *p = counter;
	u32 n = 0, lost = 0;

	while (counter) {
		lost += *p != n;
		*p = ++n;
	}
	return lost + !n;
}

/* Sharing memory must not lose what another thread writes to it */
static void test_share_while_writing(void);

__attribute__((used)) static void thread_main(void)
{
	static struct msg msg;

	while (!thread_go)
		relax();
	thread_self = THREAD_TRAP(MACH_NR(27));
	for (;;) {
		THREAD_TRAP(MACH_NR(36), (long)thread_go);
		if (thread_wait == 2)
			thread_result = count_in_memory();
		else if (thread_wait)
			thread_result = THREAD_TRAP(MACH_NR(36), (long)thread_name);
		else
			thread_result = THREAD_TRAP(MACH_NR(31), P(&msg), (long)RCV_MSG, 0L,
						   (long)sizeof(msg), (long)thread_name, 0L, 0L);
		THREAD_TRAP(MACH_NR(33), (long)thread_done);
	}
}

/* Before the Darwin interface is set up, with what glibc uses for a thread */
static void linux_thread(void)
{
#ifdef __i386__
	asm volatile("int $0x80\n\t"
		     "test %%eax, %%eax\n\t"
		     "jnz 1f\n\t"
		     "call enable_darwin\n\t"
		     "call thread_main\n"
		     "1:"
		     : : "a" (120), "b" (0x10f00), "c" (thread_stack + ARRAY_SIZE(thread_stack))
		     : "memory", "cc");
#elif defined(__aarch64__)
	register long x0 asm("x0") = 0x10f00;
	register void *x1 asm("x1") = thread_stack + ARRAY_SIZE(thread_stack);
	register long x8 asm("x8") = 220;

	asm volatile("svc #0\n\t"
		     "cbnz x0, 1f\n\t"
		     "bl enable_darwin\n\t"
		     "bl thread_main\n"
		     "1:"
		     : "+r" (x0) : "r" (x1), "r" (x8) : "x30", "memory", "cc");
#else
	long ret;

	asm volatile("syscall\n\t"
		     "test %%eax, %%eax\n\t"
		     "jnz 1f\n\t"
		     "call enable_darwin\n\t"
		     "call thread_main\n"
		     "1:"
		     : "=a" (ret)
		     : "a" (56), "D" (0x10f00), "S" (thread_stack + ARRAY_SIZE(thread_stack))
		     : "rcx", "r11", "memory", "cc");
#endif
}

static void start_waiting(u32 name, int wait)
{
	thread_name = name;
	thread_wait = wait;
	thread_result = -1;
	MACH(33, (long)thread_go);
	msleep(100);
}

static void test_thread(void)
{
	u32 port = new_port(), other = new_port(), sem = new_semaphore(0);
	struct msg msg;

	thread_done = new_semaphore(0);
	thread_go = new_semaphore(0);

	start_waiting(port, 0);
	check("other thread", thread_self && thread_self != (u32)MACH(27), 1);
	check("send to a thread", send_simple(port, MAKE_SEND, 1, 0, 0), 0);
	MACH(36, (long)thread_done);
	check("receive in a thread", thread_result, 0);

	start_waiting(port, 0);
	msg = (struct msg){ .bits = MAKE_SEND | COMPLEX, .remote = other,
			    .body = { 1, port, 0, MOVE_RECEIVE << 16 } };
	check("move the port", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0);
	MACH(36, (long)thread_done);
	check("port moved while waiting", thread_result, 0x10004006);

	start_waiting(other, 0);
	MACH(36, (long)thread_done);
	check("receive the port", thread_result, 0);
	start_waiting(other, 0);
	check("destroy the port", RPC(task, 3205, other), 0);
	MACH(36, (long)thread_done);
	check("port destroyed while waiting", thread_result, 0x10004009);

	port = new_port();
	RPC(task, 3204, PORT_SET);
	other = RESULT(0);
	start_waiting(other, 0);
	check("send outside of the set", send_simple(port, MAKE_SEND, 1, 0, 0), 0);
	insert_member(port, other);
	MACH(36, (long)thread_done);
	check("insert a port with a message", thread_result, 0);
	start_waiting(other, 0);
	check("send to a member", send_simple(port, MAKE_SEND, 1, 0, 0), 0);
	MACH(36, (long)thread_done);
	check("receive from a set in a thread", thread_result, 0);
	start_waiting(other, 0);
	check("destroy the set", RPC(task, 3205, other), 0);
	MACH(36, (long)thread_done);
	check("set destroyed while waiting", thread_result, 0x10004009);
	RPC(task, 3205, port);

	start_waiting(sem, 1);
	MACH(34, (long)sem);
	MACH(36, (long)thread_done);
	check("signal_all", thread_result, 0);
	start_waiting(sem, 1);
	check("destroy the semaphore", RPC_RIGHT(task, 3419, COPY_SEND, sem), 0);
	MACH(36, (long)thread_done);
	check("semaphore destroyed while waiting", thread_result, 37);

	check("task_threads, two", rpc_port(task, 3402, 0, 0, 0, 0), 0);
	check("task_threads, two, count", OOL_SIZE(&reply.body[1]), 2);
	test_share_while_writing();
	test_suspend();

	/* The thread is not there any more to take the message */
	port = new_port();
	start_waiting(port, 0);
	check("suspend, to terminate", RPC(thread_self, 3605), 0);
	check("terminate a thread", RPC(thread_self, 3600), 0);
	msleep(50);
	send_simple(port, MAKE_SEND, 1, 0, 0);
	msleep(50);
	check("thread is gone", thread_result, (u32)-1);
	check("message is left", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("terminate it again", RPC(thread_self, 3600), 0);
	check("suspend it", RPC(thread_self, 3605), 37);
	check("terminate a task", RPC(task, 3600), 4);
	RPC(task, 3205, port);
	if (!do_fork()) {
		start_task();
		RPC(MACH(27), 3600);
		do_exit(9);
	}
	check("terminate the current thread", wait_for(-1), 0);
}

/*
 * The BSD calls that use ports
 */
struct kevent {
	unsigned long	ident;
	short		filter;
	unsigned short	flags;
	u32		fflags;
	long		data;
	unsigned long	udata;
};

long thread_trap(long nr, ...);
void thread_entry(void);
void workq_entry(void);

static volatile u32 event_port, event_name;

/*
 * Counts how many times the kernel has moved it out of the loop between the first
 * two labels, to the third one.
 */
extern const char restart_start[], restart_end[], restart_recovery[];
void restart_loop(volatile u32 *count);
static volatile u32 restarts;

asm(".globl restart_loop\n"
    "restart_loop:\n"
#ifdef __i386__
    "	mov 4(%esp), %ecx\n"
#endif
    "restart_start:\n"
    "	nop\n"
    "1:	nop\n"
#ifdef __aarch64__
    "	b 1b\n"
#else
    "	jmp 1b\n"
#endif
    "restart_end:\n"
    "	nop\n"
    "restart_recovery:\n"
#ifdef __i386__
    "	incl (%ecx)\n"
    "	jmp restart_start\n"
#elif defined(__aarch64__)
    "	ldr w1, [x0]\n"
    "	add w1, w1, #1\n"
    "	str w1, [x0]\n"
    "	b restart_start\n"
#else
    "	incl (%rdi)\n"
    "	jmp restart_start\n"
#endif
    );

__attribute__((used))
void thread_c(long self, long port, long func, long arg, long stack, long flags, long sp)
{
	static struct msg msg;

	if (func == 2) {
		/* Never returns: the process ends */
		thread_trap(MACH_NR(36), arg);
		restart_loop(&restarts);
	}
	event_name = port;
	if (func) {
		/* Let the first thread wait */
		long tv[2] = { 0, 20000 };

		msg.bits = MAKE_SEND;
		msg.remote = event_port;
		thread_trap(UNIX_NR(93), 0L, 0L, 0L, 0L, P(tv), 0L);
		thread_trap(MACH_NR(31), P(&msg), (long)SEND_MSG, 28L, 0L, 0L, 0L, 0L);
	}
	/* Free the stack, give up the port, signal the semaphore */
	thread_trap(UNIX_NR(361), self - stack - PAGE, stack + 2 * PAGE, port, arg);
}

/* An item is a semaphore */
__attribute__((used))
void workq_c(long self, long port, long stack, long item, long reuse, long zero, long sp)
{
	event_name = port;
	thread_trap(MACH_NR(33), item);
	thread_trap(UNIX_NR(368), 4L, 0L, 0L, 0L, 0L, 0L);
	/* It has been idle for too long */
	thread_trap(UNIX_NR(361), 0L, 0L, port, 0L, 0L, 0L);
}

static long set_event(long kq, u32 set, int flags, struct kevent *got)
{
	struct kevent change = { set, -8, flags, 0, 0, 5 };

	return UNIX(363, kq, P(&change), 1L, P(got), got ? 1L : 0L, 0L);
}

#ifdef __aarch64__
/* Since OS X 10.10. The messages come one by one, with their size. */
static void test_port_events(long kq)
{
	struct {
		u64 ident;
		short filter;
		unsigned short flags;
		u32 qos;
		u64 udata;
		u32 fflags, xflags;
		long data;
		u64 ext[4];
	} event = {
		/* EV_ADD, EV_DISPATCH, EV_UDATA_SPECIFIC and EV_VANISHED, for a message */
		.filter = -8, .flags = 0x381, .udata = 6, .fflags = 0x2 | 0x4 | 0x8,
	}, got = {};
	u32 port = new_port();

	event.ident = port;
	check("watch a port", UNIX(374, kq, P(&event), 1L, 0L, 0L, 0L, 0L, 1L), 0);
	check("no message", UNIX(374, kq, 0L, 0L, P(&got), 1L, 0L, 0L, 1L), 0);
	check("send", send_simple(port, MAKE_SEND, 1, 0, 0), 0);
	check("message", UNIX(374, kq, 0L, 0L, P(&got), 1L, 0L, 0L, 0L), 1);
	check("message ident", got.ident, port);
	check("message data", got.data, port);
	check("message is too large", got.fflags, 0x10004004);
	check("message size", got.ext[1], 28);
	check("only once", UNIX(374, kq, 0L, 0L, P(&got), 1L, 0L, 0L, 1L), 0);
	check("receive", receive(port, 0, sizeof(in), 0), 0);
	event.flags = 0x184;
	check("enable", UNIX(374, kq, P(&event), 1L, 0L, 0L, 0L, 0L, 1L), 0);
	check("no message", UNIX(374, kq, 0L, 0L, P(&got), 1L, 0L, 0L, 1L), 0);
	check("destroy the port", RPC(task, 3205, port), 0);
	check("port has vanished", UNIX(374, kq, 0L, 0L, P(&got), 1L, 0L, 0L, 0L), 1);
	check("vanished", got.flags, 0x390);
	check("vanished once", UNIX(374, kq, 0L, 0L, P(&got), 1L, 0L, 0L, 1L), 0);
}
#endif

#ifdef __aarch64__
/* pthread_create_suspended_np() */
static void test_suspended_thread(u32 done)
{
	int resumed = 0;
	u32 *names, count;

	event_name = 0;
	check("suspended thread", UNIX(360, 0L, (long)done, 0x10000L, 0L, 0x20000000L) != 0, 1);
	check("it does not run", MACH(38, (long)done, 0L, 20000000L), 49);
	check("it has not run", event_name, 0);
	check("task_threads", rpc_port(task, 3402, 0, 0, 0, 0), 0);
	names = (u32 *)OOL_ADDRESS(&reply.body[1]);
	count = OOL_SIZE(&reply.body[1]);
	check("task_threads, count", count, 2);
	for (u32 i = 0; i < count; i++)
		resumed += RPC(names[i], 3606) == 0;
	check("resume the only one", resumed, 1);
	check("it runs", MACH(36, (long)done), 0);
	check("its port", event_name != 0 && event_name != MACH(27), 1);
	RPC(task, VM_DEALLOCATE, ADDR(names), ADDR(4 * count));

	/* Never resumed: the process ends all the same */
	if (!do_fork()) {
		start_task();
		UNIX(366, P(thread_entry), P(workq_entry), (long)PAGE, 0L, 0L, 0x48L);
		do_exit(UNIX(360, 0L, 0L, 0x10000L, 0L, 0x20000000L) ? 7 : 8);
	}
	check("process with a suspended thread", wait_for(-1), 7 << 8);
}
#endif

static void test_kevent(void)
{
	static const long no_time[2];
	u32 a = new_port(), b = new_port(), done = new_semaphore(0), set;
	struct kevent got = {};
	long kq = UNIX(362, 0L);

	RPC(task, 3204, PORT_SET);
	set = RESULT(0);
	insert_member(a, set);
	insert_member(b, set);

#ifdef __aarch64__
	test_port_events(kq);
#else
	check("watch a port", set_event(kq, a, 1, &got), 1);
	check("watch a port, error", got.data, 45);
#endif
	check("watch nothing", set_event(kq, 0x7777, 1, &got), 1);
	check("watch nothing, error", got.data, 2);
	check("watch", set_event(kq, set, 1, 0), 0);
	check("no message", UNIX(363, kq, 0L, 0L, P(&got), 1L, P(no_time)), 0);
	check("send", send_simple(b, MAKE_SEND, 1, 0, 0), 0);
	check("message", UNIX(363, kq, 0L, 0L, P(&got), 1L, 0L), 1);
	check("message ident", got.ident, set);
	check("message data", got.data, b);
	check("message udata", got.udata, 5);
	check("still there", UNIX(363, kq, 0L, 0L, P(&got), 1L, P(no_time)), 1);
	check("receive", receive(set, 0, sizeof(in), 0), 0);
	check("no more", UNIX(363, kq, 0L, 0L, P(&got), 1L, P(no_time)), 0);

	/* Threads, that can only be registered once */
	test_thread_identifier(0);
	UNIX(366, P(thread_entry), P(workq_entry), (long)PAGE, 0L, 0L, 0x48L);
	test_thread_identifier(0x48);
	event_port = a;
	check("thread", UNIX(360, 1L, (long)done, 0x10000L, 0L, 0L) != 0, 1);
	check("message from a thread", UNIX(363, kq, 0L, 0L, P(&got), 1L, 0L), 1);
	check("its port", got.data, a);
	check("receive", receive(set, 0, sizeof(in), 0), 0);
	check("thread ends", MACH(36, (long)done), 0);
	check("port of the thread", port_type(event_name), 0);
	check("pthread_kill, ended", UNIX(328, (long)event_name, 0L), 3);

#ifdef __aarch64__
	test_suspended_thread(done);
#endif

	check("work queues", UNIX(367, 0L), 0);
	event_name = 0;
	check("item", UNIX(368, 1L, (long)done, 0L, 0L), 0);
	check("item runs", MACH(36, (long)done), 0);
	check("port of the item", port_type(event_name), TYPE(SEND));

	check("destroy the set", RPC(task, 3205, set), 0);
	check("destroyed set", UNIX(363, kq, 0L, 0L, P(&got), 1L, 0L), 1);
	check("destroyed set flags", got.flags, 0x8011);
	check("destroyed set once", UNIX(363, kq, 0L, 0L, P(&got), 1L, P(no_time)), 0);

	/* Left as it is for the end of the process */
	RPC(task, 3204, PORT_SET);
	set_event(kq, RESULT(0), 1, 0);
	RPC(task, 3205, a);
	RPC(task, 3205, b);
	RPC(task, 3205, done);
}

#define RANGE(start, length, recovery, flags) \
	L64(P(start)), (u32)((length) | (recovery) << 16), flags
#define RESTART_RANGE	RANGE(restart_start, restart_end - restart_start, \
			      restart_recovery - restart_start, 0)

static void wait_restarts(u32 count)
{
	for (u32 i = 0; i < 200 && restarts != count; i++)
		msleep(5);
}

#ifndef __i386__
static volatile u32 signals;

/* Where a signal handler starts. It returns to what the signal interrupted. */
static void restart_signal(long handler, long style, long sig, long info, long context, long token)
{
	signals++;
	thread_trap(UNIX_NR(184), context, style, token);
}

/* A handler can be entered in a range, which has to start over when it is left */
static void test_restart_signal(void)
{
	struct { long handler, tramp; u32 mask; int flags; } act = {
		1000, P(restart_signal), 0, 0x40,	/* SA_SIGINFO */
	};
	u32 mask = 1 << 29;
	long pid = UNIX(20);

	check("sigaction", UNIX(46, 30L, P(&act), 0L), 0);
	/* The other thread is the only one that takes it */
	check("sigmask", UNIX(329, 1L, P(&mask), 0L), 0);
	for (u32 i = 1; i <= 10; i++) {
		UNIX(37, pid, 30L, 1L);
		wait_restarts(50 + i);
	}
	check("signals", signals, 10);
	check("restarts after a signal", restarts, 60);
}
#endif

/* What Objective-C does before it frees a cache */
static void test_restartable(void)
{
	const u32 far = restart_end - restart_start;
	u32 wait, i, bad = 0;
	int child;

	check("synchronize, no ranges", rpc_port(task, 8001, 0, 0, 0, 0), 0);
	check("ranges, other threads", RPC(task, 8000, 1, RESTART_RANGE), 46);
	check("ranges, no such size", RPC(task, 8000, 2, RESTART_RANGE), -304);
	child = do_fork();
	if (child) {
		check("restartable ranges", wait_for(child), 0);
		return;
	}

	failures = 0;
	start_task();
	check("ranges, flags", RPC(task, 8000, 1, RANGE(restart_start, 4, 0, 1)), 4);
	check("ranges, too long", RPC(task, 8000, 1, RANGE(restart_start, 4097, 0, 0)), 4);
	check("ranges, recovery too far", RPC(task, 8000, 1, RANGE(restart_start, 4, 4097, 0)), 4);
	check("ranges, one in another", RPC(task, 8000, 2, RESTART_RANGE,
					    RANGE(restart_start + 1, far, 0, 0)), 4);
	/* Not in order */
	check("ranges", RPC(task, 8000, 3, RANGE(restart_recovery + 64, 4, 0, 0), RESTART_RANGE,
			    RANGE(restart_start - 64, 4, 0, 0)), 0);
	check("ranges, again", RPC(task, 8000, 1, RESTART_RANGE), 46);
	check("synchronize, one thread", rpc_port(task, 8001, 0, 0, 0, 0), 0);

	wait = new_semaphore(0);
	UNIX(366, P(thread_entry), P(workq_entry), (long)PAGE, 0L, 0L, 0L);
	check("thread to restart", UNIX(360, 2L, (long)wait, 0x10000L, 0L, 0L) != 0, 1);
	msleep(50);
	for (i = 0; i < 50; i++)
		bad += rpc_port(task, 8001, 0, 0, 0, 0) != 0;
	MACH(33, (long)wait);
	msleep(50);
	check("synchronize while it sleeps", bad, 0);
	check("not in a range then", restarts, 0);
	for (i = 1; i <= 50 && !bad; i++) {
		bad = rpc_port(task, 8001, 0, 0, 0, 0);
		wait_restarts(i);
		bad |= restarts != i;
	}
	check("restarts", bad, 0);
	msleep(20);
	check("no other restart", restarts, 50);
#ifndef __i386__
	test_restart_signal();
#endif
	do_exit(failures);
}

/* Audit sessions, which are given as ports */
struct auditinfo {
	u32	auid, mask[2], port, type, addr[4];
	s32	asid;
	u32	flags[2];
};

static void test_sessions(void)
{
	struct auditinfo info = { .auid = 501, .type = 4, .asid = -1 }, next = info, other = { .type = 4, .asid = -1 };
	u32 port, name = 0;

	check("setaudit_addr", UNIX(358, P(&info), 48L), 0);
	port = UNIX(428);
	check("session port", port_type(port), TYPE(SEND));
	/* What is received is what was set when it was sent */
	name = new_port();
	send_simple(name, MAKE_SEND, 1, 0, 0);
	check("setaudit_addr again", UNIX(358, P(&next), 48L), 0);
	check("receive, sessions", receive(name, 3 << 24, sizeof(in), 0), 0);
	check("audit user of the sender", in.body[1 + 5], 501);
	check("session of the sender", in.body[1 + 11], info.asid);
	send_simple(name, MAKE_SEND, 1, 0, 0);
	receive(name, 3 << 24, sizeof(in), 0);
	check("next session of the sender", in.body[1 + 11], next.asid);
	RPC(task, 3205, name);
	check("setaudit_addr, back", UNIX(358, P(&info), 48L), 0);
	check("session port again", UNIX(428), port);
	check("session port refs", port_refs(port, SEND), 2);
	check("session of a port", UNIX(429, (long)port), info.asid);
	check("session of a task", UNIX(429, (long)task), 22);
	check("session of nothing", UNIX(429, 0x7777L), 22);
	if (!do_fork()) {
		start_task();
		UNIX(358, P(&other), 48L);
		port = UNIX(428);
		UNIX(432, (long)info.asid, P(&name));
		if (other.asid == info.asid || port == name || port_type(name) != TYPE(SEND))
			do_exit(1);
		if (UNIX(429, (long)name) != info.asid)
			do_exit(2);
		/* It is in the first session now */
		do_exit((u32)UNIX(428) == name ? 0 : 3);
	}
	check("session in a child", wait_for(-1), 0);
	RPC(task, 3205, port);
}

static u32 task_for_pid(int pid, int want)
{
	u32 name = 0x7777;

	check("task_for_pid", MACH(45, (long)task, (long)pid, P(&name)), want);
	return name;
}

/* The ports of other processes */
static void test_task_for_pid(void)
{
	int self = UNIX(20), child, pid = 0;
	u32 port, name = 0x7777, end[2];

	check("own task", task_for_pid(self, 0), task);
	check("pid_for_task", MACH(46, (long)task, P(&pid)), 0);
	check("own pid", pid, self);
	check("pid 0", task_for_pid(0, 5), 0);
	check("no process", task_for_pid(99999, 5), 0);
	check("Linux process", task_for_pid(1, 5), 0);
	check("not from a task", MACH(45, (long)reply_port, (long)self, P(&name)), 5);
	check("not a task", MACH(46, (long)reply_port, P(&pid)), 5);
	check("no pid", pid, -1);
	check("bad address", MACH(46, (long)task, 1L), 5);

	end[0] = UNIX(42);
	end[1] = trap_rval2;
	child = do_fork();
	if (!child) {
		/* It has made no trap yet, and ends when told to */
		UNIX(3, (long)end[0], P(&name), 1L);
		start_task();
		UNIX(23, 1000L);
		name = 0x7777;
		if (MACH(45, (long)task, (long)self, P(&name)) != 5 || name)
			do_exit(1);
		do_exit(0);
	}
	port = task_for_pid(child, 0);
	check("task of a child", port_type(port), TYPE(SEND));
	check("same name again", task_for_pid(child, 0), port);
	check("two rights", port_refs(port, SEND), 2);
	check("pid of the child", MACH(46, (long)port, P(&pid)), 0);
	check("child", pid, child);
	check("no request on the child", RPC(port, 3204, 1), 5);
	UNIX(4, (long)end[1], P(&name), 1L);
	check("no right on a process of root", wait_for(child), 0);
	check("child is gone", MACH(46, (long)port, P(&pid)), 5);
	check("dead task", port_type(port), TYPE(DEAD_NAME));
	check("no child", task_for_pid(child, 5), 0);
	RPC(task, 3205, port);
	UNIX(6, (long)end[0]);
	UNIX(6, (long)end[1]);
}

/* Objects made from memory, which other processes can map */
static u32 memory_entry(void *address, u32 size, u32 permission, u32 parent, u32 want)
{
	check("make_memory_entry", RPC_RIGHT(task, ENTRY, COPY_SEND, parent, L64(size),
					     L64((unsigned long)address), permission), want);
	return want ? 0 : reply.body[1];
}

/* After the descriptor and what tells the byte order */
#define ENTRY_SIZE	(reply.body[6])

static u32 *map_entry(u32 to, u32 entry, u32 size, u32 offset, u32 copy, u32 prot, u32 max,
		      u32 want)
{
	check("map entry", RPC_RIGHT(to, VM_MAP, COPY_SEND, entry, ADDR(0), ADDR(size), ADDR(0), 1,
				     ADDR(offset), copy, prot, max, 1), want);
	return want ? 0 : (u32 *)RESULT_ADDR;
}

static void test_share_while_writing(void)
{
	const u32 size = 0x200000;
	u32 entry, *p, i, k;

	for (i = 0; i < 10; i++) {
		RPC(task, VM_ALLOCATE, ADDR(0), ADDR(size), 1);
		p = (u32 *)RESULT_ADDR;
		for (k = 1024; k < size / 4; k += 1024)
			p[k] = k;
		counter = p;
		thread_wait = 2;
		MACH(33, (long)thread_go);
		while (!*(volatile u32 *)p)
			relax();
		entry = memory_entry(p, size, 3, 0, 0);
		MACH(61, 0L, 2L, 5L);
		counter = 0;
		MACH(36, (long)thread_done);
		check("writes while sharing", thread_result, 0);
		RPC(task, 3205, entry);
		RPC(task, VM_DEALLOCATE, ADDR(p), ADDR(size));
	}
}

/* STATE_ANY has a header that says which one follows */
#ifdef __i386__
enum { STATE = 1, STATE_COUNT = 16, STATE_SP = 7, STATE_ANY = 7, ANY_COUNT = 44 };
#elif defined(__aarch64__)
enum { STATE = 6, STATE_COUNT = 68, STATE_SP = 62, STATE_ANY = 1, ANY_COUNT = 70 };
#else
enum { STATE = 4, STATE_COUNT = 42, STATE_SP = 14, STATE_ANY = 7, ANY_COUNT = 44 };
#endif

static int on_thread_stack(u32 *state)
{
	unsigned long sp = GET_ADDR(&state[STATE_SP]);

	return sp > P(thread_stack) && sp <= P(thread_stack) + sizeof(thread_stack);
}

/* thread_info(): times, usage, policy, state, flags, suspensions, sleep */
static void check_thread_info(const char *name, u32 thread, u32 state, u32 suspended)
{
	check(name, RPC(thread, 3612, 3, 10), 0);
	check("thread_info, count", RESULT(0), 10);
	check("thread_info, times", RESULT(2) < 1000000 && RESULT(4) < 1000000, 1);
	check("thread_info, usage", RESULT(5) <= 1000, 1);
	check("thread_info, policy", RESULT(6), 1);
	check("thread_info, state", RESULT(7), state);
	check("thread_info, suspended", RESULT(9), suspended);
	check("thread_info, other", RESULT(8) | RESULT(10), 0);
}

/* What the garbage collector of Objective-C does to other threads */
static void test_suspend(void)
{
	static u32 memory;
	u32 i, before, moved = 0, bad = 0, sem = new_semaphore(0);

	/* One that computes */
	counter = &memory;
	thread_wait = 2;
	thread_result = -1;
	MACH(33, (long)thread_go);
	while (!*(volatile u32 *)&memory)
		relax();
	for (i = 0; i < 200; i++) {
		if (RPC(thread_self, 3605))
			bad++;
		before = *(volatile u32 *)&memory;
		if (RPC(thread_self, 3603, STATE, 144) || RESULT(0) != STATE_COUNT ||
		    !on_thread_stack(&RESULT(1)))
			bad++;
		if (i % 20 == 0)
			MACH(61, 0L, 2L, 2L);
		moved += *(volatile u32 *)&memory != before;
		if (RPC(thread_self, 3606))
			bad++;
	}
	check("suspend a thread that runs", bad, 0);
	check("suspended thread is stopped", moved, 0);
	check("suspend twice", RPC(thread_self, 3605) | RPC(thread_self, 3605), 0);
	check("resume once", RPC(thread_self, 3606), 0);
	before = *(volatile u32 *)&memory;
	msleep(20);
	check("still stopped", *(volatile u32 *)&memory, before);
	check_thread_info("info of a stopped thread", thread_self, 2, 1);
	check("resume twice", RPC(thread_self, 3606), 0);
	msleep(50);
	check("runs again", *(volatile u32 *)&memory != before, 1);
	check("resume too much", RPC(thread_self, 3606), 5);
	check_thread_info("info of a thread that runs", thread_self, 1, 0);
	check("thread_info, has run", RESULT(1) * 1000000 + RESULT(2) > 1000, 1);
	check_thread_info("info of the current thread", MACH(27), 1, 0);
	check("thread_info 5", RPC(MACH(27), 3612, 5, 28), 0);
	check("thread_info 5, count", RESULT(0), 28);
	check("thread_info 5, has run", result64(1) + result64(3) > 0, 1);
	check("thread_info 5, usage", RESULT(5) <= 1000, 1);
	check("thread_info 5, policy and state", RESULT(6) == 1 && RESULT(7) == 1, 1);
	check("thread_info 5, flags and sleep", RESULT(8) | RESULT(9), 0);
	check("thread_info 5, priorities", RESULT(10) | RESULT(11), 31);
	check("thread_info 5, highest priority", RESULT(12), 63);
	check("thread_info 5, no name", RESULT(13), 0);
	check("thread_info 5, too short", RPC(MACH(27), 3612, 5, 27), 4);
	check("thread_info, larger", RPC(thread_self, 3612, 3, 12), 0);
	check("thread_info, larger, count", RESULT(0), 10);
	check("thread_info, too short", RPC(thread_self, 3612, 3, 9), 4);
	check("thread_info, wrong kind", RPC(thread_self, 3612, 99, 12), 4);
	check("thread_info of a task", RPC(task, 3612, 3, 10), 4);
	check("identifier of a thread", RPC(thread_self, 3612, 4, 6), 0);
	check("identifier of a thread, another", result64(1) && result64(1) != UNIX(372), 1);
	check("state of a thread that runs", RPC(thread_self, 3603, STATE, STATE_COUNT), 0);
	check("state, stack", on_thread_stack(&RESULT(1)), 1);
	check("state, any kind", RPC(thread_self, 3603, STATE_ANY, 144), 0);
	check("state, count", RESULT(0), ANY_COUNT);
	check("state, kind", RESULT(1), STATE);
	check("state, count of the kind", RESULT(2), STATE_COUNT);
	check("state, stack", on_thread_stack(&RESULT(3)), 1);
	check("state, too short", RPC(thread_self, 3603, STATE, STATE_COUNT - 1), 4);
	check("state, wrong kind", RPC(thread_self, 3603, STATE + 10, 144), 4);
	check("state of a task", RPC(task, 3603, STATE, 144), 4);
	check("state of the current thread", RPC(MACH(27), 3603, STATE, 144), 0);
	check("not on the other stack", on_thread_stack(&RESULT(1)), 0);
	counter = 0;
	MACH(36, (long)thread_done);

	/* One that waits, and goes on waiting */
	start_waiting(sem, 1);
	bad = 0;
	for (i = 0; i < 200; i++)
		bad += RPC(thread_self, 3605) || RPC(thread_self, 3603, STATE, 144) ||
		       !on_thread_stack(&RESULT(1)) || RPC(thread_self, 3606);
	check("suspend a thread that waits", bad, 0);
	check("wait goes on", thread_result, -1U);
	msleep(20);
	check_thread_info("info of a thread that waits", thread_self, 3, 0);
	RPC(thread_self, 3605);
	MACH(33, (long)sem);
	msleep(30);
	check("wait is over, but stopped", thread_result, -1U);
	RPC(thread_self, 3606);
	MACH(36, (long)thread_done);
	check("wait returns", thread_result, 0);

	/* The current thread: only the end of the process gets it out */
	i = do_fork();
	if (!i) {
		start_task();
		RPC(MACH(27), 3605);
		do_exit(9);
	}
	msleep(200);
	UNIX(37, (long)i, 9L, 1L);
	check("kill a suspended thread", wait_for(i), 9);

	RPC(task, 3205, sem);
}

static u32 remap(u32 to, unsigned long address, u32 size, u32 flags, u32 from, const void *source,
		 u32 copy)
{
	return RPC_RIGHT(to, VM_REMAP, COPY_SEND, from, ADDR(address), ADDR(size), ADDR(0), flags,
			 ADDR(source), copy, 1);
}

/* The two protections, after the address */
#define REMAP_PROT	(reply.body[3 + ADDR_WORDS] | reply.body[4 + ADDR_WORDS] << 4)

/* In a process, then with a child that has its part in test_shared_memory() */
static void test_remap(u32 child, int down, int up)
{
	u32 *p, *q, *r, *theirs = 0, byte = 0;

	RPC(task, VM_ALLOCATE, ADDR(0), ADDR(4 * PAGE), 1);
	p = (u32 *)RESULT_ADDR;
	p[1] = 1;
	check("remap", remap(task, 0, PAGE, 1, task, p, 0), 0);
	q = (u32 *)RESULT_ADDR;
	check("remap, protections", REMAP_PROT, 0x73);
	q[2] = 2;
	p[3] = 3;
	check("remap, shared", q[1] == 1 && p[2] == 2 && q[3] == 3, 1);
	check("remap, copy", remap(task, 0, 4 * PAGE, 1, task, p, 1), 0);
	r = (u32 *)RESULT_ADDR;
	check("remap, copy is another", r != p && r != q, 1);
	p[1] = 9;
	r[2] = 9;
	check("remap, copied", r[1] == 1 && p[2] == 2 && r[PAGE - 1] == 0, 1);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(4 * PAGE));
	check("remap, fixed", remap(task, P(r), PAGE, 0, task, p, 0), 0);
	check("remap, in use", remap(task, P(r), PAGE, 0, task, p, 0), 3);
	check("remap, overwrite", remap(task, P(r), PAGE, 0x4000, task, q, 0), 0);
	check("remap, overwritten", r[1], 9);
	check("remap, nothing there", remap(task, 0, PAGE, 1, task, (void *)PAGE, 0), 1);
	check("remap, not a task", remap(task, 0, PAGE, 1, MACH(27), p, 0), 4);
	check("remap, no size", remap(task, 0, 0, 1, task, p, 0), 4);
	/* Code, as Objective-C does for the functions of blocks */
	check("remap, code", remap(task, 0, PAGE, 1, task, (void *)(P(on_thread_stack) & -(long)PAGE),
				   0), 0);
	check("remap, code protection", REMAP_PROT & 7, 5);
	check("remap, same code", *(u32 *)(RESULT_ADDR + (P(on_thread_stack) & (PAGE - 1))),
	      *(u32 *)P(on_thread_stack));
	RPC(task, VM_PROTECT, ADDR(p), ADDR(PAGE), 0, 1);
	check("remap, read only", remap(task, 0, PAGE, 1, task, p, 0), 0);
	check("remap, read only, protections", REMAP_PROT, 0x71);

	/* From the child, whose memory was not shared, and to it */
	UNIX(3, (long)up, P(&theirs), (long)sizeof(theirs));
	check("remap from a child", remap(task, 0, 2 * PAGE, 1, child, theirs, 0), 0);
	p = (u32 *)RESULT_ADDR;
	check("data of the child", p[1], 11);
	p[2] = 22;
	check("remap a copy from a child", remap(task, 0, 2 * PAGE, 1, child, theirs, 1), 0);
	r = (u32 *)RESULT_ADDR;
	q[1] = 33;
	check("remap to a child", remap(child, 0, PAGE, 1, task, q, 0), 0);
	theirs = (u32 *)RESULT_ADDR;
	check("remap over a child", remap(child, P(theirs), PAGE, 0, task, q, 0), 3);
	check("remap over a child, forced", remap(child, P(theirs), PAGE, 0x4000, task, q, 0), 5);
	UNIX(4, (long)down, P(&theirs), (long)sizeof(theirs));
	UNIX(3, (long)up, P(&byte), 1L);
	check("write of the child", q[2], 44);
	check("write of the child to its own", p[1], 55);
	check("copy from before", r[1], 11);
}

static void test_shared_memory(void)
{
	u32 entry, part, port, name = 0, reader, *p, *q, *r, i, bad = 0;
	int child, down[2], up[2];

	RPC(task, VM_ALLOCATE, ADDR(0), ADDR(64 * PAGE), 1);
	p = (u32 *)RESULT_ADDR;
	for (i = 0; i < 8 * PAGE; i++)
		p[i] = i;
	/* The size is extended to a page */
	entry = memory_entry(p, 0x40, 3, 0, 0);
	check("entry type", port_type(entry), TYPE(SEND));
	check("entry size", ENTRY_SIZE, PAGE);
	RPC(task, 3205, entry);
	entry = memory_entry(p + PAGE / 4, 63 * PAGE, 3, 0, 0);
	check("entry size", ENTRY_SIZE, 63 * PAGE);
	for (i = 0; i < 16 * PAGE; i++)
		bad += p[i] != (i < 8 * PAGE ? i : 0);
	check("same data after sharing", bad, 0);
	q = map_entry(task, entry, 63 * PAGE, 0, 0, 3, 3, 0);
	for (i = 0; i < 63 * PAGE / 4; i++)
		bad += q[i] != p[i + PAGE / 4];
	check("shared data", bad, 0);
	q[5] = 1234;
	p[PAGE / 4 + 6] = 5678;
	check("write to the map", p[PAGE / 4 + 5], 1234);
	check("write to the origin", q[6], 5678);
	r = map_entry(task, entry, PAGE, PAGE, 0, 1, 1, 0);
	check("map with an offset", r[3], 2 * PAGE / 4 + 3);
	check("read only for good", RPC(task, VM_PROTECT, ADDR(r), ADDR(PAGE), 0, 3), 2);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(PAGE));
	r = map_entry(task, entry, PAGE, 0, 1, 3, 3, 0);
	r[5] = 1;
	check("map of a copy", q[5], 1234);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(PAGE));
	map_entry(task, entry, PAGE, 63 * PAGE, 0, 3, 3, 4);
	map_entry(task, entry, 64 * PAGE, 0, 0, 3, 3, 4);
	map_entry(task, entry, PAGE, 0, 0, 7, 7, 17);

	/* Again on shared memory, and from another object */
	reader = memory_entry(q, PAGE, 1, 0, 0);
	r = map_entry(task, reader, PAGE, 0, 0, 1, 1, 0);
	check("entry of a map", r[5], 1234);
	map_entry(task, reader, PAGE, 0, 0, 3, 3, 17);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(PAGE));
	part = memory_entry((void *)PAGE, 2 * PAGE, 3, entry, 0);
	r = map_entry(task, part, PAGE, PAGE, 0, 3, 3, 0);
	check("entry of an entry", r[1], 3 * PAGE / 4 + 1);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(PAGE));
	memory_entry(0, PAGE, 3, reader, 2);
	memory_entry((void *)(63 * PAGE), PAGE, 3, entry, 4);
	check("same entry", memory_entry(p + PAGE / 4, 63 * PAGE, 0x80003, entry, 0), entry);
	RPC(task, 3206, entry);
	RPC(task, 3205, part);
	part = memory_entry(0, 2 * PAGE, 0x20003, 0, 0);
	r = map_entry(task, part, 2 * PAGE, 0, 0, 3, 3, 0);
	check("new memory", r[2 * PAGE / 4 - 1], 0);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(2 * PAGE));
	RPC(task, 3205, part);
	/* Where the data is in its page is kept, for who asks for it */
	part = memory_entry(p + 5, 0x40, 0x100003, 0, 0);
	check("entry size from the data", ENTRY_SIZE, PAGE - 20);
	check("map at the data",
	      RPC_RIGHT(task, VM_MAP, COPY_SEND, part, ADDR(0), ADDR(0x40), ADDR(0),
			0x100001, ADDR(0), 0, 3, 3, 1), 0);
	r = (u32 *)RESULT_ADDR;
	check("address of the data", (unsigned long)r % PAGE, 20);
	check("the data", r[0], 5);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(0x40));
	r = map_entry(task, part, PAGE, 0, 0, 3, 3, 0);
	check("address of the page", (unsigned long)r % PAGE, 0);
	check("the page", r[5], 5);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(PAGE));
	RPC(task, 3205, part);
	memory_entry(0, PAGE, 0x120003, 0, 4);
	memory_entry((void *)PAGE, PAGE, 3, 0, 1);
	memory_entry(p, 0, 3, 0, 4);
	memory_entry(p, PAGE, 0x800003, 0, 18);
	RPC(task, VM_PROTECT, ADDR(p), ADDR(PAGE), 0, 1);
	memory_entry(p, PAGE, 3, 0, 17);
	check("purgable, get", RPC(task, PURGABLE, ADDR(q), 1, 7), 0);
	check("purgable, state", RESULT(0), 0);
	check("purgable, set", RPC(task, PURGABLE, ADDR(q), 0, 1), 0);
	check("purgable, read only", RPC(task, PURGABLE, ADDR(p), 0, 0), 2);
	check("purgable, nothing", RPC(task, PURGABLE, ADDR(PAGE), 0, 0), 1);
	check("purgable, unknown", RPC(task, PURGABLE, ADDR(q), 3, 0), 4);

	/* In another process, that waits for its address */
	down[0] = UNIX(42);
	down[1] = trap_rval2;
	up[0] = UNIX(42);
	up[1] = trap_rval2;
	child = do_fork();
	if (!child) {
		start_task();
		UNIX(3, (long)down[0], P(&r), (long)sizeof(r));
		if (r[5] != 1234)
			do_exit(1);
		r[7] = 4321;
		UNIX(4, (long)up[1], P(&r), 1L);
		/* For test_remap(), with memory that is only here */
		RPC(task, VM_ALLOCATE, ADDR(0), ADDR(2 * PAGE), 1);
		p = (u32 *)RESULT_ADDR;
		p[1] = 11;
		UNIX(4, (long)up[1], P(&p), (long)sizeof(p));
		UNIX(3, (long)down[0], P(&q), (long)sizeof(q));
		if (p[2] != 22 || q[1] != 33)
			do_exit(4);
		q[2] = 44;
		p[1] = 55;
		UNIX(4, (long)up[1], P(&p), 1L);
		UNIX(3, (long)down[0], P(&r), (long)sizeof(r));
		if (r[7] != 4321)
			do_exit(2);
		/* Can't write to it: this returns an error */
		do_exit(UNIX(116, P(r), 0L) == 14 ? 0 : 3);
	}
	port = task_for_pid(child, 0);
	r = map_entry(port, entry, 63 * PAGE, 0, 0, 3, 3, 0);
	UNIX(4, (long)down[1], P(&r), (long)sizeof(r));
	UNIX(3, (long)up[0], P(&name), 1L);
	check("write of the child", q[7], 4321);
	test_remap(port, down[1], up[0]);
	/* An object of what the child has, and then it is taken away */
	check("entry from a child", RPC_RIGHT(port, ENTRY, COPY_SEND, 0, L64(PAGE),
					      L64(FREE + 0x100000), 3), 1);
	check("remap to a chosen address", remap(port, FREE + 0x100000, PAGE, 0, task, q, 0), 0);
	check("entry from a child", RPC_RIGHT(port, ENTRY, COPY_SEND, 0, L64(PAGE),
					      L64(FREE + 0x100000), 3), 0);
	part = reply.body[1];
	r = map_entry(task, part, PAGE, 0, 0, 3, 3, 0);
	r[9] = 99;
	check("entry from a child, shared", q[9], 99);
	RPC(task, VM_DEALLOCATE, ADDR(r), ADDR(PAGE));
	RPC(task, 3205, part);
	check("deallocate in a child",
	      RPC(port, VM_DEALLOCATE, ADDR(FREE + 0x100000), ADDR(PAGE)), 0);
	check("deallocated in a child", RPC_RIGHT(port, ENTRY, COPY_SEND, 0, L64(PAGE),
						  L64(FREE + 0x100000), 3), 1);
	check("not in this process", q[9], 99);
	check("deallocate nothing in a child", RPC(port, VM_DEALLOCATE, ADDR(FREE), ADDR(0)), 0);
	check("new memory in the child", RPC_RIGHT(port, VM_MAP, COPY_SEND, 0, ADDR(0), ADDR(2 * PAGE),
						   ADDR(0), 1, ADDR(0), 0, 3, 7, 1), 0);
#ifdef __i386__
	check("from the bottom", RESULT_ADDR >> 28 && RESULT_ADDR < 0x40000000, 1);
#endif
	check("not over it", RPC_RIGHT(port, VM_MAP, COPY_SEND, 0, ADDR(RESULT_ADDR), ADDR(PAGE),
				       ADDR(0), 0, ADDR(0), 0, 3, 7, 1), 3);
	check("object at a chosen address",
	      RPC_RIGHT(port, VM_MAP, COPY_SEND, entry, ADDR(FREE), ADDR(PAGE), ADDR(0), 0,
			ADDR(0), 0, 3, 3, 1), 0);
	check("chosen address", RESULT_ADDR, FREE);
	check("too high", RPC_RIGHT(port, VM_MAP, COPY_SEND, entry, ADDR(-2L * PAGE), ADDR(PAGE),
				    ADDR(0), 0, ADDR(0), 0, 3, 3, 1), 3);
	check("too low", RPC_RIGHT(port, VM_MAP, COPY_SEND, entry, ADDR(0), ADDR(PAGE),
				   ADDR(0), 0, ADDR(0), 0, 3, 3, 1), 1);
	check("not at an address in use",
	      RPC_RIGHT(port, VM_MAP, COPY_SEND, entry, ADDR(r), ADDR(PAGE), ADDR(0), 0x4000,
			ADDR(0), 0, 3, 3, 1), 5);
	check("no other request", RPC(port, VM_ALLOCATE, ADDR(0), ADDR(PAGE), 1), 5);
	check("aligned in the child",
	      RPC_RIGHT(port, VM_MAP, COPY_SEND, entry, ADDR(0), ADDR(PAGE), ADDR(0xfffff), 1,
			ADDR(0), 0, 1, 1, 1), 0);
	check("alignment", RESULT_ADDR & 0xfffff, 0);
	r = (u32 *)RESULT_ADDR;
	UNIX(4, (long)down[1], P(&r), (long)sizeof(r));
	check("memory in the child", wait_for(child), 0);
	check("map in a dead task", RPC_RIGHT(port, VM_MAP, COPY_SEND, entry, ADDR(0), ADDR(PAGE),
					      ADDR(0), 1, ADDR(0), 0, 3, 3, 1) != 0, 1);
	RPC(task, 3205, port);

	/* The memory stays when the object goes */
	RPC(task, 3205, entry);
	RPC(task, 3205, reader);
	check("memory without the object", q[5], 1234);
	RPC(task, VM_DEALLOCATE, ADDR(q), ADDR(63 * PAGE));
	RPC(task, VM_DEALLOCATE, ADDR(p), ADDR(64 * PAGE));
	for (i = 0; i < 2; i++) {
		UNIX(6, (long)down[i]);
		UNIX(6, (long)up[i]);
	}
}

static void test_threads_list(void)
{
	u32 thread = MACH(27), *names;

	check("task_threads", rpc_port(task, 3402, 0, 0, 0, 0), 0);
	check("task_threads, count", OOL_SIZE(&reply.body[1]), reply.body[3 + OOL_WORDS]);
	names = (u32 *)OOL_ADDRESS(&reply.body[1]);
	check("task_threads, first", names[0], thread);
	RPC(task, VM_DEALLOCATE, ADDR(names), ADDR(4));
}

/* A string in a request: an offset, the size, and whole words */
static u32 *put_string(u32 *p, const char *string)
{
	char *to = (char *)(p + 2);
	u32 n = 0;

	*p++ = 0;
	do
		to[n] = string[n];
	while (string[n++]);
	*p = n;
	while (n & 3)
		to[n++] = 0;
	return (u32 *)(to + n);
}

static u32 from_path(u32 master, const char *path)
{
	u32 args[64], n = put_string(args, path) - args;

	check("registry entry", rpc_port(master, 2809, 0, 0, n, args), 0);
	return reply.body[1];
}

/* What IORegisterForSystemPower() does */
static void test_iokit(void)
{
	const char root[] = "IOPower:/IOPowerConnection/IOPMrootDomain";
	u32 master, power, connect, notify, port = new_port(), args[64], *p;
	const u32 wide = sizeof(long) / 4, id = sizeof(long) == 8 ? 2869 : 2850;
	struct msg msg;

	check("io_master", rpc_port(MACH(29), 205, 0, 0, 0, 0), 0);
	master = reply.body[1];
	check("io_master type", port_type(master), TYPE(SEND));
	check("no such entry", from_path(master, "IOService:/"), 0);
	power = from_path(master, root);
	check("entry type", port_type(power), TYPE(SEND));
	args[0] = 0;
	args[1] = 100;
	check("entry, bad size", rpc_port(master, 2809, 0, 0, 4, args), -304);
	args[1] = 8;
	args[2] = args[3] = 0x41414141;
	check("entry, no end", rpc_port(master, 2809, 0, 0, 4, args), -304);
	check("entry, not the master", RPC(power, 2809, 0, 1, 0), 4);

	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8 | COMPLEX, .remote = power,
			    .local = reply_port, .id = 2862,
			    .body = { 2, task, 0, COPY_SEND << 16,
				      OOL(0, 0, 1 << 24 | 1 << 8), 0, 1, 0, 0, 1, 0 } };
	check("io_service_open", mach_msg(&msg, SEND_MSG | RCV_MSG, 24 + 4 * (10 + OOL_WORDS),
					  sizeof(msg), reply_port, 0), 0);
	check("io_service_open, id", msg.id, 2962);
	check("io_service_open, size", msg.size, 24 + 4 * 7);
	check("io_service_open, result", msg.body[6], 0);
	connect = msg.body[1];
	check("connection type", port_type(connect), TYPE(SEND));
	check("old io_service_open", RPC_RIGHT(power, 2815, COPY_SEND, task, 0), 0);
	RPC(task, 3205, reply.body[1]);
	check("open, not a task", RPC_RIGHT(power, 2815, COPY_SEND, power, 0),
	      (s32)0xe00002c2);

	p = put_string(args, "IOAppPowerStateInterest");
	*p++ = 8;
	p += 8 * wide;
	check("interest", rpc_port(power, id, MAKE_SEND, port, p - args, args), 0);
	notify = reply.body[1];
	check("notification type", port_type(notify), TYPE(SEND));
	check("interest, too short", rpc_port(power, id, MAKE_SEND, port, p - args - 1, args), -304);
	p = put_string(args, "Nothing");
	*p++ = 0;
	check("interest, unknown", rpc_port(power, id, MAKE_SEND, port, p - args, args),
	      (s32)0xe00002c7);
	check("no notification", receive(port, RCV_TIMEOUT, sizeof(in), 20), 0x10004003);
	check("release the notification", RPC(task, 3206, notify), 0);
	check("notification is gone", port_type(notify), 0);
	/* A search, which finds nothing */
	p = put_string(args, "<dict><key>IOProviderClass</key><string>IOMedia</string></dict>");
	check("search", rpc_port(master, 2804, 0, 0, p - args, args), 0);
	notify = reply.body[1];
	check("iterator type", port_type(notify), TYPE(SEND));
	check("iterator is valid", rpc_port(notify, 2834, 0, 0, 0, 0), 0);
	check("iterator is valid", RESULT(0), 1);
	check("nothing found", rpc_port(notify, 2802, 0, 0, 0, 0), (s32)0xe00002c0);
	check("iterator, again", rpc_port(notify, 2803, 0, 0, 0, 0), 0);
	RPC(task, 3205, notify);
	check("search, too long", rpc_port(master, 2804, 0, 0, p - args + 1, args), -304);
	p = put_string(put_string(args, "IOServicePublish"), "<dict></dict>");
	*p++ = 4;
	p += 4 * wide;
	check("wait for a service", rpc_port(master, id - 1, MAKE_SEND, port, p - args, args), 0);
	notify = reply.body[1];
	check("no service yet", rpc_port(notify, 2802, 0, 0, 0, 0), (s32)0xe00002c0);
	RPC(task, 3205, notify);
	check("wait, too short", rpc_port(master, id - 1, MAKE_SEND, port, p - args - 1, args),
	      -304);
	check("root", rpc_port(master, 2827, 0, 0, 0, 0), 0);
	notify = reply.body[1];
	check("root type", port_type(notify), TYPE(SEND));
	p = put_string(args, "IOPlatformUUID");
	check("property", rpc_port(notify, 2805, 0, 0, p - args, args), (s32)0xe00002f0);
	check("property, power", rpc_port(power, 2805, 0, 0, p - args, args), (s32)0xe00002f0);
	check("property, not an entry", rpc_port(master, 2805, 0, 0, p - args, args), 4);
	check("property, too long", rpc_port(power, 2805, 0, 0, p - args + 1, args), -304);
	p = put_string(put_string(args, "IOService"), "IOPlatformUUID");
	*p++ = 1;
	check("property, all", rpc_port(notify, 2855, 0, 0, p - args, args), (s32)0xe00002f0);
	check("property, all, short", rpc_port(notify, 2855, 0, 0, p - args - 1, args), -304);
	RPC(task, 3205, notify);
	check("superclass", rpc_port(power, 2860, 0, 0, 0, 0), -303);

	check("io_service_close", rpc_port(connect, 2816, 0, 0, 0, 0), 0);
	RPC(task, 3205, connect);
	RPC(task, 3205, power);
	RPC(task, 3205, master);
	RPC(task, 3205, port);
}

static int new_pipe(int *write)
{
	int read = UNIX(42);

	*write = trap_rval2;
	return read;
}

/* Whether the last writer is gone. The pipe is empty and does not block. */
static int pipe_ended(int fd)
{
	char c;

	return UNIX(3, (long)fd, P(&c), 1L) == 0;
}

/* Ports for open files */
static void test_fileports(void)
{
	u32 file = 0, again = 0, port = new_port(), name;
	struct msg msg;
	int in_fd, out_fd, fd, i;
	char c = 0;

	in_fd = new_pipe(&out_fd);
	UNIX(92, (long)in_fd, 4L, 4L);
	check("fileport", UNIX(430, (long)out_fd, P(&file)), 0);
	check("fileport type", port_type(file), TYPE(SEND));
	check("fileport again", UNIX(430, (long)out_fd, P(&again)), 0);
	check("fileport, another", again && again != file, 1);
	RPC(task, 3206, again);
	UNIX(6, (long)out_fd);
	check("fileport keeps the file", pipe_ended(in_fd), 0);
	fd = UNIX(431, (long)file);
	check("file of a port", UNIX(4, (long)fd, P("x"), 1L), 1);
	check("file of a port, data", UNIX(3, (long)in_fd, P(&c), 1L) == 1 && c == 'x', 1);
	check("file of a port, flags", UNIX(92, (long)fd, 1L), 1);
	UNIX(6, (long)fd);
	check("fileport is no request port", RPC(file, 3204, 1), 4);

	/* Another process, which only has the port */
	RPC_RIGHT(task, 3410, COPY_SEND, file, 4);
	i = do_fork();
	if (!i) {
		start_task();
		RPC(task, 3409, 4);
		name = RESULT_PORT;
		fd = UNIX(431, (long)name);
		do_exit(UNIX(4, (long)fd, P("y"), 1L) == 1 ? 0 : 1);
	}
	check("fileport in a child", wait_for(i), 0);
	check("fileport in a child, data", UNIX(3, (long)in_fd, P(&c), 1L) == 1 && c == 'y', 1);
	RPC_RIGHT(task, 3410, COPY_SEND, 0, 4);
	check("fileport of a child is gone", pipe_ended(in_fd), 0);

	/* In a message that nobody receives */
	msg = (struct msg){ .bits = MAKE_SEND | COMPLEX, .remote = port,
			    .body = { 1, file, 0, MOVE_SEND << 16 } };
	check("send a fileport", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0);
	check("fileport left", port_type(file), 0);
	check("fileport in a queue", pipe_ended(in_fd), 0);
	RPC(task, 3205, port);
	check("fileport is gone", pipe_ended(in_fd), 1);

	check("fileport, bad address", UNIX(430, (long)in_fd, 1L), 14);
	check("fileport, no file", UNIX(430, 99L, P(&file)), 9);
	fd = UNIX(362);
	check("fileport of a kqueue", UNIX(430, (long)fd, P(&file)), 22);
	UNIX(6, (long)fd);
	check("no file of a task", UNIX(431, (long)task), 22);
	check("no file of no port", UNIX(431, 0x7777L), 22);
	check("no file of nothing", UNIX(431, 0L), 22);

	/* A socket */
	UNIX(135, 1L, 1L, 0L, P(msg.body));
	in_fd = msg.body[0];
	out_fd = msg.body[1];
	check("fileport of a socket", UNIX(430, (long)out_fd, P(&file)), 0);
	UNIX(6, (long)out_fd);
	UNIX(92, (long)in_fd, 4L, 4L);
	check("fileport keeps the socket", pipe_ended(in_fd), 0);
	check("release the socket", RPC(task, 3205, file), 0);
	check("socket is gone", pipe_ended(in_fd), 1);
	UNIX(6, (long)in_fd);
}

static void test_policies(void)
{
	u32 thread = MACH(27);

	check("precedence", RPC(thread, 3617, 3, 1, 5), 0);
	check("extended policy", RPC(thread, 3617, 1, 1, 1), 0);
	check("time constraint", RPC(thread, 3617, 2, 4, 1000, 100, 500, 1), 0);
	check("time constraint, wrong", RPC(thread, 3617, 2, 4, 1000, 600, 500, 1), 4);
	check("time constraint, short", RPC(thread, 3617, 2, 3, 1000, 100, 500), 4);
	check("unknown policy", RPC(thread, 3617, 9, 1, 5), 4);
	check("policy, bad size", RPC(thread, 3617, 3, 2, 5), -304);
	check("task policy", RPC(task, 3420, 1, 1, 1), 0);
	check("task policy, short", RPC(task, 3420, 1, 0), 4);
}

static void test_task_name(void)
{
	u32 name = 0x7777, other = 0, end[2], pid = 0, port;
	int child;

	check("own task name", MACH(44, (long)task, (long)UNIX(20), P(&name)), 0);
	check("task name type", port_type(name), TYPE(SEND));
	check("task name is another port", name != task, 1);
	check("task name, no control", RPC(name, 3204, 1), 4);
	check("identity token", RPC(task, 3457), 0);
	check("identity token, same process", RESULT_PORT, name);
	RPC(task, 3206, name);
	check("port of a token, name", RPC(name, 3458, 3), 0);
	check("port of a token, name", RESULT_PORT, name);
	RPC(task, 3206, name);
	check("port of a token, control", RPC(name, 3458, 0), 0);
	check("port of a token, control", RESULT_PORT, task);
	RPC(task, 3206, task);
	check("port of a token, unknown", RPC(name, 3458, 4), 4);
	check("task name, no pid", MACH(46, (long)name, P(&pid)), 5);
	check("task name, no process", MACH(44, (long)task, 99999L, P(&other)), 5);
	check("task name, null", other, 0);
	end[0] = UNIX(42);
	end[1] = trap_rval2;
	child = do_fork();
	if (!child) {
		start_task();
		UNIX(3, (long)end[0], P(&name), 1L);
		/* A token from root does not give control to others */
		MACH(44, (long)task, (long)UNIX(39), P(&other));
		UNIX(23, 1000L);
		if (RPC(other, 3458, 3) || RESULT_PORT != other || RPC(other, 3458, 0) != 53)
			do_exit(2);
		do_exit(MACH(44, (long)task, (long)UNIX(39), P(&name)) == 5 && !name ? 0 : 1);
	}
	check("task name of a child", MACH(44, (long)task, (long)child, P(&other)), 0);
	port = new_port();
	check("notify its end", RPC_RIGHT(task, 3213, MAKE_SEND_ONCE, port, other, 72, 0), 0);
	UNIX(4, (long)end[1], P(&name), 1L);
	check("no name of a process of root", wait_for(child), 0);
	check("end of the child", receive(port, RCV_TIMEOUT, sizeof(in), 1000), 0);
	check("end of the child, id", in.id, 72);
	check("dead task name", port_type(other), TYPE(DEAD_NAME));
	RPC(task, 3205, other);
	RPC(task, 3205, name);

	check("set_exception_ports", RPC_RIGHT(task, 3413, MAKE_SEND, port, 0x400, 0x80000001, 7), 0);
	check("set_exception_ports, bad mask", RPC_RIGHT(task, 3413, MAKE_SEND, port, 1, 1, 7), 4);
	check("set_exception_ports, bad kind", RPC_RIGHT(task, 3413, MAKE_SEND, port, 2, 4, 7), 4);
	check("set_exception_ports, none", RPC_RIGHT(task, 3413, COPY_SEND, 0, 2, 0, 0), 0);
	RPC(task, 3205, port);
	UNIX(6, (long)end[0]);
	UNIX(6, (long)end[1]);
}

static u32 rand_state = 1;

static u32 rand(u32 n)
{
	rand_state = rand_state * 1103515245 + 12345;
	return (rand_state >> 16) % n;
}

/*
 * Messages made of plausible words in random order. The results do not matter,
 * only that the kernel survives them, so this is for KASAN and the like.
 */
static void test_random(void)
{
	static const u32 dispositions[] = { 0, 16, 17, 18, 19, 20, 21, 22, 255 };
	static const u32 ids[] = { 200, 206, 1000, 3201, 3204, 3205, 3206, 3207, 3208, 3214,
				   3211, 3212, 3213, 3213, 3213, 3217, 3218, 3226, 3227, 3228, 3229,
				   3240, 3241, 3242, 3403, 3403, 3404, 3409, 3410, 3414, 3418,
				   3419, 3455, 3457, 3458,
				   3616, VM_ALLOCATE, VM_PROTECT, VM_MAP };
	u32 words[16], i, j, n;
	struct msg msg;
	int pid = do_fork();

	if (pid) {
		check("random messages", wait_for(pid), 0);
		return;
	}
	start_task();
	for (i = 0; i < 8000; i++) {
		if (i % 100 == 0) {
			/* Never the address of anything in use */
			for (j = 0; j < 10; j++)
				words[j] = j < 6 ? new_port() : j;
			words[4] = RPC(task, 3204, PORT_SET) ? 0 : RESULT(0);
			words[5] = MACH(91);
			words[10] = 0xffffffff;
			words[11] = task;
			words[12] = MACH(29);
			words[13] = new_semaphore(1);
			words[15] = 0x12345678;
			words[14] = 65 + rand(8);
		}
#define DISPOSITION dispositions[rand(ARRAY_SIZE(dispositions))]
		msg.bits = DISPOSITION | DISPOSITION << 8 | (rand(2) ? COMPLEX : 0);
		if (!rand(4))
			msg.bits |= (17 + rand(3)) << 16;
		msg.reserved = words[rand(16)];
		msg.remote = words[rand(16)];
		msg.local = words[rand(16)];
		msg.id = ids[rand(ARRAY_SIZE(ids))];
		for (j = 0; j < 20; j++)
			msg.body[j] = words[rand(16)];
		msg.body[0] = rand(4);
		for (j = 1; j < 10; j += 3) {
			if (rand(4)) {
				msg.body[j + 2] = DISPOSITION << 16;
			} else {
				msg.body[j] = P(&reply);
				msg.body[j + 1] = rand(1000);
				msg.body[j + 2] = (1 + rand(2)) << 24 | DISPOSITION << 16;
				if (!rand(4))
					msg.body[j + 2] = 4 << 24 | 16 << 16 | rand(4);
			}
		}
		n = 24 + 4 * rand(20);
		mach_msg(&msg, SEND_MSG | SEND_TIMEOUT | RCV_MSG | RCV_TIMEOUT, n,
			 rand(4) ? sizeof(msg) : 4 * rand(30), words[rand(6)], 0);
		MACH(33 + rand(2), (long)words[rand(16)]);
		MACH(38, (long)words[rand(16)], 0L, 0L);
		MACH(92 + rand(3), (long)words[rand(16)], 0L, 0L);
	}
	do_exit(0);
}

/* Requests that libdispatch, Libinfo and the log make */
static void test_startup(void)
{
	u32 host = MACH(29), port = new_port(), right, copy, share, *p, *q;

	check("extract send-once", RPC(task, 3215, port, MAKE_SEND_ONCE), 0);
	right = RESULT_PORT;
	check("extract send-once, type", port_type(right), TYPE(SEND_ONCE));
	check("extract send-once, use", send_simple(right, MOVE_SEND_ONCE, 7, 0, 0), 0);
	check("extract send-once, message", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("extract send, none", RPC(task, 3215, port, COPY_SEND), 17);
	check("extract send", RPC(task, 3215, port, MAKE_SEND), 0);
	check("extract send, same name", RESULT_PORT, port);
	check("extract send, type", port_type(port), TYPE(SEND) | TYPE(RECEIVE));
	check("extract, no port", RPC(task, 3215, 0x7777, MAKE_SEND), 15);
	check("extract, bad type", RPC(task, 3215, port, 15), 18);

	check("host port of the host port", rpc_port(host, 400, 0, 0, 0, 0), 4);
	check("calendar", RPC_RIGHT(host, 217, MAKE_SEND_ONCE, port, 1), 0);
	check("calendar, unknown", RPC_RIGHT(host, 217, MAKE_SEND_ONCE, port, 2), 4);
	check("calendar, no port", RPC_RIGHT(host, 217, MAKE_SEND_ONCE, 0, 1), 20);
	/* The right that was refused */
	check("calendar, not used", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0);
	check("calendar, not used, id", in.id, 71);
	check("calendar, no message", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0x10004003);
	RPC(task, 3205, port);

	RPC(task, VM_ALLOCATE, ADDR(0), ADDR(2 * PAGE), 1);
	p = (u32 *)RESULT_ADDR;
	p[0] = 1;
	share = memory_entry(p, 2 * PAGE, 0x400001, 0, 0);
	copy = memory_entry(p, 2 * PAGE, 0x200043, 0, 0);
	p[0] = 2;
	q = map_entry(task, share, 2 * PAGE, 0, 0, 1, 1, 0);
	check("shared entry", q[0], 2);
	RPC(task, VM_DEALLOCATE, ADDR(q), ADDR(2 * PAGE));
	q = map_entry(task, copy, 2 * PAGE, 0, 0, 3, 3, 0);
	check("copied entry", q[0], 1);
	q[0] = 3;
	check("copied entry, write", p[0], 2);
	RPC(task, VM_DEALLOCATE, ADDR(q), ADDR(2 * PAGE));
	RPC(task, 3205, copy);
	/* A copy only needs what it is from to be readable */
	RPC(task, VM_PROTECT, ADDR(p), ADDR(2 * PAGE), 0, 1);
	copy = memory_entry(p, 2 * PAGE, 0x200043, 0, 0);
	RPC(task, 3205, copy);
	RPC(task, 3205, share);
	RPC(task, VM_DEALLOCATE, ADDR(p), ADDR(2 * PAGE));
}

/* What the libraries of OS X 10.8 and later expect. Older programs do not see it. */
#ifdef __i386__
static void test_fast(void)
{
	static const u8 newer[] = { 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24, 25,
				    40, 47, 88, 41, 42, 43, 50, 70, 72, 76, 77, 95, 120 };
	u32 i;

	for (i = 0; i < sizeof(newer); i++)
		check("newer trap", MACH(newer[i], (long)task, 1L), 4);
}
#else
enum { RCV_IDENTITY = 8, RCV_VOUCHER = 0x800, RCV_GUARDED = 0x1000 };
enum { NO_FAST = 0x10000003 };

struct port_options {
	u32	flags, limit;
	u64	reserved[2];
};

static u32 status_flags(u32 port)
{
	return RPC(task, 3217, port, 2, 10) ? ~0U : RESULT(10);
}

static void test_fast_memory(void)
{
	u64 address = 0, fixed;
	u32 state = 0, host = MACH(29);

	check("fast allocate", MACH(10, (long)task, P(&address), 4L * PAGE, 1L), 0);
	check("fast allocate, zero", address && !*(u32 *)(address + 3 * PAGE), 1);
	fixed = address;
	check("fast allocate, in use", MACH(10, (long)task, P(&fixed), 4L * PAGE, 0L), 3);
	check("fast allocate, bad address", MACH(10, (long)task, 8L, 4L * PAGE, 1L), NO_FAST);
	check("fast allocate, not a task", MACH(10, (long)host, P(&fixed), 4L * PAGE, 1L), NO_FAST);
	check("fast protect", MACH(14, (long)task, (long)address, (long)PAGE, 0L, 1L), 0);
	check("fast protect, read only", UNIX(116, (long)address, 0L), 14);
	check("fast protect, bad", MACH(14, (long)task, (long)address, (long)PAGE, 0L, 0x40L), 4);
	check("fast protect, maximum", MACH(14, (long)task, (long)address, (long)PAGE, 1L, 7L), 0);
	check("fast purgable", MACH(11, (long)task, (long)address + PAGE, 1L, P(&state)), 0);
	check("fast deallocate", MACH(12, (long)task, (long)address, 4L * PAGE), 0);
	check("fast deallocate, gone", MACH(14, (long)task, (long)address, (long)PAGE, 0L, 1L), 1);
	address = 0;
	check("fast map", trap_simple(MACH_NR(15), (long)task, P(&address), 4L * PAGE, 0xfffffL,
	      1L, 3L), 0);
	check("fast map, aligned", address && !(address & 0xfffff), 1);
	*(u32 *)address = 1;
	check("fast map, free", MACH(12, (long)task, (long)address, 4L * PAGE), 0);
}

static void test_fast_ports(void)
{
	u32 port = 0, set = 0, type = 0, info[17], count = 17, other, previous = 1, id[4] = {};
	u64 activity = 0, next = 0;

	check("fast port_allocate", MACH(16, (long)task, 1L, P(&port)), 0);
	check("fast port_allocate, type", port_type(port), TYPE(RECEIVE));
	check("fast port_allocate, bad right", MACH(16, (long)task, 9L, P(&set)), 18);
	check("fast port_allocate, bad address", MACH(16, (long)task, 1L, 8L), 1);
	check("fast insert_right", MACH(21, (long)task, (long)port, (long)port,
	      (long)MAKE_SEND), 0);
	check("fast insert_right, name", MACH(21, (long)task, (long)port, 0x7777L,
	      (long)MAKE_SEND), 15);
	check("fast insert_right, no right", MACH(21, (long)task, (long)port, (long)task,
	      (long)MAKE_SEND), 17);
	check("fast insert_right, other name", MACH(21, (long)task, 0x1207L, (long)port,
	      (long)MAKE_SEND), 21);
	check("fast port_type", MACH(76, (long)task, (long)port, P(&type)), 0);
	check("fast port_type, both", type, TYPE(RECEIVE) | TYPE(SEND));
	check("fast port_type, no port", MACH(76, (long)task, 0x7777L, P(&type)), 15);
	check("fast mod_refs", MACH(19, (long)task, (long)port, (long)SEND, 2L), 0);
	check("fast mod_refs, count", port_refs(port, SEND), 3);
	check("fast mod_refs, less", MACH(19, (long)task, (long)port, (long)SEND, -1L), 0);
	check("fast port_deallocate", MACH(18, (long)task, (long)port), 0);
	check("fast port_deallocate, count", port_refs(port, SEND), 1);

	check("fast set", MACH(16, (long)task, 3L, P(&set)), 0);
	check("fast insert_member", MACH(22, (long)task, (long)port, (long)set), 0);
	check("fast insert_member again", MACH(22, (long)task, (long)port, (long)set), 11);
	check("send to a member", send_simple(port, MAKE_SEND, 5, 0, 0), 0);
	check("large, which port", receive(set, RCV_LARGE | RCV_IDENTITY, 24, 0), 0x10004004);
	check("large, port", in.local, port);
	check("large, size", in.size, 28);
	in.local = 0;
	check("large, no identity", receive(set, RCV_LARGE, 24, 0), 0x10004004);
	check("large, no port", in.local, 0);
	check("receive from the set", receive(set, 0, sizeof(in), 0), 0);
	check("fast extract_member", MACH(23, (long)task, (long)port, (long)set), 0);
	check("fast extract_member again", MACH(23, (long)task, (long)port, (long)set), 12);
	check("fast move_member", MACH(20, (long)task, (long)port, (long)set), 0);
	check("fast move_member, out", MACH(20, (long)task, (long)port, 0L), 0);

	check("fast attributes", MACH(40, (long)task, (long)port, 2L, P(info), P(&count)), 0);
	check("fast attributes, count", count, 10);
	check("fast attributes, limit", info[3], 5);
	check("fast attributes, flags", info[9], 0);
	count = 9;
	check("fast attributes, short", MACH(40, (long)task, (long)port, 2L, P(info),
	      P(&count)), 5);
	check("fast attributes, bad count", MACH(40, (long)task, (long)port, 2L, P(info), 8L),
	      0x10000002);

	other = new_port();
	check("fast notification", trap_simple(MACH_NR(77), (long)task, (long)port, 70L, 1000L,
	      (long)other,
					       (long)MAKE_SEND_ONCE, P(&previous)), 0);
	check("fast notification, previous", previous, 0);
	check("fast notification, replace", trap_simple(MACH_NR(77), (long)task, (long)port,
	      70L, 0L, (long)other,
							(long)MAKE_SEND_ONCE, P(&previous)), 0);
	check("fast notification, previous type", port_type(previous), TYPE(SEND_ONCE));
	RPC(task, 3205, previous);
	receive(other, RCV_TIMEOUT, sizeof(in), 0);
	check("fast notification, not send-once", trap_simple(MACH_NR(77), (long)task,
	      (long)port, 70L, 0L,
							      (long)other, (long)MAKE_SEND,
							      P(&previous)), NO_FAST);
	MACH(18, (long)task, (long)port);
	check("fast notification, no senders", receive(other, RCV_TIMEOUT, sizeof(in), 1000), 0);
	check("fast notification, id", in.id, 70);
	RPC(task, 3205, other);
	RPC(task, 3205, port);
	RPC(task, 3205, set);

	port = MACH(50);
	check("special reply port", port_type(port), TYPE(RECEIVE) | TYPE(SEND));
	check("special reply port, another", (u32)MACH(50) != port, 1);
	check("reset link", RPC(task, 3236, port), 0);
	check("reset link, not lost", RESULT(0), 0);
	RPC(task, 3205, port);

	check("activity", MACH(43, (long)task, 3L, P(&activity)), 0);
	check("activity, next", MACH(43, (long)task, 1L, P(&next)), 0);
	check("activity, different", next, activity + 3);
	check("activity, too many", MACH(43, (long)task, 17L, P(&next)), 4);

	port = MACH(91);
	check("timer with leeway", MACH(95, (long)port, 0L, 1L, 1000L), 0);
	check("timer with leeway, fires", receive(port, RCV_TIMEOUT, sizeof(in), 1000), 0);
	MACH(92, (long)port);
	check("no trap, no request", MACH(96, (long)task, 1L, P(id)), NO_FAST);
	check("no trap, older", MACH(62), 4);
}

static void test_guards(void)
{
	struct port_options options = { .flags = 1 | 2 | 0x10, .limit = 9 };
	u32 port = 0, dest = new_port(), count = 1, limit = 0;
	const u64 guard = 0x123456789abcULL;
	struct msg msg;

	check("construct", MACH(24, (long)task, P(&options), (long)guard, P(&port)), 0);
	check("construct, type", port_type(port), TYPE(RECEIVE) | TYPE(SEND));
	check("construct, limit", MACH(40, (long)task, (long)port, 1L, P(&limit), P(&count)), 0);
	check("construct, limit value", limit, 9);
	check("construct, guarded", status_flags(port), 2);
	check("context of a guarded port", RPC(task, 3228, port), 0);
	check("context of a guarded port, value", result64(0) == guard, 1);
	check("destroy a guarded port", RPC(task, 3205, port), 17);
	check("mod_refs on a guarded port", MACH(19, (long)task, (long)port, (long)RECEIVE,
	      -1L), 17);
	check("destruct, wrong guard", MACH(25, (long)task, (long)port, -1L, 1L), 4);
	check("destruct, too many", MACH(25, (long)task, (long)port, -2L, (long)guard), 18);
	check("destruct, more", MACH(25, (long)task, (long)port, 1L, (long)guard), 18);
	check("guard twice", MACH(41, (long)task, (long)port, 5L, 0L), 4);
	check("swap guard, wrong", RPC(task, 3238, port, L64(5), L64(6)), 4);
	check("swap guard", RPC(task, 3238, port, L64(guard), L64(6)), 0);
	check("unguard, wrong", MACH(42, (long)task, (long)port, (long)guard), 4);
	check("unguard", MACH(42, (long)task, (long)port, 6L), 0);
	check("unguard again", MACH(42, (long)task, (long)port, 0L), 4);
	check("unguarded", status_flags(port), 0);
	check("strict guard", MACH(41, (long)task, (long)port, (long)guard, 1L), 0);
	check("strict guard, flags", status_flags(port), 6);
	RPC(task, 3228, port);
	check("strict guard, secret", result64(0), 0);
	check("strict guard, set context", RPC(task, 3229, port, L64(1)), 4);
	check("strict guard, swap", RPC(task, 3238, port, L64(guard), L64(6)), 4);
	check("destruct", MACH(25, (long)task, (long)port, -1L, (long)guard), 0);
	check("destruct, gone", port_type(port), 0);
	check("destruct again", MACH(25, (long)task, (long)port, 0L, (long)guard), 15);
	options.limit = 5000;
	check("construct, bad limit", MACH(24, (long)task, P(&options), 0L, P(&port)), 18);
	options.flags = 0x200;
	check("construct, denied", MACH(24, (long)task, P(&options), 0L, P(&port)), 53);

	/* A port that stays there */
	port = new_port();
	check("immovable", RPC(task, 3237, port, L64(guard), L64(2)), 0);
	check("immovable, flags", status_flags(port), 0x42);
	msg = (struct msg){ .bits = MAKE_SEND | COMPLEX, .remote = dest, .id = 1,
			    .body = { 1, port, 0, MOVE_RECEIVE << 16 } };
	check("send an immovable port", mach_msg(&msg, SEND_MSG, 40, 0, 0, 0), 0x1000000a);
	check("still there", port_type(port), TYPE(RECEIVE));
	check("immovable, destruct", MACH(25, (long)task, (long)port, 0L, (long)guard), 0);

	/* In a descriptor of its own: guard, flags, name */
	port = new_port();
#define GUARDED(guard, flags, name) L64(guard), (flags) | MOVE_RECEIVE << 16 | 4 << 24, name
	msg = (struct msg){ .bits = MAKE_SEND | COMPLEX, .remote = dest, .id = 1,
			    .body = { 1, GUARDED(0, 1, port), 0xabcd } };
	check("guarded descriptor, no guard", mach_msg(&msg, SEND_MSG, 48, 0, 0, 0), 0x1000000a);
	msg.body[3] = 4 | MOVE_RECEIVE << 16 | 4 << 24;
	check("guarded descriptor, bad flags", mach_msg(&msg, SEND_MSG, 48, 0, 0, 0), 0x1000000f);
	msg.body[3] = 3 | MOVE_RECEIVE << 16 | 4 << 24;
	msg.body[1] = 1;
	check("guarded descriptor, both", mach_msg(&msg, SEND_MSG, 48, 0, 0, 0), 0x1000000f);
	msg.body[1] = 0;
	msg.body[3] = 3 | MAKE_SEND << 16 | 4 << 24;
	check("guarded descriptor, send right", mach_msg(&msg, SEND_MSG, 48, 0, 0, 0), 0x1000000f);
	msg.body[3] = 3 | MOVE_RECEIVE << 16 | 4 << 24;
	check("guarded descriptor", mach_msg(&msg, SEND_MSG, 48, 0, 0, 0), 0);
	check("guarded descriptor, gone", port_type(port), 0);
	check("receive guarded", receive(dest, RCV_GUARDED, sizeof(in), 0), 0);
	check("receive guarded, size", in.size, 48);
	check("receive guarded, flags", in.body[3], 1 | MOVE_RECEIVE << 16 | 4 << 24);
	check("receive guarded, guard", GET64(&in.body[1]), P(&in));
	check("receive guarded, data", in.body[5], 0xabcd);
	port = in.body[4];
	check("receive guarded, port", status_flags(port), 0x42);
	check("receive guarded, destruct", MACH(25, (long)task, (long)port, 0L, P(&in)), 0);

	/* With a guard, for a receiver who does not know these */
	port = new_port();
	RPC(task, 3237, port, L64(guard), L64(0));
	msg.body[4] = port;
	msg.body[3] = 1 | MOVE_RECEIVE << 16 | 4 << 24;
	msg.body[1] = 5;
	check("send guarded, wrong guard", mach_msg(&msg, SEND_MSG, 48, 0, 0, 0), 0x1000000a);
	msg.body[1] = (u32)guard;
	msg.body[2] = guard >> 32;
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	check("send guarded", mach_msg(&msg, SEND_MSG, 48, 0, 0, 0), 0);
	check("receive as an old program", receive(dest, 0, sizeof(in), 0), 0);
	check("old program, size", in.size, 44);
	check("old program, no port", in.body[1], 0);
	check("old program, descriptor", in.body[3], MOVE_RECEIVE << 16);
	check("old program, data", in.body[4], 0xabcd);
	check("old program, port is dead", port_type(port), TYPE(DEAD_NAME));
	RPC(task, 3205, port);

	/* Back to its sender, who can send it again */
	port = new_port();
	RPC(task, 3218, dest, 1, 1, 1);
	send_simple(dest, MAKE_SEND, 5, 0, 0);
	RPC_RIGHT(task, 3214, MAKE_SEND, dest, dest);
	msg = (struct msg){ .bits = COPY_SEND | COMPLEX, .remote = dest, .id = 1,
			    .body = { 1, GUARDED(0, 3, port) } };
	check("guarded, full", mach_msg(&msg, SEND_MSG | SEND_TIMEOUT, 44, 0, 0, 0), 0x10000004);
	check("guarded, back", port_type(msg.body[4]), TYPE(RECEIVE));
	check("guarded, back with a guard", status_flags(msg.body[4]), 2);
	receive(dest, 0, sizeof(in), 0);
	msg.bits = COPY_SEND | COMPLEX;
	check("guarded, send again", mach_msg(&msg, SEND_MSG | SEND_TIMEOUT, 44, 0, 0, 0), 0);
	RPC(task, 3205, dest);
}

static void test_vouchers(void)
{
	/* key, command, previous, size: an empty bank voucher */
	u32 recipe[] = { 3, 610, 0, 4, 0x1234 }, voucher = 0, again = 0, size = 64,
		port = new_port(), host = MACH(29);
	struct msg msg;

	check("voucher", MACH(70, (long)host, P(recipe), (long)sizeof(recipe), P(&voucher)), 0);
	check("voucher, type", port_type(voucher), TYPE(SEND));
	recipe[2] = voucher;
	check("voucher from another", MACH(70, (long)host, P(recipe), (long)sizeof(recipe),
	      P(&again)), 0);
	recipe[2] = port;
	check("voucher, bad previous", MACH(70, (long)host, P(recipe), (long)sizeof(recipe),
	      P(&again)), 20);
	check("voucher, cut", MACH(70, (long)host, P(recipe), 19L, P(&again)), 4);
	check("voucher, cut header", MACH(70, (long)host, P(recipe), 12L, P(&again)), 4);
	check("voucher, bad memory", MACH(70, (long)host, 8L, 20L, P(&again)), 10);
	check("voucher, too long", MACH(70, (long)host, P(recipe), 5121L, P(&again)), (u32)-307);
	check("voucher, not the host", MACH(70, (long)task, P(recipe), 20L, P(&again)), NO_FAST);
	check("voucher, empty", MACH(70, (long)host, P(recipe), 0L, P(&again)), 0);
	check("voucher, null", again, 0);
	check("voucher, recipe", MACH(72, (long)voucher, 3L, P(recipe), P(&size)), 0);
	check("voucher, nothing in it", size, 0);
	check("voucher, recipe of a port", MACH(72, (long)port, 3L, P(recipe), P(&size)), NO_FAST);
	RPC(task, 3208, voucher, SEND, 3 - port_refs(voucher, SEND));

	msg = (struct msg){ .bits = MAKE_SEND | COPY_SEND << 16, .remote = port,
		.reserved = voucher, .id = 7 };
	check("send a voucher", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0);
	check("voucher copied", port_refs(voucher, SEND), 3);
	check("receive a voucher", receive(port, RCV_VOUCHER, sizeof(in), 0), 0);
	check("received voucher", in.reserved, voucher);
	check("received voucher, bits", in.bits, MOVE_SEND << 8 | MOVE_SEND << 16);
	check("received voucher, refs", port_refs(voucher, SEND), 4);
	msg.bits = MAKE_SEND | MOVE_SEND << 16;
	check("send away a voucher", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0);
	check("voucher moved", port_refs(voucher, SEND), 3);
	check("receive without the voucher", receive(port, 0, sizeof(in), 0), 0);
	check("no voucher", in.reserved, 0);
	check("no voucher, bits", in.bits, MOVE_SEND << 8);
	check("no voucher, refs", port_refs(voucher, SEND), 3);
	msg.reserved = 0;
	check("null voucher", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0);
	check("receive a null voucher", receive(port, RCV_VOUCHER, sizeof(in), 0), 0);
	check("null voucher, name", in.reserved, 0);
	check("null voucher, bits", in.bits, MOVE_SEND << 8 | MOVE_SEND << 16);
	msg.reserved = task;
	check("not a voucher", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0x10000005);
	msg.reserved = -1;
	check("dead voucher", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0x10000005);
	msg.reserved = voucher;
	msg.bits = MAKE_SEND | MAKE_SEND << 16;
	check("make a voucher", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0x10000005);
	msg.bits = MAKE_SEND | 0x00200000;
#ifndef MSG2
	/* Which the newer trap leaves out */
	check("other bits", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0x10000010);
#endif

	/* The request goes to the voucher itself, which does not know any */
	msg = (struct msg){ .bits = MOVE_SEND | MAKE_SEND_ONCE << 8 | MOVE_SEND << 16,
		.remote = voucher,
			    .local = reply_port, .reserved = voucher, .id = 5400 };
	check("request to a voucher", mach_msg(&msg, SEND_MSG | RCV_MSG, 24, sizeof(msg),
	      reply_port, 0), 0);
	check("request to a voucher, reply", msg.body[2], (u32)-303);
	check("request to a voucher, refs", port_refs(voucher, SEND), 1);
	msg = (struct msg){ .bits = COPY_SEND | MOVE_SEND << 16, .remote = voucher,
		.reserved = voucher };
	check("not enough references", mach_msg(&msg, SEND_MSG, 24, 0, 0, 0), 0x10000005);
	/* With the last one, to the kernel: it goes away with the request */
	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8 | MOVE_SEND << 16,
		.remote = host,
			    .local = reply_port, .reserved = voucher, .id = 202 };
	check("request with a voucher", mach_msg(&msg, SEND_MSG | RCV_MSG, 24, sizeof(msg),
	      reply_port, 0), 0);
	check("request with a voucher, result", msg.body[3], PAGE);
	check("request with a voucher, gone", port_type(voucher), 0);

	/* Full: it comes back with its voucher */
	MACH(70, (long)host, P(recipe), 0L, P(&again));
	recipe[2] = 0;
	MACH(70, (long)host, P(recipe), (long)sizeof(recipe), P(&voucher));
	RPC(task, 3218, port, 1, 1, 1);
	send_simple(port, MAKE_SEND, 5, 0, 0);
	msg = (struct msg){ .bits = MAKE_SEND | MOVE_SEND << 16, .remote = port,
		.reserved = voucher };
	check("voucher, full", mach_msg(&msg, SEND_MSG | SEND_TIMEOUT, 24, 0, 0, 0), 0x10000004);
	check("voucher, back", port_type(msg.reserved), TYPE(SEND));
	check("voucher, back in the header", msg.bits, MOVE_SEND | MOVE_SEND << 16);
	/* The queue takes it along */
	receive(port, 0, sizeof(in), 0);
	check("voucher, send again", mach_msg(&msg, SEND_MSG | SEND_TIMEOUT, 24, 0, 0, 0), 0);
	RPC(task, 3205, port);
}

struct vector {
	u64	data, rcv;
	u32	send_size, rcv_size;
};

/* mach_msg2_trap(), and what else came with macOS 12 to 14 */
static void test_msg2(void)
{
	static u32 aux[64], aux_in[64];
	u32 port = new_port(), name = 0, count = 5, i, child, *p, *q;
	const long both = SEND_MSG | RCV_MSG | RCV_TIMEOUT;
	struct port_options options = { .flags = 1 | 0x20 };
	struct msg msg = {}, header;
	struct vector v[2];
	const u64 guard = 0x55;

	/* What the message says does not matter, only what the arguments say */
	header = (struct msg){ .bits = MAKE_SEND | 0x20000000, .remote = port, .id = 77 };
	msg.bits = 0xffffffff;
	msg.remote = 0x7777;
	msg.body[0] = 1234;
	check("msg2", mach_msg2(&msg, both | TO_QUEUE, &header, 28, sizeof(msg), port, 0), 0);
	check("msg2, received", msg.id == 77 && msg.body[0] == 1234 && msg.size == 28, 1);
	check("msg2, bits", msg.bits, MOVE_SEND << 8);
	check("msg2, to what", mach_msg2(&msg, SEND_MSG, &header, 28, 0, 0, 0), 0x10000013);
	check("msg2, to both", mach_msg2(&msg, SEND_MSG | TO_QUEUE | TO_KERNEL, &header, 28, 0, 0,
					 0), 0x10000013);
	check("msg2, vector to the kernel", mach_msg2(&msg, SEND_MSG | VECTOR | TO_KERNEL, &header,
						      1, 0, 0, 0), 0x10000013);
	check("msg2, to anything", mach_msg2(&msg, SEND_MSG | TO_ANY, &header, 28, 0, 0, 0), 0);
	check("msg2, bad address", mach_msg2((void *)8, SEND_MSG | TO_ANY, &header, 28, 0, 0, 0),
	      0x10000002);
	check("msg2, header not read", mach_msg2((void *)(16 * PAGE - 24), SEND_MSG | TO_ANY,
						 &header, 24, 0, 0, 0), 0);
	header.bits |= COMPLEX;
	header.body[0] = 2;
	check("msg2, more descriptors than there are", mach_msg2(&msg, SEND_MSG | TO_ANY, &header,
								 28, 0, 0, 0), 0x10000008);
	check("msg2, no body", mach_msg2(&msg, SEND_MSG | TO_ANY, &header, 24, 0, 0, 0),
	      0x10000008);
	msg.body[0] = 9;
	msg.body[1] = port;
	msg.body[2] = 0;
	msg.body[3] = MAKE_SEND << 16;
	header.body[0] = 1;
	check("msg2, one descriptor", mach_msg2(&msg, SEND_MSG | TO_ANY, &header, 40, 0, 0, 0), 0);
	header.bits = MAKE_SEND;
	check("msg2, descriptors of a simple message",
	      trap_simple(MACH_NR(47), P(&msg), SEND_MSG | TO_ANY, PAIR(MAKE_SEND, 40),
			  PAIR(port, 0), 0L, 1L), 0x1000000e);

	/* Three messages wait. Without room, the size that is written goes no further. */
	in.size = 0x5555;
	check("msg2, no room", mach_msg2(&in, RCV_MSG | RCV_LARGE, &header, 0, 0, port, 0),
	      0x10004004);
	check("msg2, nothing written", in.size, 0x5555);
	check("msg2, room for the size", mach_msg2(&in, RCV_MSG | RCV_LARGE, &header, 0, 8, port,
						   0), 0x10004004);
	check("msg2, size", in.size, 28);
	for (i = 0; i < 2; i++)
		receive(port, RCV_TIMEOUT, sizeof(in), 0);
	check("msg2, one descriptor received", receive(port, RCV_TIMEOUT, sizeof(in), 0) ?:
	      in.body[0] == 1 && in.body[1] == port && in.size == 40, 1);
	check("msg2, no more", receive(port, RCV_TIMEOUT, sizeof(in), 0), 0x10004003);
	RPC(task, 3208, port, SEND, (u32)-(int)port_refs(port, SEND));

	/* Something that goes along with the message */
	for (i = 0; i < ARRAY_SIZE(aux); i++)
		aux[i] = 100 + i;
	header.id = 78;
	v[0] = (struct vector){ P(&msg), P(&in), 28, sizeof(in) };
	v[1] = (struct vector){ P(aux), P(aux_in), 40, sizeof(aux_in) };
	msg.body[0] = 4321;
#define VECTORS(option, send, rcv) \
	mach_msg2(v, (option) | VECTOR | TO_QUEUE, &header, send, rcv, port, 0)
	check("vectors", VECTORS(both, 2, 2), 0);
	check("vectors, message", in.id == 78 && in.body[0] == 4321, 1);
	check("vectors, size of the data", aux_in[0], 40);
	check("vectors, reserved", aux_in[1], 0);
	check("vectors, data", aux_in[2] == 102 && aux_in[9] == 109 && !aux_in[10], 1);
	check("vectors, no data", VECTORS(both, 1, 2), 0);
	check("vectors, empty data", aux_in[0] | aux_in[1], 0);
	check("vectors, send data", VECTORS(SEND_MSG, 2, 0), 0);
	check("vectors, no room for data", VECTORS(RCV_MSG | RCV_LARGE, 0, 1), 0x10004004);
	v[1].rcv_size = 8;
	check("vectors, little room for data", VECTORS(RCV_MSG | RCV_LARGE, 0, 2), 0x10004004);
	check("vectors, size of the data to come", aux_in[0], 40);
	check("data lost on others", receive(port, RCV_TIMEOUT, sizeof(in), 0) ?: in.id, 78);
	VECTORS(SEND_MSG, 2, 0);
	check("vectors, too large", VECTORS(RCV_MSG | RCV_TIMEOUT, 0, 2), 0x10004004);
	check("vectors, only headers", in.size == 24 && aux_in[0] == 8, 1);
	check("vectors, gone", VECTORS(RCV_MSG | RCV_TIMEOUT, 0, 2), 0x10004003);

	check("vectors, too many", VECTORS(both, 3, 2), 0x10000002);
	check("vectors, too many to receive", VECTORS(RCV_MSG, 0, 3), 0x10004013);
	check("vectors, none", VECTORS(SEND_MSG, 0, 0), 0x10000008);
	check("vectors, none to receive", VECTORS(RCV_MSG, 0, 0), 0x10004013);
	check("vectors, bad address", mach_msg2((void *)8, SEND_MSG | VECTOR | TO_ANY, &header, 2,
						0, 0, 0), 0x10000002);
	v[1].send_size = 7;
	check("vectors, little data", VECTORS(SEND_MSG, 2, 0), 0x10000018);
	v[1].send_size = 1028;
	check("vectors, much data", VECTORS(SEND_MSG, 2, 0), 0x10000019);
	v[1].send_size = 40;
	v[1].data = 8;
	check("vectors, bad data", VECTORS(SEND_MSG, 2, 0), 0x10000002);
	v[1].data = 0;
	check("vectors, null data", VECTORS(SEND_MSG, 2, 0), 0x10000002);
	v[1].data = P(aux);
	/* The message is sent before the rest is looked at */
	v[1].rcv_size = 0;
	check("vectors, sent, not received", VECTORS(both, 2, 2), 0x10004013);
	check("vectors, there it is", receive(port, RCV_TIMEOUT, sizeof(in), 0) ?: in.id, 78);
	v[0].data = 0;
	check("vectors, null message", VECTORS(SEND_MSG, 2, 0), 0x10000002);
	RPC(task, 3205, port);

	/* What a debugger waits for */
	check("dyld notifiers", MACH(13, P(aux_in), P(&count)), 0);
	check("dyld notifiers, none", count, 0);
	check("dyld notifiers, no room", MACH(13, P(aux_in), P(&count)), 3);
	check("dyld notifiers, no array", MACH(13, 0L, P(&count)), 4);
	check("dyld notifiers, bad count", MACH(13, P(aux_in), 8L), 10);
	check("exclaves", MACH(88, 0L, 1L), 46);

	check("task_is_self", RPC(task, 3455) ?: RESULT(0), 1);
	MACH(44, (long)task, (long)UNIX(20), P(&name));
	check("task_is_self, name", RPC(name, 3455) ?: RESULT(0), 1);
	RPC(task, 3205, name);
	child = do_fork();
	if (!child) {
		start_task();
		for (;;)
			msleep(1000);
	}
	MACH(44, (long)task, (long)child, P(&name));
	check("task_is_self, child", RPC(name, 3455) ?: RESULT(0), 0);
	UNIX(37, (long)child, 9L, 1L);
	wait_for(child);
	RPC(task, 3205, name);

	/* Kinds of ports */
	check("construct with a strict guard", MACH(24, (long)task, P(&options), (long)guard,
						    P(&port)), 0);
	check("assert guard", RPC(task, 3242, port, 8, 2, L64(guard)), 0);
	check("assert guard, wrong", RPC(task, 3242, port, 8, 2, L64(1)), 4);
	check("assert guard, short", RPC(task, 3242, port, 8, 1, 0), 5);
	check("assert something else", RPC(task, 3242, port, 1, 1, 0), 4);
	check("not a service", RPC(task, 3241, port), 20);
	check("not for a service", RPC(task, 3240, port, port), 20);
	check("no such service", RPC(task, 3241, 0x7777), 15);
	MACH(25, (long)task, (long)port, 0L, (long)guard);
	options.flags = 0x1000;
	check("construct a reply port", MACH(24, (long)task, P(&options), 0L, P(&port)), 0);
	RPC(task, 3205, port);
	options.flags = 0x1000 | 0x4000;
	check("construct two kinds at once", MACH(24, (long)task, P(&options), 0L, P(&port)), 4);
	options.flags = 0x400;
	check("construct a service", MACH(24, (long)task, P(&options), 0L, P(&port)), 53);

	/* The same memory with less protection, and the address of the data in it */
	RPC(task, VM_ALLOCATE, ADDR(0), ADDR(2 * PAGE), 1);
	p = (u32 *)RESULT_ADDR;
	p[PAGE / 4 - 1] = 31;
	p[PAGE / 4] = 32;
#define REMAP_NEW(from, size, copy, prot, max) \
	RPC_RIGHT(task, 4821, COPY_SEND, task, L64(0), L64(size), L64(0), 1, L64(from), copy, \
		  prot, max, 1)
	check("remap_new", REMAP_NEW(P(p) + PAGE - 4, 8, 0, 1, 1), 0);
	q = (u32 *)RESULT_ADDR;
	check("remap_new, protections", REMAP_PROT, 0x11);
	check("remap_new, in the page", P(q) & (PAGE - 1), PAGE - 4);
	check("remap_new, data", q[0] == 31 && q[1] == 32, 1);
	p[PAGE / 4] = 33;
	check("remap_new, shared", q[1], 33);
	check("remap_new, more than the most", REMAP_NEW(P(p), PAGE, 0, 3, 1), 4);
	check("remap_new, unknown protection", REMAP_NEW(P(p), PAGE, 0, 1, 9), 4);
	check("remap_new, write and execute", REMAP_NEW(P(p), PAGE, 0, 1, 7), 2);
	check("remap_new, copy", REMAP_NEW(P(p), PAGE, 1, 3, 3), 0);
	q = (u32 *)RESULT_ADDR;
	q[0] = 5;
	check("remap_new, copied", p[0] == 0 && q[PAGE / 4 - 1] == 31, 1);
}

static void test_fast(void)
{
	test_fast_memory();
	test_fast_ports();
	test_guards();
	test_vouchers();
	test_msg2();
}
#endif

static void run(const char *name, long (*how)(long nr, ...))
{
	int before = checks;

	variant = name;
	trap = how;
	start_task();
	test_self();
	test_ports();
	test_messages();
	test_complex();
	test_port_state();
	test_memory();
	test_memory64();
	test_copy();
	test_read();
	test_region();
	test_overwrite();
	test_host();
	test_host_statistics();
	test_task_info();
	test_task_info_new();
	test_notifications();
	test_names();
	test_port_sets();
	test_timers();
	test_semaphores();
	test_semwait();
	test_thread();
	test_kevent();
	test_restartable();
	test_sessions();
	test_task_for_pid();
	test_shared_memory();
	test_threads_list();
	test_iokit();
	test_task_name();
	test_fileports();
	test_policies();
	test_fast();
	test_startup();
	test_processes();
	test_load();
	test_random();
	put(variant);
	put(": ");
	put_num(checks - before, 10);
	put(" checks\n");
}

static long linux_call(long nr, long a, long b, long c)
{
	long ret;

#ifdef __i386__
	asm volatile("int $0x80" : "=a" (ret)
		     : "a" (nr), "b" (a), "c" (b), "d" (c) : "memory");
#elif defined(__aarch64__)
	register long x0 asm("x0") = a;
	register long x1 asm("x1") = b;
	register long x2 asm("x2") = c;
	register long x8 asm("x8") = nr;

	asm volatile("svc #0" : "+r" (x0) : "r" (x1), "r" (x2), "r" (x8) : "memory");
	ret = x0;
#else
	asm volatile("syscall" : "=a" (ret)
		     : "a" (nr), "D" (a), "S" (b), "d" (c) : "rcx", "r11", "memory");
#endif
	return ret;
}

__attribute__((used)) static void enable_darwin(void)
{
#ifdef __i386__
	enum { LINUX_WRITE = 4, LINUX_OPENAT = 295, LINUX_EXIT_GROUP = 252 };
#elif defined(__aarch64__)
	enum { LINUX_WRITE = 64, LINUX_OPENAT = 56, LINUX_EXIT_GROUP = 94 };
#else
	enum { LINUX_WRITE = 1, LINUX_OPENAT = 257, LINUX_EXIT_GROUP = 231 };
#endif
	/* The path is absolute */
	long fd = linux_call(LINUX_OPENAT, -100, P("/proc/darwin_enable"), 1);

	if (linux_call(LINUX_WRITE, fd, P("1"), 1) != 1)
		linux_call(LINUX_EXIT_GROUP, 2, 0, 0);
}

void start_c(void)
{
	linux_thread();
	enable_darwin();
#if defined(__aarch64__) && defined(MSG2)
	run("svc, mach_msg2", trap_svc);
#elif defined(MSG2)
	run("syscall, mach_msg2", trap_syscall);
#elif defined(__aarch64__)
	run("svc", trap_svc);
#elif defined(__x86_64__)
	run("syscall", trap_syscall);
#elif defined(SYSENTER)
	run("sysenter", trap_sysenter);
#else
	run("int 0x81", trap_int81);
#endif
	do_exit(failures ? 1 : 0);
}
