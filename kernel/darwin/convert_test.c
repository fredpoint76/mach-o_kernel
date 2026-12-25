// SPDX-License-Identifier: GPL-2.0
#include <kunit/test.h>

#include <linux/array_size.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/kdev_t.h>
#include <linux/mman.h>
#include <linux/signal.h>
#include <linux/stat.h>
#include <linux/string.h>

#include "internal.h"

static void errno_test(struct kunit *test)
{
	/* One value from each range where the numbering diverges */
	static const struct { int native, darwin; } map[] = {
		{ ENOENT, 2 }, { EDEADLK, 11 }, { EAGAIN, 35 },
		{ EINPROGRESS, 36 }, { ENOTSOCK, 38 }, { EOPNOTSUPP, 45 },
		{ EADDRINUSE, 48 }, { ETIMEDOUT, 60 }, { ELOOP, 62 },
		{ ENAMETOOLONG, 63 }, { ENOTEMPTY, 66 }, { ENOLCK, 77 },
		{ ENOSYS, 78 }, { EOVERFLOW, 84 }, { EILSEQ, 92 },
	};

	for (int i = 0; i < ARRAY_SIZE(map); i++)
		KUNIT_EXPECT_EQ(test, darwin_errno(map[i].native), map[i].darwin);

	/* Whatever happens, an error must stay a valid error */
	for (int i = -1; i <= MAX_ERRNO; i++) {
		KUNIT_EXPECT_GT(test, darwin_errno(i), 0);
		KUNIT_EXPECT_LE(test, darwin_errno(i), DARWIN_ELAST);
	}
	KUNIT_EXPECT_EQ(test, darwin_errno(EUCLEAN), 22);
}

static void open_flags_test(struct kunit *test)
{
	int flags = DARWIN_O_CREAT | DARWIN_O_TRUNC | DARWIN_O_EXCL | 1;

	KUNIT_EXPECT_EQ(test, darwin_to_linux_open_flags(flags),
			O_WRONLY | O_CREAT | O_TRUNC | O_EXCL | O_LARGEFILE);
	KUNIT_EXPECT_EQ(test, darwin_to_linux_open_flags(3), -EINVAL);
	KUNIT_EXPECT_EQ(test, darwin_to_linux_open_flags(DARWIN_O_EXLOCK),
			-EOPNOTSUPP);
	/* Darwin's O_NONBLOCK, O_APPEND and O_SYNC, as F_GETFL returns them */
	KUNIT_EXPECT_EQ(test, linux_to_darwin_open_flags(O_RDWR | O_NONBLOCK | O_APPEND),
			0x0e);
	KUNIT_EXPECT_EQ(test, linux_to_darwin_open_flags(O_DSYNC), DARWIN_O_DSYNC);
	KUNIT_EXPECT_EQ(test, linux_to_darwin_open_flags(O_SYNC),
			DARWIN_O_SYNC | DARWIN_O_DSYNC);
}

static void mmap_flags_test(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, darwin_to_linux_mmap_flags(0x1002),
			MAP_PRIVATE | MAP_ANONYMOUS);
	KUNIT_EXPECT_EQ(test, darwin_to_linux_mmap_flags(0x0011),
			MAP_SHARED | MAP_FIXED);
	/* MAP_NOCACHE is only a hint */
	KUNIT_EXPECT_EQ(test, darwin_to_linux_mmap_flags(0x0402), MAP_PRIVATE);
	KUNIT_EXPECT_EQ(test, darwin_to_linux_msync_flags(0x12),
			MS_SYNC | MS_INVALIDATE);
}

static void signal_test(struct kunit *test)
{
	sigset_t set;

	for (int i = 1; i < DARWIN_NSIG; i++) {
		int sig = darwin_to_linux_signal(i);

		if (i == DARWIN_SIGEMT || i == DARWIN_SIGINFO) {
			KUNIT_EXPECT_EQ(test, sig, 0);
			continue;
		}
		KUNIT_EXPECT_GT(test, sig, 0);
		KUNIT_EXPECT_EQ(test, linux_to_darwin_signal(sig), i);
	}
	KUNIT_EXPECT_EQ(test, darwin_to_linux_signal(0), 0);
	KUNIT_EXPECT_EQ(test, darwin_to_linux_signal(-1), 0);
	KUNIT_EXPECT_EQ(test, darwin_to_linux_signal(DARWIN_NSIG), 0);
	KUNIT_EXPECT_EQ(test, linux_to_darwin_signal(SIGPWR), 0);

	/* SIGUSR1 is 30 on Darwin */
	darwin_to_linux_sigset(&set, 1U << 29);
	KUNIT_EXPECT_TRUE(test, sigismember(&set, SIGUSR1));
	KUNIT_EXPECT_EQ(test, linux_to_darwin_sigset(&set), 1U << 29);
}

static void wait_status_test(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, linux_to_darwin_wait_status(12 << 8), 12 << 8);
	KUNIT_EXPECT_EQ(test, linux_to_darwin_wait_status(SIGUSR1), DARWIN_SIGUSR1);
	KUNIT_EXPECT_EQ(test, linux_to_darwin_wait_status(SIGBUS | 0x80),
			DARWIN_SIGBUS | 0x80);
	KUNIT_EXPECT_EQ(test, linux_to_darwin_wait_status(SIGSTOP << 8 | 0x7f),
			DARWIN_SIGSTOP << 8 | 0x7f);
	KUNIT_EXPECT_EQ(test, linux_to_darwin_wait_status(0xffff), 0x137f);
	/* A signal unknown to Darwin must not look like a normal exit */
	KUNIT_EXPECT_NE(test, linux_to_darwin_wait_status(SIGPWR) & 0x7f, 0);
}

static void stat_test(struct kunit *test)
{
	struct kstat stat = {
		.result_mask = STATX_BASIC_STATS | STATX_BTIME,
		.mode = S_IFREG | 0644, .nlink = 70000, .ino = 0x123456789ULL,
		.dev = MKDEV(8, 1), .size = 0x100000002LL, .blksize = 4096,
		.mtime = { .tv_sec = 1000, .tv_nsec = 5 },
		.btime = { .tv_sec = 900 },
	};
	union darwin_stat_buf *buf = kunit_kzalloc(test, sizeof(*buf), GFP_KERNEL);
	const u8 *raw = (const u8 *)buf;

	KUNIT_ASSERT_NOT_NULL(test, buf);

	/* Offsets as a Mac compiler lays them out */
	KUNIT_EXPECT_EQ(test, darwin_fill_stat(buf, &stat, true, true), 108);
	KUNIT_EXPECT_EQ(test, *(u32 *)raw, 0x08000001);
	KUNIT_EXPECT_EQ(test, *(u16 *)(raw + 4), S_IFREG | 0644);
	KUNIT_EXPECT_EQ(test, *(u16 *)(raw + 6), U16_MAX);
	KUNIT_EXPECT_EQ(test, *(u64 *)(raw + 8), stat.ino);
	KUNIT_EXPECT_EQ(test, *(s32 *)(raw + 36), 1000);
	KUNIT_EXPECT_EQ(test, *(s32 *)(raw + 52), 900);
	KUNIT_EXPECT_EQ(test, *(s64 *)(raw + 60), stat.size);

	KUNIT_EXPECT_EQ(test, darwin_fill_stat(buf, &stat, false, true), 144);
	KUNIT_EXPECT_EQ(test, *(s64 *)(raw + 48), 1000);
	KUNIT_EXPECT_EQ(test, *(s64 *)(raw + 96), stat.size);
	KUNIT_EXPECT_EQ(test, *(s32 *)(raw + 112), 4096);

	KUNIT_EXPECT_EQ(test, darwin_fill_stat(buf, &stat, true, false), 96);
	KUNIT_EXPECT_EQ(test, *(u32 *)(raw + 4), 0x23456789);
	KUNIT_EXPECT_EQ(test, *(s64 *)(raw + 48), stat.size);

	KUNIT_EXPECT_EQ(test, darwin_fill_stat(buf, &stat, false, false), 120);
	KUNIT_EXPECT_EQ(test, *(s64 *)(raw + 72), stat.size);
}

static void siginfo_test(struct kunit *test)
{
	struct kernel_siginfo info;
	union darwin_siginfo out;

	clear_siginfo(&info);
	info.si_signo = SIGCHLD;
	info.si_code = CLD_KILLED;
	info.si_pid = 42;
	info.si_status = SIGBUS;
	KUNIT_EXPECT_EQ(test, darwin_fill_siginfo(&out, &info, true, 0x1000, 0x2000), 64);
	KUNIT_EXPECT_EQ(test, out.si32.signo, DARWIN_SIGCHLD);
	KUNIT_EXPECT_EQ(test, out.si32.code, 2);
	KUNIT_EXPECT_EQ(test, out.si32.pid, 42);
	KUNIT_EXPECT_EQ(test, out.si32.status, DARWIN_SIGBUS);
	KUNIT_EXPECT_EQ(test, out.si32.pad[0], 0x1000);

	/* An exit code is not a signal number */
	info.si_code = CLD_EXITED;
	darwin_fill_siginfo(&out, &info, false, 0, 0);
	KUNIT_EXPECT_EQ(test, out.si64.status, SIGBUS);

	clear_siginfo(&info);
	info.si_signo = SIGFPE;
	info.si_code = FPE_INTDIV;
	info.si_addr = (void __user *)0x1234;
	KUNIT_EXPECT_EQ(test, darwin_fill_siginfo(&out, &info, false, 0, 0), 104);
	KUNIT_EXPECT_EQ(test, out.si64.code, 7);
	KUNIT_EXPECT_EQ(test, out.si64.addr, 0x1234);
}

static struct kunit_case convert_cases[] = {
	KUNIT_CASE(errno_test),
	KUNIT_CASE(open_flags_test),
	KUNIT_CASE(mmap_flags_test),
	KUNIT_CASE(signal_test),
	KUNIT_CASE(wait_status_test),
	KUNIT_CASE(stat_test),
	KUNIT_CASE(siginfo_test),
	{}
};

static struct kunit_suite convert_suite = {
	.name = "darwin_convert",
	.test_cases = convert_cases,
};
kunit_test_suite(convert_suite);
