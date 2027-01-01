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

/*
 * getattrlistbulk()
 */

struct attr_request {
	u16 count, reserved;
	u32 common, vol, dir, file, fork;
};

struct bulk_entry {
	u32 size, common, vol, dir, file, fork;
	u32 fields[];
};

#define BULK_DIR	"/tmp/bulk"
#define BULK_FILES	300

/* The name is the first field, unless there is an error */
static const char *entry_name(const u32 *field)
{
	return (const char *)field + field[0];
}

static void test_bulk(void)
{
	/* RETURNED_ATTRS, NAME, OBJTYPE and FILEID, the size of files, and the link id */
	struct attr_request list = { 5, 0, 0x82000009, 0, 0, 2, 0x10 };
	static char buf[4096] __attribute__((aligned(8)));
	static char seen[BULK_FILES], name[32] = BULK_DIR "/f000";
	const struct bulk_entry *e = (const void *)buf;
	long fd, n, total = 0, bad = 0, dirs = 0;
	int i, calls = 0;

	OK("mkdir", 0, 136, P(BULK_DIR), 0700L);
	OK("mkdir", 0, 136, P(BULK_DIR "/dir"), 0700L);
	for (i = 0; i < BULK_FILES; i++) {
		int at = sizeof(BULK_DIR) + 1;

		name[at] = '0' + i / 100;
		name[at + 1] = '0' + i / 10 % 10;
		name[at + 2] = '0' + i % 10;
		fd = SYS(5, P(name), 0x202L, 0600L);
		SYS(201, fd, CARG(i));
		SYS(6, fd);
	}

	fd = SYS(5, P(BULK_DIR), 0L, 0L);
	while ((n = SYS(461, fd, P(&list), P(buf), (long)sizeof(buf), 0L)) > 0 && !trap_cf) {
		e = (const void *)buf;
		calls++;
		while (n--) {
			const char *s = entry_name(e->fields);

			total++;
			if (e->fields[2] == 2) {
				dirs++;
				bad += !same(s, "dir") || e->file || e->common != list.common;
			} else {
				i = (s[1] - '0') * 100 + (s[2] - '0') * 10 + s[3] - '0';
				/* The file id, the size, then the link id, which is the same */
				if (s[0] != 'f' || i >= BULK_FILES || seen[i]++ ||
				    e->fields[2] != 1 || e->file != 2 || e->fork != 0x10 ||
				    e->fields[5] != i || e->fields[3] != e->fields[7])
					bad++;
			}
			bad += e->size & 7 && n;
			e = (const void *)e + e->size;
		}
	}
	check("end of the directory", trap_cf || n, 0);
	check("all entries", total, BULK_FILES + 1);
	check("one directory", dirs, 1);
	check("wrong entries", bad, 0);
	check("several calls", calls > 1, 1);
	OK("still the end", 0, 461, fd, P(&list), P(buf), (long)sizeof(buf), 0L);

	OK("rewind", 0, 199, fd, 0L, 0L);
	FAIL("buffer too small", 34, 461, fd, P(&list), P(buf), 40L, 0L);
	n = SYS(461, fd, P(&list), P(buf), 80L, 0L);
	check("nothing is lost", n, 1);
	OK("rewind", 0, 199, fd, 0L, 0L);

	/* An attribute that does not exist: each entry says so */
	list = (struct attr_request){ 5, 0, 0xa0000001, 0, 0, 0x80000000, 0 };
	n = SYS(461, fd, P(&list), P(buf), (long)sizeof(buf), 0L);
	check("entries with an error", n > 1, 1);
	e = (const void *)buf;
	/* The first can be the directory */
	if (same(entry_name(e->fields + 1), "dir"))
		e = (const void *)e + e->size;
	check("what is returned", e->common, 0xa0000001);
	check("the error", e->fields[0], 22);
	check("the name", entry_name(e->fields + 1)[0], 'f');

	/* Without one, it is only there when all are asked for */
	list.file = 0;
	OK("rewind", 0, 199, fd, 0L, 0L);
	SYS(461, fd, P(&list), P(buf), (long)sizeof(buf), 0L);
	e = (const void *)buf;
	check("no error", e->common, 0x80000001);
	OK("rewind", 0, 199, fd, 0L, 0L);
	SYS(461, fd, P(&list), P(buf), (long)sizeof(buf), 8L);
	check("no error, all", e->common, 0xa0000001);
	check("no error, value", e->fields[0], 0);

	list.common = 1;
	FAIL("without what is returned", 22, 461, fd, P(&list), P(buf), 4096L, 0L);
	list.common = 0x80000001;
	list.vol = 1;
	FAIL("of a volume", 22, 461, fd, P(&list), P(buf), 4096L, 0L);
	list.vol = 0;
	FAIL("bad buffer", 14, 461, fd, P(&list), 8L, 4096L, 0L);
	SYS(6, fd);
	FAIL("closed", 9, 461, fd, P(&list), P(buf), 4096L, 0L);
	fd = SYS(5, P(name), 0L, 0L);
	FAIL("not a directory", 20, 461, fd, P(&list), P(buf), 4096L, 0L);
	SYS(6, fd);

	/* A mount hides a directory, which is the one that is listed */
	list = (struct attr_request){ 5, 0, 0x80000001, 0, 4, 0, 0 };
	fd = SYS(5, P("/"), 0L, 0L);
	n = SYS(461, fd, P(&list), P(buf), (long)sizeof(buf), 0L);
	for (e = (const void *)buf, i = 0; n > 0; n--) {
		if (same(entry_name(e->fields), "tmp"))
			i |= e->fields[2];
		if (same(entry_name(e->fields), "dir"))
			i |= e->fields[2] << 1;
		e = (const void *)e + e->size;
	}
	check("mount points", i, 1);
	SYS(6, fd);

	for (i = 0; i < BULK_FILES; i++) {
		int at = sizeof(BULK_DIR) + 1;

		name[at] = '0' + i / 100;
		name[at + 1] = '0' + i / 10 % 10;
		name[at + 2] = '0' + i % 10;
		SYS(10, P(name));
	}
	SYS(137, P(BULK_DIR "/dir"));
	OK("rmdir", 0, 137, P(BULK_DIR));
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

/* Without the number of the processor, which macOS 11 has there too */
static u64 thread_data(void)
{
	u64 data;

	asm volatile("mrs %0, tpidrro_el0" : "=r" (data));
	return macos14 ? data : data & ~7ULL;
}

/*
 * What dyld is allowed to do. This comes first: with other rights, even for a time,
 * a process is not like a new one any more.
 */
static void test_new_program(void)
{
	struct { u64 in, out; } amfi;
	static char version[16];
	long size = sizeof(version);
	u64 flags = 0;
	int pid;

	SYS(274, P("kern.osproductversion"), 21L, P(version), P(&size), 0L, 0L);
	macos14 = same(version, "14.6.1");

	amfi.in = 0;
	amfi.out = P(&flags);
	OK("amfi", 0, 381, P("AMFI"), 0x5aL, P(&amfi));
	check("variables of dyld", flags, 0xdf);
	amfi.in = 2;
	OK("amfi, restricted", 0, 381, P("AMFI"), 0x5aL, P(&amfi));
	check("no variables", flags, 0x40);
	FAIL("amfi, another call", 78, 381, P("AMFI"), 1L, P(&amfi));
	FAIL("amfi, bad address", 14, 381, P("AMFI"), 0x5aL, 1L);
	amfi.out = 1;
	FAIL("amfi, bad answer", 14, 381, P("AMFI"), 0x5aL, P(&amfi));
	pid = do_fork();
	if (!pid) {
		amfi.in = 0;
		amfi.out = P(&flags);
		SYS(183, 1000L);
		SYS(381, P("AMFI"), 0x5aL, P(&amfi));
		do_exit(flags == 0x40 ? 1 : 2);
	}
	check("no variables with other rights", wait_child(pid), 1 << 8);
}

/* What dyld and the libraries of macOS 14 ask when a program starts */
static void test_startup(void)
{
	struct { char uuid[16]; u64 id, parent_id; u32 version, pad[5]; } ids, again;
	struct { u32 dev, mode; u64 ino, rest[20]; } st, st2;
	static char path[1024], found[1024];
	u32 fsid[2];
	u64 value = 1;
	long size, fd, len, me = SYS(20), parent = SYS(39);

	FAIL("crossarch_trap", 45, 38, 0L);
	FAIL("crossarch_trap, unknown", 22, 38, 1L);

	OK("unique ids", 56, 336, 2L, me, 17L, 0L, P(&ids), 56L);
	check("id", ids.id != 0 && ids.parent_id != 0 && ids.id != ids.parent_id, 1);
	check("version", ids.version != 0, 1);
	OK("unique ids again", 56, 336, 2L, me, 17L, 0L, P(&again), 56L);
	check("same id", again.id, ids.id);
	check("same version", again.version, ids.version);
	OK("unique ids of another one", 56, 336, 2L, parent, 17L, 0L, P(&again), 56L);
	check("id of the parent", again.id, ids.parent_id);
	FAIL("unique ids, too short", 12, 336, 2L, me, 17L, 0L, P(&ids), 55L);
	FAIL("unique ids, bad address", 14, 336, 2L, me, 17L, 0L, 1L, 56L);

	SYS(336, 2L, me, 11L, 0L, P(path), 1024L);
	OK("stat of the program", 0, 338, P(path), P(&st));
	fsid[0] = st.dev;
	fsid[1] = 0;
	for (len = 0; path[len]; len++)
		;
	OK("fsgetpath", len + 1, 427, P(found), 1024L, P(fsid), CARG(st.ino));
	check("path", same(found, path), 1);
	FAIL("fsgetpath, small buffer", 28, 427, P(found), len, P(fsid), CARG(st.ino));
	FAIL("fsgetpath, no buffer", 22, 427, P(found), 0L, P(fsid), CARG(st.ino));
	FAIL("fsgetpath, bad address", 14, 427, 1L, 1024L, P(fsid), CARG(st.ino));
	FAIL("fsgetpath, no such file", 2, 427, P(found), 1024L, P(fsid), CARG(st.ino) + 1000000);

	OK("lstat64_extended", 0, 342, P(path), P(&st2), 0L, 0L);
	size = 5;
	OK("lstat64_extended", 0, 342, P(path), P(&st2), P(found), P(&size));
	check("same file", st2.ino, st.ino);
	check("no access control list", size, 0);
	FAIL("lstat64_extended, no size", 14, 342, P(path), P(&st2), P(found), 0L);
	FAIL("lstat64_extended, no file", 2, 342, P("/none"), P(&st2), P(found), P(&size));
	FAIL("no identity of the thread", 3, 286, P(found), P(found));
	size = 8;
	OK("sysctlbyname", 0, 274, P("kern.osvariant_status"), 21L, P(&value), P(&size), 0L, 0L);
	check("variant is unknown", value, 0);
	OK("sysctlbyname", 0, 274, P("kern.secure_kernel"), 18L, P(&value), P(&size), 0L, 0L);
	check("not a phone", value + size, 4);
	fd = SYS(5, P("/dev/ptmx"), 2L, 0L);
	OK("type of a terminal", 0, 54, fd, 0x4004667aL, P(&value));
	check("type", value, 3);
	FAIL("type, bad address", 14, 54, fd, 0x4004667aL, 1L);
	SYS(6, fd);
	fd = SYS(5, P(path), 0L, 0L);
	FAIL("type of a file", 25, 54, fd, 0x4004667aL, P(&value));
	SYS(6, fd);

	fd = SYS(218, -2L, P("/tmp/protected"), 0x202L, 4L, 0L, 0600L, -1L);
	check("openat_dprotected_np", fd > 0, 1);
	SYS(6, fd);
	FAIL("openat_dprotected_np, to check", 45, 218, -2L, P("/tmp/protected"), 0L, 4L, 4L, 0L,
	     -1L);
	SYS(10, P("/tmp/protected"));
	OK("symlink", 0, 57, P("target"), P("/tmp/alink"));
	fd = SYS(5, P("/tmp/alink"), 0x200000L, 0L);
	OK("freadlink", 6, 551, fd, P(found), 100L);
	check("target", found[0] == 't' && found[5] == 't', 1);
	SYS(6, fd);
	SYS(10, P("/tmp/alink"));
	FAIL("freadlink, no file", 9, 551, 99L, P(found), 100L);
	fd = SYS(5, P("/tmp"), 0L, 0L);
	FAIL("freadlink, no link", 22, 551, fd, P(found), 100L);
	OK("mkfifoat", 0, 553, fd, P("fifo"), 0600L);
	FAIL("mkfifoat again", 17, 553, fd, P("fifo"), 0600L);
	OK("unlink", 0, 10, P("/tmp/fifo"));
	OK("mknodat", 0, 554, fd, P("fifo"), 0010600L, 0L);
	OK("unlink", 0, 10, P("/tmp/fifo"));
	FAIL("mknodat, device", 1, 554, fd, P("dev"), 0020600L, 0L);
	SYS(6, fd);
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
	check("version", same(buf, macos14 ? "14.6.1" : "11.7.10"), 1);
	size = sizeof(buf);
	OK("sysctlbyname", 0, 274, P("kern.osversion"), 14L, P(buf), P(&size), 0L, 0L);
	check("build", same(buf, macos14 ? "23G93" : "20G1427"), 1);
	size = sizeof(buf);
	OK("sysctlbyname", 0, 274, P("kern.osrelease"), 14L, P(buf), P(&size), 0L, 0L);
	check("release", same(buf, macos14 ? "23.6.0" : "20.6.0"), 1);
	asm volatile("mrs %0, tpidr_el0" : "=r" (before));
	if (macos14)
		check("cpu number", before < processors(), 1);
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
#define DEADLINE		0x2000000L

static long thread_sync_wait(long port);

/* In threads: @arg is a number, and what to wait for above it */
static void macos11_thread(long self, long port, long arg, long stack, long flags, long sp)
{
	int nr = arg & 3;

	m11.data = thread_data();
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
	case 4:
		m11.results[nr] = thread_sync_wait(port);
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
	long ret, at;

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
	at = trap(MACH(3), 0L);
	FAIL("ulock_wait2, until a time", 60, 544, COMPARE_AND_WAIT | DEADLINE, P(&m11.word), 1L,
	     at + 5000000, 0L);
	check("it was that time", trap(MACH(3), 0L) >= at + 5000000, 1);
	FAIL("ulock_wait2, time in the past", 60, 544, COMPARE_AND_WAIT | DEADLINE, P(&m11.word),
	     1L, at, 0L);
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

/*
 * Two threads unlock a first fit mutex before the two that they are for are asleep.
 * Neither can be forgotten.
 */
static void test_mutex_passes(void)
{
	static u64 word;
	int pid = do_fork();

	if (!pid) {
		/* If a pass is lost, this ends the process */
		struct { long every[2], first[2]; } timer = { {}, { 5, 0 } };

		SYS(83, 0L, P(&timer), 0L);
		SYS(302, P(&word), 0x301L, 0x100L, 0L, CARG(FIRST_FIT));
		SYS(302, P(&word), 0x301L, 0x200L, 0L, CARG(FIRST_FIT));
		SYS(302, P(&word), 0x301L, 0x300L, 0L, CARG(FIRST_FIT));
		SYS(301, P(&word), 0x102L, 0L, 0L, CARG(FIRST_FIT));
		SYS(301, P(&word), 0x302L, 0x100L, 0L, CARG(FIRST_FIT));
		SYS(301, P(&word), 0x202L, 0L, 0L, CARG(FIRST_FIT));
		do_exit(trap_cf ? 1 : 3);
	}
	check("each unlock counts", wait_child(pid), 3 << 8);
	pid = do_fork();
	if (!pid) {
		SYS(302, P(&word), 0x101L, 0x100L, 0L, CARG(FIRST_FIT));
		SYS(301, P(&word), 0x102L, 0L, 0L, CARG(FIRST_FIT));
		SYS(301, P(&word), 0x202L, 0L, 0L, CARG(FIRST_FIT));
		do_exit(4);
	}
	msleep(100);
	SYS(37, CARG(pid), 9L);
	check("and no more than once", wait_child(pid), 9);
}

/* A socket that is closed at the other end */
static void test_no_signal(void)
{
	int pair[2], pid = do_fork();

	if (!pid) {
		int bad;

		SYS(135, 1L, 1L, 0L, P(pair));
		SYS(6, CARG(pair[1]));
		bad = SYS(133, CARG(pair[0]), P("x"), 1L, 0x80000L, 0L, 0L) != 32;
		do_exit(bad ? 1 : 2);
	}
	check("send without a signal", wait_child(pid), 2 << 8);
	pid = do_fork();
	if (!pid) {
		SYS(135, 1L, 1L, 0L, P(pair));
		SYS(6, CARG(pair[1]));
		SYS(133, CARG(pair[0]), P("x"), 1L, 0L, 0L, 0L);
		do_exit(1);
	}
	check("send with a signal", wait_child(pid), 13);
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
	OK("register", FEATURES, 366, P(thread_entry), P(workq_entry), PTHREAD_SIZE,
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
	FAIL("parallelism of a cluster", 45, 478, 0x800L, 4L, 4L, 0L);
	FAIL("parallelism, bad flag", 22, 478, 0x800L, 4L, 8L, 0L);
	FAIL("mask of signals", 45, 478, 0x4000L, 0L, 0L, 0L);
	FAIL("no longer supported", 45, 478, 0x401L, 0L, 0L, 0L);
	FAIL("bad command", 22, 478, 1L, 0L, 0L, 0L);
}

/*
 * Work queues: the kernel only knows how many threads there should be
 */

#define REQUEST		0x20L
#define COOPERATIVE	0x30L
#define PRIORITY(qos)	((1L << (7 + (qos))) | 0xff)
#define OVERCOMMIT	0x80000000L

static volatile int pool_mode;
static volatile u32 pool_entered, pool_left, pool_ended, pool_cooperative;
static volatile struct {
	long self, port, stack, flags, sp, narrow, override;
	u64 data;
} pool;

static void events_workq(long self, long flags, long count);

static void macos11_workq(long self, long port, long stack, long flags, long count, long sp)
{
	int mode = pool_mode;

	if (count == -1) {
		pool.flags = flags;
		__atomic_add_fetch(&pool_ended, 1, __ATOMIC_SEQ_CST);
		TSYS(361, stack - GUARD, GUARD + WORKQ_STACK + PTHREAD_SIZE, port, 0L);
	}
	if (flags & 0x80000)
		events_workq(self, flags, count);
	if (mode == 1) {
		pool.data = thread_data();
		pool.self = self;
		pool.port = port;
		pool.stack = stack;
		pool.flags = flags;
		pool.sp = sp;
		pool.narrow = TSYS(368, 0x200L, 0L, PRIORITY(4), 0L);
		pool.override = TSYS(478, 0x200L, 0L, 0L, 0L);
	}
	if (mode == 4 && (flags & 0x1000000))
		__atomic_add_fetch(&pool_cooperative, 1, __ATOMIC_SEQ_CST);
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

	/* Threads for Swift, among others for the same priority */
	FAIL("cooperative, two", 45, 368, COOPERATIVE, 0L, 2L, PRIORITY(4));
	FAIL("cooperative, overcommit", 22, 368, COOPERATIVE, 0L, 1L, PRIORITY(4) | OVERCOMMIT);
	msleep(20);
	pool_start(1);
	OK("cooperative", 0, 368, COOPERATIVE, 0L, 1L, PRIORITY(4) | 0x08000000);
	check("thread runs", wait_for(&pool_left, 1), 1);
	check("flags", pool.flags, 0x1064004);
	msleep(20);
	OK("request", 0, 368, REQUEST, 0L, 1L, PRIORITY(4));
	check("thread runs", wait_for(&pool_left, 2), 2);
	check("flags", pool.flags, 0x64004);
	pool_start(4);
	pool_cooperative = 0;
	OK("request many", 0, 368, REQUEST, 0L, 100L, PRIORITY(4));
	for (int i = 0; i < 50; i++)
		SYS(368, COOPERATIVE, 0L, 1L, PRIORITY(4));
	check("many threads", wait_for(&pool_left, 150), 150);
	check("cooperative ones", pool_cooperative, 50);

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

/*
 * Events since OS X 10.10
 */

struct qos_event {
	u64 ident;
	short filter;
	u16 flags;
	u32 qos;
	u64 udata;
	u32 fflags, xflags;
	long data;
	u64 ext[4];
};

enum { MEMORYSTATUS = -14, WORKLOOP = -17 };
enum { UDATA = 0x100, DISPATCH2 = 0x180, VANISHED = 0x200 };

#define MANAGER		0x02000000

#define IMMEDIATE	1L
#define ERROR_EVENTS	2L
#define KQ_WORKQ	0x20L
#define KQ_WORKLOOP	0x400L
#define MUST_EXIST	0x20000L
#define MUST_NOT_EXIST	0x40000L

#define WL_REQUEST	0x1
#define WL_WAIT		0x4
#define WL_WAKE		0x8
#define WL_UPDATE_QOS	0x10
#define WL_END_OWNER	0x20
#define WL_FIND_OWNER	0x80
#define WL_IGNORE	0x100

static struct qos_event out[4];

/* A number of events, or a negative error number */
static long qos_events(const struct qos_event *in, int count, int max, long flags)
{
	long ret = SYS(374, CARG(kq), P(in), CARG(count), P(out), CARG(max), 0L, 0L, flags);

	return trap_cf ? -ret : ret;
}

static void test_kevent_qos(void)
{
	struct { u64 ident; short filter; u16 flags; u32 fflags; long data; u64 udata, ext[2]; } ev64;
	struct qos_event ev[2] = {
		{ 7, USER, ADD | UDATA | CLEAR, 0, 1, TRIGGER, 0, 0, { 1, 2, 3, 4 } },
		{ 7, USER, ADD | UDATA | CLEAR, 0, 2, 0, 0, 0, { 5, 6, 7, 8 } },
	};
	int fds[2];
	u64 now;

	kq = SYS(362);
	check("kevent_qos", qos_events(ev, 2, 0, 0), 0);
	check("one of two", qos_events(0, 0, 4, IMMEDIATE), 1);
	check("udata", out[0].udata, 1);
	check("ext", out[0].ext[3], 4);
	check("only this one", qos_events(0, 0, 4, IMMEDIATE), 0);
	ev[1].fflags = TRIGGER;
	ev[1].flags = RECEIPT | UDATA;
	check("only results", qos_events(&ev[1], 1, 4, ERROR_EVENTS), 1);
	check("the flags stay", out[0].flags, RECEIPT | UDATA | ERROR);
	check("no error", out[0].data, 0);
	check("the other one", qos_events(0, 0, 4, IMMEDIATE), 1);
	check("udata", out[0].udata, 2);
	ev[1].flags = DELETE;
	check("needs the udata", qos_events(&ev[1], 1, 0, 0), -2);
	check("bad flags", qos_events(0, 0, 4, KQ_WORKLOOP), -22);

	/* Once, and then a second event says that it is gone */
	ev[0] = (struct qos_event) { 8, USER, ADD | DISPATCH2 | ONESHOT, 0, 3, TRIGGER };
	check("add", qos_events(ev, 1, 0, 0), 0);
	check("event", qos_events(0, 0, 4, IMMEDIATE), 1);
	check("flags", out[0].flags & (DISPATCH2 | ONESHOT | DELETE), DISPATCH2 | ONESHOT);
	ev[0].flags = DELETE | DISPATCH2;
	check("not yet", qos_events(ev, 1, 0, 0), -36);
	check("no event", qos_events(0, 0, 4, IMMEDIATE), 0);
	ev[0].flags = ENABLE | DISPATCH2;
	check("enable", qos_events(ev, 1, 0, 0), 0);
	check("last event", qos_events(0, 0, 4, IMMEDIATE), 1);
	check("flags", out[0].flags, DISPATCH2 | ONESHOT | DELETE);
	check("gone", qos_events(ev, 1, 0, 0), -2);

	/* Closed without a word */
	make_pipe(fds);
	ev[0] = (struct qos_event) { fds[0], READ, ADD | DISPATCH | VANISHED, 0, 4 };
	check("vanished needs udata", qos_events(ev, 1, 0, 0), -22);
	ev[0].flags |= UDATA;
	check("add", qos_events(ev, 1, 0, 0), 0);
	SYS(6, CARG(fds[0]));
	SYS(6, CARG(fds[1]));
	check("event", qos_events(0, 0, 4, IMMEDIATE), 1);
	check("vanished", out[0].flags, DISPATCH2 | ONESHOT | VANISHED);
	check("udata", out[0].udata, 4);
	check("only once", qos_events(0, 0, 4, IMMEDIATE), 0);

	/* At a time of mach_absolute_time() */
	now = trap(-3L);
	ev[0] = (struct qos_event) { 1, TIMER, ADD | ONESHOT, 0, 5, 0x118, 0, now + 30000000, { 0, 1000 } };
	check("timer", qos_events(ev, 1, 0, 0), 0);
	check("not yet", qos_events(0, 0, 4, IMMEDIATE), 0);
	check("event", qos_events(0, 0, 4, 0), 1);
	check("filter", out[0].filter, TIMER);
	check("data", out[0].data, 1);
	check("not early", trap(-3L) - now >= 30000000, 1);
	check("not late", trap(-3L) - now < 2000000000, 1);
	ev[0] = (struct qos_event) { 1, MEMORYSTATUS, ADD | DISPATCH2, 0, 5, 2 };
	check("memory status", qos_events(ev, 1, 0, 0), 0);
	check("never", qos_events(0, 0, 4, IMMEDIATE), 0);
	ev[0] = (struct qos_event) { 1, WORKLOOP, ADD, 0xff | 0x800, 5, WL_REQUEST };
	check("workloop filter", qos_events(ev, 1, 0, 0), -45);

	ev64.ident = 9;
	ev64.filter = USER;
	ev64.flags = ADD | ONESHOT;
	ev64.fflags = TRIGGER;
	ev64.udata = 6;
	ev64.ext[1] = 7;
	OK("kevent64", 0, 369, CARG(kq), P(&ev64), 1L, 0L, 0L, 0L, 0L);
	ev64.ext[1] = 0;
	OK("kevent64", 1, 369, CARG(kq), 0L, 0L, P(&ev64), 1L, IMMEDIATE, 0L);
	check("ext", ev64.ext[1], 7);
	SYS(6, CARG(kq));
}

/* What a thread of the pool finds, and what it does */
static volatile struct {
	u32 calls;
	long flags, count;
	u64 id;
	struct qos_event event;
	long result;
	/* From the test */
	u32 hold, unbind, nr_changes;
	struct qos_event changes[2];
} upcall;

static u32 upcall_calls;

static void events_workq(long self, long flags, long count)
{
	struct qos_event *list = (void *)(self - 16 * sizeof(struct qos_event));
	u32 changes;

	upcall.flags = flags;
	upcall.count = count;
	upcall.event = list[0];
	upcall.id = flags & 0x400000 ? ((u64 *)list)[-1] : 0;
	if (upcall.unbind)
		upcall.result = TSYS(478, 0x100L, 0L, 0L, 0x10L);
	__atomic_add_fetch(&upcall.calls, 1, __ATOMIC_SEQ_CST);
	while (upcall.hold)
		tsleep(2);

	changes = __atomic_exchange_n(&upcall.nr_changes, 0, __ATOMIC_SEQ_CST);
	for (u32 i = 0; i < changes; i++)
		list[i] = upcall.changes[i];
	TSYS(368, flags & 0x400000 ? 0x100L : 0x40L, P(list), CARG(changes), 0L);
}

static void check_upcall(const char *name)
{
	upcall_calls++;
	check(name, wait_for(&upcall.calls, upcall_calls), upcall_calls);
}

static void check_no_upcall(const char *name)
{
	msleep(30);
	check(name, upcall.calls, upcall_calls);
}

static long pool_change(struct qos_event ev)
{
	long ret = SYS(374, -1L, P(&ev), 1L, P(out), 1L, 0L, 0L, KQ_WORKQ | IMMEDIATE | ERROR_EVENTS);

	return trap_cf ? -ret : ret ? out[0].data : 0;
}

static void test_pool_events(void)
{
	static struct qos_event many[40];
	struct qos_event ev = { 1, USER, ADD | CLEAR, MANAGER, 11 };
	long me = SYS(20);
	int fds[2];

	FAIL("events are for the pool", 22, 374, -1L, 0L, 0L, P(out), 1L, 0L, 0L, KQ_WORKQ);
	check("manager event", pool_change(ev), 0);
	check_no_upcall("nothing yet");
	ev.flags = 0;
	ev.fflags = TRIGGER;
	check("trigger", pool_change(ev), 0);
	check_upcall("manager runs");
	check("flags", upcall.flags & 0xffff0000 & ~0x220000, 0x1c0000);
	check("count", upcall.count, 1);
	check("event", upcall.event.udata, 11);
	msleep(20);

	/* One at a time: it finds the next event when it returns */
	upcall.hold = 1;
	check("trigger", pool_change(ev), 0);
	check_upcall("manager runs");
	check("trigger", pool_change(ev), 0);
	check_no_upcall("no second one");
	upcall.hold = 0;
	check_upcall("next event");

	/* It can give changes when it returns */
	upcall.hold = 1;
	check("trigger", pool_change(ev), 0);
	check_upcall("manager runs");
	upcall.changes[0] = (struct qos_event) { 2, USER, ADD | ONESHOT, PRIORITY(5), 12, TRIGGER };
	upcall.changes[1] = (struct qos_event) { 3, USER, DELETE, 0, 13 };
	upcall.nr_changes = 2;
	upcall.hold = 0;
	upcall_calls++;		/* the other thread, and the error in this one */
	check_upcall("two threads");
	msleep(20);

	/* From an interrupt, with a priority */
	ev = (struct qos_event) { 1, TIMER, ADD | ONESHOT, PRIORITY(3), 14, 0, 0, 20 };
	check("timer", pool_change(ev), 0);
	check_upcall("timer event");
	check("flags", upcall.flags & ~0x220000, 0xc4003);
	check("event", upcall.event.udata, 14);
	check("priority", upcall.event.qos, PRIORITY(3));

	make_pipe(fds);
	ev = (struct qos_event) { fds[0], READ, ADD | DISPATCH2, PRIORITY(4), 15 };
	check("read", pool_change(ev), 0);
	check_no_upcall("empty pipe");
	SYS(4, CARG(fds[1]), P("abc"), 3L);
	check_upcall("read event");
	check("flags", upcall.flags & ~0x220000, 0xc4004);
	check("bytes", upcall.event.data, 3);
	check_no_upcall("disabled");
	ev.flags = ENABLE | DISPATCH2;
	upcall.unbind = 1;
	upcall.hold = 1;
	check("enable", pool_change(ev), 0);
	check_upcall("again");
	check("unbind", upcall.result, 0);
	check("enable", pool_change(ev), 0);
	check_upcall("another thread at the same time");
	upcall.unbind = 0;
	upcall.hold = 0;
	msleep(20);
	ev.flags = DELETE | ENABLE | DISPATCH2;
	check("delete", pool_change(ev), 0);
	SYS(6, CARG(fds[0]));
	SYS(6, CARG(fds[1]));

	set_handler(30, (handler_t *)1, 0, 0);
	ev = (struct qos_event) { 30, SIGNAL, ADD, PRIORITY(4), 17 };
	check("signal", pool_change(ev), 0);
	SYS(37, me, 30L);
	check_upcall("signal event");
	check("event", upcall.event.udata, 17);
	ev.flags = DELETE;
	check("delete", pool_change(ev), 0);

	/* The last idle thread waits for events for longer than the others */
	msleep(5300);
	for (int i = 0; i < 40; i++)
		many[i] = (struct qos_event) { 100 + i, TIMER, ADD | ONESHOT, i % 3 ? PRIORITY(1 + i % 6) : MANAGER,
					       16, 0, 0, 10 + i % 7 };
	OK("many timers", 0, 374, -1L, P(many), 40L, 0L, 0L, 0L, 0L, KQ_WORKQ);
	for (int i = 0; i < 400; i++)
		msleep(1);
	check("all of them came", upcall.calls > upcall_calls && !upcall.hold, 1);
	upcall_calls = upcall.calls;
	for (int i = 0; i < 40; i++) {
		many[i].flags = DELETE;
		check("timer is gone", pool_change(many[i]), 2);
	}
}

/* The state of a serial queue, as its program sees it */
static volatile u64 state __attribute__((aligned(8)));

static long loop_call(const struct qos_event *ev, int count, long flags)
{
	long ret = SYS(375, P(&state), P(ev), CARG(count), P(out), 4L, 0L, 0L,
		       KQ_WORKLOOP | IMMEDIATE | ERROR_EVENTS | flags);

	return trap_cf ? -ret : ret ? out[0].data : 0;
}

/* A request for a thread, or something about it, if the state is what is expected */
static long loop_request(int flags, u32 fflags, int qos, u64 mask, u64 value)
{
	struct qos_event ev = {
		P(&state), WORKLOOP, flags, PRIORITY(qos), P(&state), WL_REQUEST | fflags, 0, 0,
		{ 0, P(&state), mask, value },
	};

	return loop_call(&ev, 1, 0);
}

static long loop_sync(long port, int flags, u32 fflags)
{
	struct qos_event ev = {
		port, WORKLOOP, flags, 0, P(&state), fflags, 0, 0, { 0, P(&state), 0, 0 },
	};

	if (!(fflags & WL_FIND_OWNER))
		ev.ext[1] = 0;
	return loop_call(&ev, 1, 0);
}

static long thread_sync_wait(long port)
{
	struct qos_event ev = {
		port & ~3, WORKLOOP, ADD | DISABLE, PRIORITY(4), P(&state), WL_WAIT,
	}, result;
	long ret = TSYS(375, P(&state), P(&ev), 1L, P(&result), 1L, 0L, 0L,
			KQ_WORKLOOP | IMMEDIATE | ERROR_EVENTS);

	return ret == 1 ? 1000 + result.data : ret;
}

static void test_workloops(void)
{
	struct qos_event ev = {};
	long port = trap(MACH(27), 0L);

	FAIL("no identifier", 22, 375, 0L, 0L, 0L, 0L, 0L, 0L, 0L, KQ_WORKLOOP);
	FAIL("no flag", 22, 375, P(&state), 0L, 0L, 0L, 0L, 0L, 0L, 0L);
	FAIL("events are for its thread", 18, 375, P(&state), 0L, 0L, P(out), 1L, 0L, 0L, KQ_WORKLOOP);
	check("must exist", loop_call(0, 0, MUST_EXIST), -2);

	state = 0x100;
	check("no priority", loop_request(ADD | ENABLE, 0, -7, 0, 0), 34);
	check("other state", loop_request(ADD | ENABLE, 0, 4, 0xf00, 0x200), 70);
	check("the state is told", out[0].ext[3], 0x100);
	check("does not matter", loop_request(ADD | ENABLE, WL_IGNORE, 4, 0xf00, 0x200), 0);
	check("nothing to delete", loop_request(ADD | DELETE | ENABLE, 0, 4, 0, 0), 0);
	check("still not there", loop_call(0, 0, MUST_EXIST), -2);

	upcall.hold = 1;
	check("request", loop_request(ADD | ENABLE, 0, 4, 0xf00, 0x100), 0);
	check_upcall("thread runs");
	check("flags", upcall.flags & ~0x220000, 0x4c4004);
	check("identifier", upcall.id, P(&state));
	check("count", upcall.count, 1);
	check("event", upcall.event.filter, WORKLOOP);
	check("command", upcall.event.fflags & 1, 1);
	check("must exist", loop_call(0, 0, MUST_EXIST), 0);
	check("must not exist", loop_call(0, 0, MUST_NOT_EXIST), -17);
	check("a second one", loop_request(ADD | ENABLE, 0, 5, 0, 0), 0);
	check_no_upcall("in the same thread");
	ev.ident = upcall.event.ident;
	upcall.hold = 0;
	check_upcall("next event");
	msleep(20);
	upcall.hold = 1;
	check("other priority", loop_request(ADD | ENABLE, WL_UPDATE_QOS, 6, 0, 0), 0);
	check_upcall("thread runs");
	check("flags", upcall.flags & ~0x220000, 0x4c4006);
	/* The thread deletes the request as it returns: this is the end of the workloop */
	upcall.changes[0] = (struct qos_event) {
		P(&state), WORKLOOP, ADD | DELETE | ENABLE, 0, P(&state), WL_REQUEST,
	};
	upcall.nr_changes = 1;
	upcall.hold = 0;
	check_no_upcall("no other event");
	check("workloop is gone", loop_call(0, 0, MUST_EXIST), -2);

	/* A thread that owns the queue comes first */
	state = port & ~3;
	check("owner", loop_request(ADD | ENABLE, WL_FIND_OWNER, 4, 0, 0), 0);
	check_no_upcall("this thread is first");
	check("end of ownership", loop_request(ENABLE, WL_END_OWNER, 4, 0, 0), 0);
	check_upcall("thread runs");
	msleep(20);
	check("delete", loop_request(DELETE, 0, 4, 0, 0), 0);
	state = 0x12340;
	check("owner is no thread", loop_request(ADD | ENABLE, WL_FIND_OWNER, 4, 0, 0), 105);
	check("workloop is gone", loop_call(0, 0, MUST_EXIST), -2);

	/* Threads that wait for their turn */
	m11_start(1, 4);
	check("waits", m11.done, 0);
	port = m11.ports[0] & ~3;
	state = port;
	check("its turn", loop_sync(port, ADD | DISABLE, WL_WAKE | WL_FIND_OWNER), 0);
	check("awake", wait_for(&m11.done, 1), 1);
	check("no event", m11.results[0], 0);
	check("delete", loop_sync(port, DELETE | ENABLE, WL_WAKE | WL_END_OWNER), 0);
	check("workloop is gone", loop_call(0, 0, MUST_EXIST), -2);
	m11_start(1, 4);
	port = m11.ports[0] & ~3;
	check("another one waits", loop_sync(port, ADD | DISABLE, WL_WAIT), 18);
	check("delete", loop_sync(port, DELETE | ENABLE, WL_WAKE), 0);
	check("awake", wait_for(&m11.done, 1), 1);
	check("no event", m11.results[0], 0);
	/* A signal ends the wait, and the thread can wait again */
	set_handler(30, handler, 0, 0);
	m11_start(1, 4);
	OK("pthread_kill", 0, 328, CARG(m11.ports[0]), 30L);
	check("awake", wait_for(&m11.done, 1), 1);
	check("interrupted", m11.results[0], 1004);
	port = m11.ports[0] & ~3;
	check("delete", loop_sync(port, DELETE | ENABLE, WL_WAKE), 0);
	/* Too early */
	port = trap(MACH(27), 0L) & ~3;
	check("its turn", loop_sync(port, ADD | DISABLE, WL_WAKE), 0);
	check("no need to wait", loop_sync(port, ADD | DISABLE, WL_WAIT), 0);
	check("delete", loop_sync(port, DELETE | ENABLE, WL_WAKE | WL_END_OWNER), 0);
	check("nothing to delete", loop_sync(port, DELETE | ENABLE, WL_WAKE), 2);
	/* A timer of the workloop */
	ev = (struct qos_event) { 5, TIMER, ADD | ONESHOT, PRIORITY(5), 21, 0, 0, 20 };
	check("timer", loop_call(&ev, 1, 0), 0);
	check_upcall("timer event");
	check("event", upcall.event.udata, 21);
	check("flags", upcall.flags & ~0x220000, 0x4c4005);
	check_no_upcall("only one");
	check("workloop is gone", loop_call(0, 0, MUST_EXIST), -2);

	/* Many requests, while threads come and go */
	upcall.changes[0] = (struct qos_event) {
		P(&state), WORKLOOP, ADD | DELETE | ENABLE, 0, P(&state), WL_REQUEST,
	};
	for (int i = 0; i < 2000; i++) {
		if (i % 3 == 0)
			upcall.nr_changes = 1;
		loop_request(ADD | ENABLE, 0, 1 + i % 6, 0, 0);
		if (i % 7 == 0)
			loop_request(ADD | DELETE | ENABLE, 0, 4, 0, 0);
		pool_change((struct qos_event) { 1, USER, ADD | ONESHOT, PRIORITY(1 + i % 5), 1, TRIGGER });
	}
	msleep(100);
	upcall.nr_changes = 0;
	upcall_calls = upcall.calls;
	loop_request(ADD | DELETE | ENABLE, 0, 4, 0, 0);
	check("workloop is gone", loop_call(0, 0, MUST_EXIST), -2);

	/* Left for the end of the process */
	check("request", loop_request(ADD | ENABLE, 0, 4, 0, 0), 0);
	check_upcall("thread runs");
}

/*
 * The shared region: a small file in the format of the shared cache of dyld, with
 * code, two parts with pointers, and what tells where they are.
 */

#define REGION		0x180000000UL
#define MAX_SLIDE	0x10000000UL
#define NO_POINTER	0xffff

struct cache_map {
	u64 address, size, offset, info_size, info;
	int max_prot, prot;
};

struct cache_info {
	u32 version, page_size, count, pad;
	u64 base;
	u16 first[8];
};

static const char *cache_path;

static struct cache {
	char text[0x8000];
	u64 data[0x1000];		/* 8 pages of 4 KB, 2 of 16 KB */
	u64 auth[0x800];
	char link[0x100];
	struct cache_info info[2];
	char rest[0x4000 - 0x100 - 2 * sizeof(struct cache_info)];
} cache __attribute__((aligned(16)));

#define CACHE_AT(field)	(REGION + __builtin_offsetof(struct cache, field))
#define PLAIN(value, next)	((value) | (u64)(next) << 51)
#define SIGNED(value, next)	((value) | 0x5a5aUL << 32 | (u64)(next) << 51 | 1UL << 63)

static const struct cache_map cache_maps[4] = {
	{ CACHE_AT(text), 0x8000, 0, 0, 0, 5, 5 },
	{ CACHE_AT(data), 0x8000, 0x8000, sizeof(struct cache_info), CACHE_AT(info[0]),
	  0x63, 0x63 },
	/* Without NOAUTH, and read only from the start */
	{ CACHE_AT(auth), 0x4000, 0x10000, sizeof(struct cache_info), CACHE_AT(info[1]),
	  0x23, 0x21 },
	{ CACHE_AT(link), 0x4000, 0x14000, 0, 0, 1, 1 },
};

static void make_cache(void)
{
	*(u64 *)cache.text = 0x3176646c7964;	/* "dyldv1" */
	/* The first page has a chain with a tag in the top byte, the last one is broken */
	cache.data[1] = 5;
	cache.data[2] = PLAIN(REGION + 0x40, 3);
	cache.data[5] = PLAIN(REGION + 0x50 + (0x80UL << 43), 506);
	cache.data[511] = PLAIN(REGION + 0x60, 0);
	cache.data[512] = PLAIN(1, 1);
	cache.data[1024] = PLAIN(REGION, 0);
	cache.data[7 * 512 + 511] = PLAIN(REGION, 1);
	cache.info[0] = (struct cache_info){
		3, 4096, 8, 0, REGION, { 16, NO_POINTER, 0, NO_POINTER, NO_POINTER, NO_POINTER,
				     NO_POINTER, 511 * 8 },
	};
	cache.auth[0] = SIGNED(0x1234, 1);
	cache.auth[1] = PLAIN(REGION + 0x70, 0);
	cache.info[1] = (struct cache_info){
		3, 4096, 4, 0, REGION, { 0, NO_POINTER, NO_POINTER, NO_POINTER },
	};
}

static u64 region_start(void)
{
	u64 start = 0;

	SYS(294, P(&start));
	return trap_cf ? 0 : start;
}

/* The error, or 0 */
static long map_cache_as(const struct cache_map *maps, u32 max_slide, long files)
{
	struct { int fd; u32 nr, slide; } file;
	long ret;

	file.fd = SYS(5, P(cache_path), 0L, 0L);
	check("open", trap_cf, 0);
	file.nr = 4;
	file.slide = max_slide;
	ret = SYS(536, files, P(&file), 4L, P(maps));
	if (!trap_cf)
		ret = 0;
	SYS(6, CARG(file.fd));
	return ret;
}

static long map_cache(u32 max_slide)
{
	return map_cache_as(cache_maps, max_slide, 1);
}

static void check_cache(u64 start)
{
	const struct cache *c = (const void *)start;
	u64 slide = start - REGION;

	check("code", *(u64 *)c->text, *(u64 *)cache.text);
	check("not a pointer", c->data[1], 5);
	check("pointer", c->data[2], start + 0x40);
	check("pointer with a tag", c->data[5], (0x80UL << 56) + start + 0x50);
	check("last pointer", c->data[511], start + 0x60);
	check("page without pointers", c->data[512], cache.data[512]);
	check("third page", c->data[1024], REGION + slide);
	check("signed pointer", c->auth[0], start + 0x1234);
	check("next one", c->auth[1], start + 0x70);
	check("the rest", *(u32 *)c->info, 3);
}

static void test_region_errors(void)
{
	struct cache_map maps[4];
	u64 start;

	OK("no files", 0, 536, 0L, 0L, 4L, 0L);
	OK("no mappings", 0, 536, 1L, 0L, 0L, 0L);
	FAIL("bad address", 14, 536, 1L, 8L, 4L, 8L);
	check("too many files", map_cache_as(cache_maps, 0, 33), 5);

	__builtin_memcpy(maps, cache_maps, sizeof(maps));
	maps[3].address = 0x100000000;
	check("before the region", map_cache_as(maps, 0, 1), 14);
	maps[3].address = REGION + 0x100000000;
	check("after the region", map_cache_as(maps, 0, 1), 14);
	maps[3].address = CACHE_AT(link) + 0x1000;
	maps[1].info += 0x1000;
	maps[2].info += 0x1000;
	check("not aligned", map_cache_as(maps, 0, 1), 22);
	__builtin_memcpy(maps, cache_maps, sizeof(maps));
	maps[1].info = REGION + 0x40000;
	check("no slide info", map_cache_as(maps, 0, 1), 14);
	maps[1].info = CACHE_AT(text);
	check("not slide info", map_cache_as(maps, 0, 1), 22);
	maps[1].info = CACHE_AT(info[0]);
	maps[1].info_size -= 2;
	check("short slide info", map_cache_as(maps, 0, 1), 22);
	maps[1].info_size = 1UL << 40;
	check("huge slide info", map_cache_as(maps, 0, 1), 22);
	/* Nothing stays from the ones that failed */
	FAIL("nothing is mapped", 12, 294, P(&start));
	check("map it again", map_cache(0), 0);
	check("no slide", region_start(), REGION);
}

/* Processes that come and go, while the last user of the pages may be another one */
static void test_region_races(void)
{
	int pids[4];

	for (int i = 0; i < 4; i++) {
		pids[i] = do_fork();
		if (pids[i])
			continue;
		for (int n = 0; n < 50; n++) {
			u64 start = map_cache(MAX_SLIDE) ? 0 : region_start();

			if (!start || ((struct cache *)start)->data[2] != start + 0x40)
				do_exit(1);
			for (int j = 0; j < 4; j++)
				SYS(73, start - REGION + cache_maps[j].address, cache_maps[j].size);
			if (region_start())
				do_exit(2);
		}
		do_exit(0);
	}
	for (int i = 0; i < 4; i++)
		check("map and unmap", wait_child(pids[i]), 0);
}

static void test_region(const char *path)
{
	struct { u64 start, blob, size; } sigs = { 0, 0x14000, 0x100 };
	volatile u64 *shared;
	u64 start = 0, *data;
	int pid, other;
	long fd;

	cache_path = path;
	make_cache();
	fd = SYS(5, P(cache_path), 0x602L, 0600L);
	OK("write", sizeof(cache), 4, fd, P(&cache), (long)sizeof(cache));
	OK("F_ADDFILESIGS_RETURN", 0, 92, fd, 97L, P(&sigs));
	check("what is signed", sigs.start, 0x14000);
	OK("F_CHECK_LV", 0, 92, fd, 98L, P(&sigs));
	FAIL("bad descriptor", 9, 92, 99L, 98L, P(&sigs));
	OK("close", 0, 6, fd);
	shared = (u64 *)SYS(197, 0L, 0x4000L, 3L, 0x1001L, -1L, 0L);
	check("mmap", trap_cf, 0);

	FAIL("shared_region_check_np", 12, 294, P(&start));
	pid = do_fork();
	if (!pid) {
		int before = failures;

		test_region_errors();
		do_exit(failures != before);
	}
	check("errors", wait_child(pid), 0);

	/* Another process has it, which does not use it yet */
	other = do_fork();
	if (!other) {
		int before = failures;

		shared[0] = map_cache(MAX_SLIDE) ? 1 : region_start();
		while (!shared[1])
			msleep(1);
		check_cache(region_start());
		do_exit(failures != before);
	}
	while (!shared[0])
		msleep(1);

	pid = do_fork();
	if (!pid) {
		int before = failures;

		check("shared_region_map_and_slide_2_np", map_cache(MAX_SLIDE), 0);
		start = region_start();
		check("same slide", start, shared[0]);
		check("slide", start >= REGION && start < REGION + MAX_SLIDE, 1);
		check("aligned", start & 0x3fff, 0);
		check_cache(start);
		check("only once", map_cache(MAX_SLIDE), 12);
		check("still there", region_start(), start);
		data = ((struct cache *)start)->data;
		data[2] = 7;
		/* As dyld does for the constant data */
		OK("mprotect", 0, 74, start + 0x10000, 0x4000L, 3L);
		data[0x1000] = 8;
		OK("mprotect", 0, 74, start + 0x10000, 0x4000L, 1L);

		pid = do_fork();
		if (!pid) {
			check("after fork", region_start(), start);
			check("own data", data[2], 7);
			data[2] = 9;
			/* The chain goes out of the page */
			check("broken page", data[6 * 512], 0);
			do_exit(0);
		}
		check("ended by SIGBUS", wait_child(pid) & 0x7f, 10);
		check("data of the parent", data[2] + data[0x1000], 15);
		do_exit(failures != before);
	}
	check("shared region", wait_child(pid), 0);

	/* One without a slide does not get the same pages */
	pid = do_fork();
	if (!pid) {
		int before = failures;

		check("map without a slide", map_cache(0), 0);
		check("start", region_start(), REGION);
		check_cache(REGION);
		do_exit(failures != before);
	}
	check("no slide", wait_child(pid), 0);

	shared[1] = 1;
	check("other process", wait_child(other), 0);
	test_region_races();
	FAIL("not for this process", 12, 294, P(&start));
	OK("munmap", 0, 73, P(shared), 0x4000L);
	OK("unlink", 0, 10, P(cache_path));
}

/*
 * The two files of macOS 14, and a page of the memory of the process. The first file
 * does not end with a page.
 */
#define REGION2		(REGION + 0x20000)
#define DYNAMIC		(REGION + 0x40000)
#define PLAIN5(at, tag, next)	((u64)(at) | (u64)(tag) << 34 | (u64)(next) << 52)
#define SIGNED5(at, next)	(PLAIN5(at, 0, next) | 0x5a5aUL << 34 | 5UL << 49 | 1UL << 63)

static struct cache_part {
	char text[0x4000];
	u64 data[0x1000];		/* 2 pages, or 1 and nothing */
	struct cache_info info;
	char rest[0x100];
} part __attribute__((aligned(16)));

#define PART_AT(field)	__builtin_offsetof(struct cache_part, field)

static const struct cache_map part_maps[7] = {
	{ REGION, 0x4000, 0, 0, 0, 5, 5 },
	{ REGION + 0x4000, 0x8000, 0x4000, sizeof(struct cache_info), REGION + PART_AT(info),
	  0x263, 0x61 },
	{ REGION + 0xc000, 0x4000, 0xc000, 0, 0, 1, 1 },
	{ REGION2, 0x4000, 0, 0, 0, 5, 5 },
	{ REGION2 + 0x4000, 0x4000, 0x4000, sizeof(struct cache_info), REGION2 + PART_AT(info),
	  0x23, 0x23 },
	{ REGION2 + 0xc000, 0x4000, 0xc000, 0, 0, 1, 1 },
	{ DYNAMIC, 0x4000, 0, 0, 0, 1, 1 },
};

static void make_part(const char *path, u64 mark)
{
	long fd = SYS(5, P(path), 0x602L, 0600L);

	*(u64 *)part.text = mark;
	part.data[1] = PLAIN5(mark, 0x80, 2047 - 1);
	part.data[2047] = PLAIN5(0x3fffffff0, 0, 0);
	part.data[2048] = SIGNED5(0xfb320000, 1);
	part.data[2049] = PLAIN5(mark, 0, 0);
	part.info = (struct cache_info){ 5, 0x4000, 2, 0, REGION, { 8, 0, NO_POINTER } };
	OK("write", sizeof(part), 4, fd, P(&part), (long)sizeof(part));
	OK("close", 0, 6, fd);
}

static long map_parts(const char *path, const char *path2, const struct cache_map *maps,
		      long nr)
{
	struct { int fd; u32 nr, slide; } files[4] = {
		{ SYS(5, P(path), 0L, 0L), 3, 0x20000000 },
		{ -1, 0, 0 },
		{ SYS(5, P(path2), 0L, 0L), 3, 0 },
		{ -1, nr - 6, 0 },
	};
	long ret = SYS(536, 4L, P(files), nr, P(maps));

	if (!trap_cf)
		ret = 0;
	SYS(6, CARG(files[0].fd));
	SYS(6, CARG(files[2].fd));
	return ret;
}

static void check_part(u64 start, u64 at, u64 mark, int pages)
{
	const struct cache_part *p = (const void *)at;

	check("code", *(u64 *)p->text, mark);
	check("pointer with a tag", p->data[1], (0x80UL << 56) + start + mark);
	check("last pointer", p->data[2047], start + 0x3fffffff0);
	check("not a pointer", p->data[2], 0);
	if (pages == 1)
		return;
	check("signed pointer", p->data[2048], start + 0xfb320000);
	check("next one", p->data[2049], start + mark);
}

static void test_region14_errors(const char *path, const char *path2, u64 *page)
{
	struct cache_map maps[8];
	u64 start;

	__builtin_memcpy(maps, part_maps, sizeof(part_maps));
	maps[6].offset = 8;
	check("no memory there", map_parts(path, path2, maps, 7), 14);
	maps[6].offset = P(page);
	maps[6].size = 0x100;
	check("part of a page", map_parts(path, path2, maps, 7), 22);
	maps[6].size = 0x4000;
	maps[7] = maps[6];
	maps[7].address += 0x4000;
	check("two of them", map_parts(path, path2, maps, 8), 22);
	maps[4].size = 0x10000;
	check("after the end", map_parts(path, path2, maps, 7), 22);
	maps[4].size = 0x4000;
	/* Each file has its own information */
	maps[4].info = part_maps[1].info;
	check("information of the other", map_parts(path, path2, maps, 7), 14);
	FAIL("nothing is mapped", 12, 294, P(&start));
}

static void test_region14(const char *path, const char *path2)
{
	static u64 page[0x800] __attribute__((aligned(16)));
	struct cache_map maps[7];
	volatile u64 *shared;
	int pid, other;
	u64 start = 0;

	make_part(path, 0x1111);
	make_part(path2, 0x2222);
	page[0] = 0x6174;
	page[0x7ff] = 9;
	__builtin_memcpy(maps, part_maps, sizeof(maps));
	maps[6].offset = P(page);
	shared = (u64 *)SYS(197, 0L, 0x4000L, 3L, 0x1001L, -1L, 0L);

	other = do_fork();
	if (!other) {
		shared[0] = map_parts(path, path2, maps, 7) ? 1 : region_start();
		while (!shared[1])
			msleep(1);
		do_exit(0);
	}
	while (!shared[0])
		msleep(1);
	pid = do_fork();
	if (!pid) {
		int before = failures;

		test_region14_errors(path, path2, page);
		page[1] = 8;
		check("two files and a page", map_parts(path, path2, maps, 7), 0);
		start = region_start();
		check("same slide", start, shared[0]);
		check("slide", start >= REGION && start < REGION + 0x20000000, 1);
		check_part(start, start, 0x1111, 2);
		check_part(start, start + 0x20000, 0x2222, 1);
		check("page", *(u64 *)(start + 0x40000), 0x6174);
		check("own page", *(u64 *)(start + 0x40008), 8);
		check("its end", *(u64 *)(start + 0x43ff8), 9);
		*(u64 *)(start + 0x24000) = 7;
		check("own data", *(u64 *)(start + 0x24000), 7);
		check("only once", map_parts(path, path2, maps, 7), 12);
		/* As dyld does when it changes the constant data */
		OK("mprotect", 0, 74, start + 0x4000, 0x4000L, 3L);
		*(u64 *)(start + 0x4000) = 7;

		OK("no more linking by the kernel", 0, 294, -1L);
		check("still there", region_start(), start);
		OK("remove it", 0, 294, 0L);
		check("no region", region_start(), 0);
		FAIL("not mapped", 12, 65, start, 0x4000L, 1L);
		check("again", map_parts(path, path2, maps, 7), 0);
		check("same slide", region_start(), start);
		do_exit(failures != before);
	}
	check("region of macOS 14", wait_child(pid), 0);
	shared[1] = 1;
	check("other process", wait_child(other), 0);
	OK("munmap", 0, 73, P(shared), 0x4000L);
	OK("unlink", 0, 10, P(path));
	OK("unlink", 0, 10, P(path2));
}

/* No event ever comes, but the services that want them start */
static void test_fsevents(void)
{
	static u8 wanted[11];
	struct {
		u64 events;
		int count, depth;
		u64 fd;
	} clone = { (unsigned long)wanted, sizeof(wanted), 4096, 0 };
	int fd, stream = -1;
	char c;

	clone.fd = (unsigned long)&stream;
	fd = SYS(5, P("/dev/fsevents"), 0L);
	check("open /dev/fsevents", trap_cf, 0);
	OK("FSEVENTS_CLONE", 0, 54, CARG(fd), 0x80187301L, P(&clone));
	check("stream of events", stream > fd, 1);
	OK("FSEVENTS_WANT_COMPACT_EVENTS", 0, 54, CARG(stream), 0x20007365L, 0L);
	OK("FSEVENTS_WANT_EXTENDED_INFO", 0, 54, CARG(stream), 0x20007366L, 0L);
	OK("FSEVENTS_DEVICE_FILTER", 0, 54, CARG(stream), 0x800c7364L, P(&clone));
	OK("do not wait", 0, 92, CARG(stream), 4L, 4L);
	FAIL("no event", 35, 3, CARG(stream), P(&c), 1L);
	clone.count = 0;
	FAIL("FSEVENTS_CLONE, no list", 22, 54, CARG(fd), 0x80187301L, P(&clone));
	SYS(6, CARG(stream));
	SYS(6, CARG(fd));
}

static void test_macos11(void)
{
	int pid;

	section("calls of macOS 11");
	test_fsevents();
	test_at_calls();
	test_bulk();
	test_guards();
	test_macos11_calls();
	test_startup();
	test_kevent_qos();
	section("shared region");
	test_region("/tmp/cache");
	test_region("/ram/cache");
	test_region14("/tmp/cache", "/tmp/cache.01");
	test_region14("/ram/cache", "/ram/cache.01");
	test_no_signal();
	section("threads of macOS 11");
	test_mutex_passes();
	test_ulock_shared();
	/* This process has registered in the other way */
	pid = do_fork();
	if (!pid) {
		int before = failures, count = checks;

		test_macos11_threads();
		test_ulock();
		test_macos11_workq();
		test_pool_events();
		test_workloops();
		do_exit(failures != before ? 1 : checks - count > 100 ? 2 : 3);
	}
	check("threads", wait_child(pid), 2 << 8);
}
