// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin sysctl(): what libSystem and dyld ask for, and the usual queries about
 * the machine. Most names cannot be changed.
 */
#include <linux/array_size.h>
#include <linux/binfmts.h>
#include <linux/cache.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/dmi.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/mm.h>
#include <linux/sizes.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/topology.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>

#include <asm/cpufeature.h>
#include <asm/darwin.h>
#include <crypto/sha2.h>

#include <generated/utsrelease.h>

#include "internal.h"

#define OS_TYPE		"Darwin"
#define OS_REVISION	199506
#define OS_POSIX	200112

/*
 * What the process believes to run on. On x86, the binaries that are targeted
 * come from Mac OS X 10.4 to 10.6: announce the last update of 10.6. On ARM64,
 * there is nothing before macOS 11: announce its last update, or macOS 14.
 */
#if defined(CONFIG_DARWIN_MACOS14)
#define OS_RELEASE	"23.6.0"
#define OS_VERSION	"14.6.1"
#define OS_BUILD	"23G93"
#elif defined(CONFIG_DARWIN_MACOS11)
#define OS_RELEASE	"20.6.0"
#define OS_VERSION	"11.7.10"
#define OS_BUILD	"20G1427"
#endif

#ifdef CONFIG_DARWIN_MACOS11
#define CPU_TYPE	0x0100000c	/* CPU_TYPE_ARM64 */
#define CPU_SUBTYPE	0		/* CPU_SUBTYPE_ARM64_ALL */
#define MACHINE64	"arm64"
#else
#define OS_RELEASE	"10.8.0"
#define OS_VERSION	"10.6.8"
#define OS_BUILD	"10K549"
#define CPU_TYPE	7		/* CPU_TYPE_X86 */
#define CPU_SUBTYPE	4		/* CPU_SUBTYPE_X86_ARCH1 */
#define MACHINE64	"x86_64"
#endif

/* First number of a name */
#define D_CTL_SYSCTL	0
#define D_CTL_KERN	1
#define D_CTL_VM		2
#define D_CTL_VFS	3
#define D_CTL_NET	4
#define D_CTL_HW		6

#define SYSCTL_NAME2OID	3

#define ID(top, nr)	((top) << 16 | (nr))
#define KERN(nr)	ID(D_CTL_KERN, nr)
#define VM(nr)		ID(D_CTL_VM, nr)
#define VFS(nr)		ID(D_CTL_VFS, nr)
#define HW(nr)		ID(D_CTL_HW, nr)
/*
 * For names whose number is not part of the ABI: user space has to get it from
 * the name first.
 */
#define AUTO(nr)	(1000 + (nr))

enum {
	D_KERN_OSTYPE		= KERN(1),
	D_KERN_OSRELEASE	= KERN(2),
	D_KERN_OSREV		= KERN(3),
	D_KERN_VERSION		= KERN(4),
	D_KERN_MAXPROC		= KERN(6),
	D_KERN_MAXFILES		= KERN(7),
	D_KERN_ARGMAX		= KERN(8),
	D_KERN_HOSTNAME		= KERN(10),
	D_KERN_HOSTID		= KERN(11),
	D_KERN_CLOCKRATE	= KERN(12),
	D_KERN_POSIX1		= KERN(17),
	D_KERN_NGROUPS		= KERN(18),
	D_KERN_JOB_CONTROL	= KERN(19),
	D_KERN_SAVED_IDS	= KERN(20),
	D_KERN_BOOTTIME		= KERN(21),
	D_KERN_DOMAINNAME	= KERN(22),
	D_KERN_MAXFILESPERPROC	= KERN(29),
	D_KERN_MAXPROCPERUID	= KERN(30),
	D_KERN_USRSTACK32	= KERN(35),
	D_KERN_NETBOOT		= KERN(40),
	D_KERN_CLASSIC		= KERN(44),
	D_KERN_USRSTACK64	= KERN(59),
	D_KERN_PROCNAME		= KERN(62),
	D_KERN_OSVERSION	= KERN(65),
	D_KERN_SAFEBOOT		= KERN(66),
	D_KERN_THREADNAME	= KERN(71),
	D_KERN_BOOTARGS		= KERN(AUTO(0)),
	D_KERN_WQ_THREADS	= KERN(AUTO(1)),
	D_KERN_WQ_ACTIVE	= KERN(AUTO(2)),
	D_KERN_OSPRODUCTVERSION	= KERN(AUTO(3)),
	D_KERN_OSVARIANT	= KERN(AUTO(4)),
	D_KERN_SECURE_KERNEL	= KERN(AUTO(5)),
	D_KERN_SEMMNS		= KERN(AUTO(6)),

	D_VM_LOADAVG		= VM(2),

	D_VFS_NOREMOTEHANG	= VFS(AUTO(0)),

	D_HW_MACHINE		= HW(1),
	D_HW_MODEL		= HW(2),
	D_HW_NCPU		= HW(3),
	D_HW_BYTEORDER		= HW(4),
	D_HW_PHYSMEM		= HW(5),
	D_HW_USERMEM		= HW(6),
	D_HW_PAGESIZE32		= HW(7),
	D_HW_FLOATINGPT		= HW(11),
	D_HW_VECTORUNIT		= HW(13),
	D_HW_CACHELINE32	= HW(16),
	D_HW_MEMSIZE		= HW(24),
	D_HW_AVAILCPU		= HW(25),
	D_HW_CPUTYPE		= HW(AUTO(0)),
	D_HW_CPUSUBTYPE		= HW(AUTO(1)),
	D_HW_CPU64BIT		= HW(AUTO(2)),
	D_HW_PHYSICALCPU	= HW(AUTO(3)),
	D_HW_PHYSICALCPU_MAX	= HW(AUTO(4)),
	D_HW_LOGICALCPU		= HW(AUTO(5)),
	D_HW_LOGICALCPU_MAX	= HW(AUTO(6)),
	D_HW_PAGESIZE		= HW(AUTO(7)),
	D_HW_CACHELINESIZE	= HW(AUTO(8)),
	D_HW_TBFREQUENCY	= HW(AUTO(9)),
	D_HW_ARM64		= HW(AUTO(10)),
	D_HW_NEON		= HW(AUTO(11)),
	D_HW_CRC32		= HW(AUTO(12)),
	D_HW_ATOMICS		= HW(AUTO(13)),
	D_HW_MMX		= HW(AUTO(14)),
	D_HW_SSE		= HW(AUTO(15)),
	D_HW_SSE2		= HW(AUTO(16)),
	D_HW_SSE3		= HW(AUTO(17)),
	D_HW_SSSE3		= HW(AUTO(18)),
	D_HW_SSE4_1		= HW(AUTO(19)),
	D_HW_SSE4_2		= HW(AUTO(20)),
	D_HW_X86_64		= HW(AUTO(21)),
};

enum kind {
	KIND_INT,
	KIND_QUAD,
	KIND_STRING,
	KIND_STRUCT,
	KIND_HINT,	/* always 0, and setting it does nothing */
	KIND_COMM,	/* name of the thread, which can be changed */
};

/* Without a name: only reachable by number, or has the name of another one */
static const struct darwin_sysctl {
	const char *name;
	u32 id;
	enum kind kind;
} sysctls[] = {
	{ "kern.ostype",		D_KERN_OSTYPE,		KIND_STRING },
	{ "kern.osrelease",		D_KERN_OSRELEASE,	KIND_STRING },
	{ "kern.osrevision",		D_KERN_OSREV,		KIND_INT },
	{ "kern.version",		D_KERN_VERSION,		KIND_STRING },
	{ "kern.maxproc",		D_KERN_MAXPROC,		KIND_INT },
	{ "kern.maxfiles",		D_KERN_MAXFILES,	KIND_INT },
	{ "kern.argmax",		D_KERN_ARGMAX,		KIND_INT },
	{ "kern.hostname",		D_KERN_HOSTNAME,	KIND_STRING },
	{ "kern.hostid",		D_KERN_HOSTID,		KIND_INT },
	{ "kern.clockrate",		D_KERN_CLOCKRATE,	KIND_STRUCT },
	{ "kern.posix1version",		D_KERN_POSIX1,		KIND_INT },
	{ "kern.ngroups",		D_KERN_NGROUPS,		KIND_INT },
	{ "kern.job_control",		D_KERN_JOB_CONTROL,	KIND_INT },
	{ "kern.saved_ids",		D_KERN_SAVED_IDS,	KIND_INT },
	{ "kern.boottime",		D_KERN_BOOTTIME,	KIND_STRUCT },
	{ "kern.nisdomainname",		D_KERN_DOMAINNAME,	KIND_STRING },
	{ "kern.maxfilesperproc",	D_KERN_MAXFILESPERPROC,	KIND_INT },
	{ "kern.maxprocperuid",		D_KERN_MAXPROCPERUID,	KIND_INT },
	{ "kern.usrstack",		D_KERN_USRSTACK32,	KIND_INT },
	{ "kern.netboot",		D_KERN_NETBOOT,		KIND_INT },
	{ NULL,				D_KERN_CLASSIC,		KIND_INT },
	{ "kern.usrstack64",		D_KERN_USRSTACK64,	KIND_QUAD },
	{ "kern.procname",		D_KERN_PROCNAME,	KIND_COMM },
	{ "kern.osversion",		D_KERN_OSVERSION,	KIND_STRING },
	{ "kern.safeboot",		D_KERN_SAFEBOOT,	KIND_INT },
	{ "kern.threadname",		D_KERN_THREADNAME,	KIND_COMM },
	{ "kern.bootargs",		D_KERN_BOOTARGS,	KIND_STRING },
	{ "kern.wq_max_threads",	D_KERN_WQ_THREADS,	KIND_INT },
	{ "kern.wq_max_constrained_threads", D_KERN_WQ_ACTIVE,	KIND_INT },
#ifdef CONFIG_DARWIN_MACOS11
	{ "kern.osproductversion",	D_KERN_OSPRODUCTVERSION, KIND_STRING },
	{ "kern.osvariant_status",	D_KERN_OSVARIANT,	KIND_QUAD },
	{ "kern.secure_kernel",		D_KERN_SECURE_KERNEL,	KIND_INT },
	{ "kern.sysv.semmns",		D_KERN_SEMMNS,		KIND_INT },
	{ "hw.tbfrequency",		D_HW_TBFREQUENCY,	KIND_QUAD },
	{ "hw.optional.arm64",		D_HW_ARM64,		KIND_INT },
	{ "hw.optional.neon",		D_HW_NEON,		KIND_INT },
	{ "hw.optional.armv8_crc32",	D_HW_CRC32,		KIND_INT },
	{ "hw.optional.armv8_1_atomics", D_HW_ATOMICS,		KIND_INT },
#endif
#ifdef CONFIG_X86
	{ "hw.optional.mmx",		D_HW_MMX,		KIND_INT },
	{ "hw.optional.sse",		D_HW_SSE,		KIND_INT },
	{ "hw.optional.sse2",		D_HW_SSE2,		KIND_INT },
	{ "hw.optional.sse3",		D_HW_SSE3,		KIND_INT },
	{ "hw.optional.supplementalsse3", D_HW_SSSE3,		KIND_INT },
	{ "hw.optional.sse4_1",		D_HW_SSE4_1,		KIND_INT },
	{ "hw.optional.sse4_2",		D_HW_SSE4_2,		KIND_INT },
	{ "hw.optional.x86_64",		D_HW_X86_64,		KIND_INT },
#endif
	{ "vfs.generic.noremotehang",	D_VFS_NOREMOTEHANG,	KIND_HINT },
	{ "vm.loadavg",			D_VM_LOADAVG,		KIND_STRUCT },
	{ "hw.machine",			D_HW_MACHINE,		KIND_STRING },
	{ "hw.model",			D_HW_MODEL,		KIND_STRING },
	{ "hw.ncpu",			D_HW_NCPU,		KIND_INT },
	{ "hw.byteorder",		D_HW_BYTEORDER,		KIND_INT },
	{ "hw.physmem",			D_HW_PHYSMEM,		KIND_INT },
	{ "hw.usermem",			D_HW_USERMEM,		KIND_INT },
	{ NULL,				D_HW_PAGESIZE32,	KIND_INT },
	{ "hw.optional.floatingpoint",	D_HW_FLOATINGPT,	KIND_INT },
	{ "hw.vectorunit",		D_HW_VECTORUNIT,	KIND_INT },
	{ NULL,				D_HW_CACHELINE32,	KIND_INT },
	{ "hw.memsize",			D_HW_MEMSIZE,		KIND_QUAD },
	{ "hw.activecpu",		D_HW_AVAILCPU,		KIND_INT },
	{ "hw.cputype",			D_HW_CPUTYPE,		KIND_INT },
	{ "hw.cpusubtype",		D_HW_CPUSUBTYPE,	KIND_INT },
	{ "hw.cpu64bit_capable",	D_HW_CPU64BIT,		KIND_INT },
	{ "hw.physicalcpu",		D_HW_PHYSICALCPU,	KIND_INT },
	{ "hw.physicalcpu_max",		D_HW_PHYSICALCPU_MAX,	KIND_INT },
	{ "hw.logicalcpu",		D_HW_LOGICALCPU,	KIND_INT },
	{ "hw.logicalcpu_max",		D_HW_LOGICALCPU_MAX,	KIND_INT },
	{ "hw.pagesize",		D_HW_PAGESIZE,		KIND_QUAD },
	{ "hw.cachelinesize",		D_HW_CACHELINESIZE,	KIND_QUAD },
};

union sysctl_buf {
	char	string[256];
	s32	i;
	u64	q;
	s32	clockrate[5];	/* hz, tick, tickadj, stathz, profhz */
	struct darwin_timeval32 tv32;
	struct darwin_timeval64 tv64;
	struct {
		u32	ldavg[3];
		s32	fscale;
	} load32;
	struct {
		u32	ldavg[3];
		u32	pad;
		s64	fscale;
	} load64;
};

/* End of the stack. mm->start_stack is where it was when the program started. */
static unsigned long stack_end(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	unsigned long addr = mm->start_stack;

	mmap_read_lock(mm);
	vma = vma_lookup(mm, addr);
	if (vma)
		addr = vma->vm_end;
	mmap_read_unlock(mm);
	return addr;
}

static unsigned int nr_cores(void)
{
	unsigned int cpu, cores = 0;

	cpus_read_lock();
	for_each_online_cpu(cpu)
		cores += cpu == cpumask_first(topology_sibling_cpumask(cpu));
	cpus_read_unlock();
	return cores;
}

static u64 get_number(u32 id)
{
	u64 memory = (u64)totalram_pages() << PAGE_SHIFT;

	switch (id) {
	case D_KERN_OSREV:
		return OS_REVISION;
	case D_KERN_MAXPROC:
	case D_KERN_MAXPROCPERUID:
		return min_t(u64, rlimit(RLIMIT_NPROC), PID_MAX_DEFAULT);
	case D_KERN_MAXFILES:
		return min_t(u64, get_max_files(), S32_MAX);
	case D_KERN_MAXFILESPERPROC:
		return min_t(u64, rlimit_max(RLIMIT_NOFILE), S32_MAX);
	case D_KERN_ARGMAX:
		return SZ_256K;
	case D_KERN_POSIX1:
		return OS_POSIX;
	case D_KERN_NGROUPS:
		return 16;
	case D_KERN_WQ_THREADS:
		return DARWIN_WORKQ_MAX_THREADS;
	case D_KERN_WQ_ACTIVE:
		return DARWIN_WORKQ_MAX_ACTIVE;
	case D_KERN_JOB_CONTROL:
	case D_KERN_SAVED_IDS:
	case D_HW_FLOATINGPT:
	case D_HW_VECTORUNIT:
		return 1;
	case D_KERN_USRSTACK32:
	case D_KERN_USRSTACK64:
		return stack_end();
	case D_HW_NCPU:
	case D_HW_AVAILCPU:
	case D_HW_LOGICALCPU:
		return num_online_cpus();
	case D_HW_LOGICALCPU_MAX:
		return num_present_cpus();
	case D_HW_PHYSICALCPU:
	case D_HW_PHYSICALCPU_MAX:
		return nr_cores();
	case D_HW_BYTEORDER:
		return 1234;
	case D_HW_PHYSMEM:
	case D_HW_USERMEM:
		/* These have 32 bits: XNU stops at 2 GB */
		return min_t(u64, memory, SZ_2G);
	case D_HW_MEMSIZE:
		return memory;
	case D_HW_PAGESIZE32:
	case D_HW_PAGESIZE:
		return PAGE_SIZE;
	case D_HW_CACHELINE32:
	case D_HW_CACHELINESIZE:
		return cache_line_size();
	case D_HW_CPUTYPE:
		return CPU_TYPE;
	case D_HW_CPUSUBTYPE:
		return CPU_SUBTYPE;
	case D_HW_CPU64BIT:
		return IS_ENABLED(CONFIG_64BIT);
#ifdef CONFIG_DARWIN_MACOS11
	case D_KERN_OSVARIANT:
		/* The library looks for itself, as launchd has not set it */
	case D_KERN_SECURE_KERNEL:
		return 0;
	case D_KERN_SEMMNS:
		/* System V semaphores. Python looks here for the other ones too. */
		return 87381;
	case D_HW_TBFREQUENCY:
		/* The unit of mach_absolute_time() is what the traps make it */
		return NSEC_PER_SEC;
	case D_HW_ARM64:
	case D_HW_NEON:
		return 1;
	case D_HW_CRC32:
		return cpu_have_named_feature(CRC32);
	case D_HW_ATOMICS:
		return cpu_have_named_feature(ATOMICS);
#endif
#ifdef CONFIG_X86
	/*
	 * Without sse3, the rate converter of CoreAudio in Mac OS X 10.7 never
	 * ends. Without x86_64, LaunchServices refuses 64-bit applications.
	 */
	case D_HW_MMX:
		return boot_cpu_has(X86_FEATURE_MMX);
	case D_HW_SSE:
		return boot_cpu_has(X86_FEATURE_XMM);
	case D_HW_SSE2:
		return boot_cpu_has(X86_FEATURE_XMM2);
	case D_HW_SSE3:
		return boot_cpu_has(X86_FEATURE_XMM3);
	case D_HW_SSSE3:
		return boot_cpu_has(X86_FEATURE_SSSE3);
	case D_HW_SSE4_1:
		return boot_cpu_has(X86_FEATURE_XMM4_1);
	case D_HW_SSE4_2:
		return boot_cpu_has(X86_FEATURE_XMM4_2);
	case D_HW_X86_64:
		return IS_ENABLED(CONFIG_X86_64);
#endif
	}
	/* Including the PowerPC emulation (D_KERN_CLASSIC), which is not in use */
	return 0;
}

static void get_string(u32 id, bool abi32, char *buf, size_t size)
{
	switch (id) {
	case D_KERN_OSTYPE:
		strscpy(buf, OS_TYPE, size);
		break;
	case D_KERN_OSRELEASE:
		strscpy(buf, OS_RELEASE, size);
		break;
	case D_KERN_VERSION:
		/* Read by people: do not hide what it is */
		snprintf(buf, size, "Darwin Kernel Version %s: on Linux %s",
			 OS_RELEASE, UTS_RELEASE);
		break;
	case D_KERN_OSVERSION:
		strscpy(buf, OS_BUILD, size);
		break;
	case D_KERN_OSPRODUCTVERSION:
		strscpy(buf, OS_VERSION, size);
		break;
	case D_KERN_HOSTNAME:
		down_read(&uts_sem);
		strscpy(buf, utsname()->nodename, size);
		up_read(&uts_sem);
		break;
	case D_KERN_DOMAINNAME:
		down_read(&uts_sem);
		strscpy(buf, utsname()->domainname, size);
		up_read(&uts_sem);
		break;
	case D_HW_MACHINE:
		strscpy(buf, abi32 ? "i386" : MACHINE64, size);
		break;
	case D_HW_MODEL:
		strscpy(buf, "Linux", size);
		break;
	}
}

static size_t get_struct(u32 id, bool abi32, union sysctl_buf *buf)
{
	unsigned long loads[3];
	struct timespec64 ts;

	switch (id) {
	case D_KERN_CLOCKRATE:
		buf->clockrate[0] = 100;
		buf->clockrate[1] = USEC_PER_SEC / 100;
		buf->clockrate[3] = 100;
		buf->clockrate[4] = 100;
		return sizeof(buf->clockrate);
	case D_KERN_BOOTTIME:
		getboottime64(&ts);
		if (abi32) {
			buf->tv32.tv_sec = ts.tv_sec;
			buf->tv32.tv_usec = ts.tv_nsec / NSEC_PER_USEC;
			return sizeof(buf->tv32);
		}
		buf->tv64.tv_sec = ts.tv_sec;
		buf->tv64.tv_usec = ts.tv_nsec / NSEC_PER_USEC;
		return sizeof(buf->tv64);
	case D_VM_LOADAVG:
		get_avenrun(loads, 0, 0);
		/* Both are fixed point numbers, with the scale next to them */
		for (int i = 0; i < 3; i++)
			buf->load32.ldavg[i] = loads[i];
		if (abi32) {
			buf->load32.fscale = FIXED_1;
			return sizeof(buf->load32);
		}
		buf->load64.fscale = FIXED_1;
		return sizeof(buf->load64);
	}
	return 0;
}

/* The caller has given a size and wants the real one */
int darwin_sysctl_result(struct darwin_call *call, const void *data, size_t size)
{
	void __user *uold = (void __user *)(unsigned long)call->args[2];
	void __user *ulen = (void __user *)(unsigned long)call->args[3];
	u64 len = 0;
	u32 len32;
	int ret = 0;

	if (ulen && call->abi32) {
		if (get_user(len32, (u32 __user *)ulen))
			return -EFAULT;
		len = len32;
	} else if (ulen) {
		if (copy_from_user(&len, ulen, sizeof(len)))
			return -EFAULT;
	}

	if (uold) {
		if (len < size) {
			size = len;
			ret = -ENOMEM;
		}
		if (copy_to_user(uold, data, size))
			return -EFAULT;
	}

	if (ulen && call->abi32) {
		if (put_user((u32)size, (u32 __user *)ulen))
			return -EFAULT;
	} else if (ulen) {
		len = size;
		if (copy_to_user(ulen, &len, sizeof(len)))
			return -EFAULT;
	}
	return ret;
}

/* The size of the result, when it can be one of two */
static bool wants_int(struct darwin_call *call)
{
	void __user *ulen = (void __user *)(unsigned long)call->args[3];
	u32 len;

	/* Little endian: the low half comes first, whatever the ABI */
	return call->args[2] && ulen && !get_user(len, (u32 __user *)ulen) &&
	       len == sizeof(s32);
}

static const struct darwin_sysctl *find_name(u64 uaddr, size_t len)
{
	char name[64];

	/* The size may or may not include the end of the string */
	if (len >= sizeof(name))
		return ERR_PTR(-ENOENT);
	if (copy_from_user(name, (const char __user *)(unsigned long)uaddr, len))
		return ERR_PTR(-EFAULT);
	name[len] = '\0';

	for (int i = 0; i < ARRAY_SIZE(sysctls); i++) {
		if (sysctls[i].name && !strcmp(sysctls[i].name, name))
			return &sysctls[i];
	}
	pr_debug_ratelimited("%s[%d]: Darwin sysctl %s is missing\n",
			     current->comm, task_pid_nr(current), name);
	return ERR_PTR(-ENOENT);
}

static int name_to_id(struct darwin_call *call)
{
	const struct darwin_sysctl *ctl = find_name(call->args[4], call->args[5]);
	u32 id[2];

	if (IS_ERR(ctl))
		return PTR_ERR(ctl);
	id[0] = ctl->id >> 16;
	id[1] = ctl->id & 0xffff;
	return darwin_sysctl_result(call, id, sizeof(id));
}

/*
 * gethostuuid(unsigned char uuid[16], const struct timespec *timeout)
 *
 * Programs name their settings of this machine after it, so it must not change.
 * Linux only shows the one of the firmware to root: give a hash of it. Without
 * one, the name of the machine is all there is. There is nothing to wait for.
 */
s64 darwin_gethostuuid(struct darwin_call *call)
{
	static const char prefix[] = "darwin gethostuuid";
	const char *id = dmi_get_system_info(DMI_PRODUCT_UUID);
	char data[sizeof(prefix) + __NEW_UTS_LEN + 1] = {};
	u8 hash[SHA256_DIGEST_SIZE];

	memcpy(data, prefix, sizeof(prefix));
	if (id && *id) {
		strscpy(data + sizeof(prefix), id, sizeof(data) - sizeof(prefix));
	} else {
		guard(rwsem_read)(&uts_sem);
		strscpy(data + sizeof(prefix), init_uts_ns.name.nodename,
			sizeof(data) - sizeof(prefix));
	}
	sha256(data, sizeof(data), hash);

	/* The form of a UUID made from a hash */
	hash[6] = (hash[6] & 0x0f) | 0x80;
	hash[8] = (hash[8] & 0x3f) | 0x80;
	return copy_to_user((void __user *)(unsigned long)call->args[0], hash, 16) ? -EFAULT : 0;
}

static int set_comm(struct darwin_call *call)
{
	const char __user *uname = (const char __user *)(unsigned long)call->args[4];
	size_t len = min_t(size_t, call->args[5], TASK_COMM_LEN - 1);
	char name[TASK_COMM_LEN] = {};

	if (copy_from_user(name, uname, len))
		return -EFAULT;
	set_task_comm(current, name);
	return 0;
}

static int set_hostname(struct darwin_call *call)
{
	const u64 args[DARWIN_MAX_ARGS] = { call->args[4], call->args[5] };

	return darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(sethostname) :
							       DARWIN_NR64(sethostname), args);
}

static s64 do_sysctl(struct darwin_call *call, const struct darwin_sysctl *ctl);

/* sysctl(int *name, int namelen, void *old, size_t *oldlen, void *new, size_t newlen) */
s64 darwin_sysctl(struct darwin_call *call)
{
	int __user *uname = (int __user *)(unsigned long)call->args[0];
	u32 namelen = call->args[1];
	const struct darwin_sysctl *ctl = NULL;
	int name[2];

	if (namelen < 2 || namelen > 12)
		return -EINVAL;
	if (copy_from_user(name, uname, sizeof(name)))
		return -EFAULT;

	if (name[0] == D_CTL_SYSCTL && name[1] == SYSCTL_NAME2OID)
		return name_to_id(call);
	if (name[0] == D_CTL_NET)
		return darwin_netif_sysctl(call);

	for (int i = 0; i < ARRAY_SIZE(sysctls); i++) {
		if (name[0] == sysctls[i].id >> 16 &&
		    name[1] == (sysctls[i].id & 0xffff))
			ctl = &sysctls[i];
	}
	if (!ctl) {
		pr_debug_ratelimited("%s[%d]: Darwin sysctl %d.%d is missing\n",
				     current->comm, task_pid_nr(current),
				     name[0], name[1]);
		return -ENOENT;
	}
	return do_sysctl(call, ctl);
}

/* The same, with the name and its size as the first arguments */
s64 darwin_sysctlbyname(struct darwin_call *call)
{
	const struct darwin_sysctl *ctl = find_name(call->args[0], call->args[1]);

	return IS_ERR(ctl) ? PTR_ERR(ctl) : do_sysctl(call, ctl);
}

static s64 do_sysctl(struct darwin_call *call, const struct darwin_sysctl *ctl)
{
	union sysctl_buf buf = {};
	size_t size;
	int ret;

	if (call->args[4] && ctl->kind != KIND_COMM && ctl->kind != KIND_HINT &&
	    ctl->id != D_KERN_HOSTNAME)
		return -EPERM;

	switch (ctl->kind) {
	case KIND_HINT:
	case KIND_INT:
		buf.i = get_number(ctl->id);
		size = sizeof(buf.i);
		break;
	case KIND_QUAD:
		buf.q = get_number(ctl->id);
		size = sizeof(buf.q);
		if (buf.q <= S32_MAX && wants_int(call))
			size = sizeof(s32);
		break;
	case KIND_STRING:
		get_string(ctl->id, call->abi32, buf.string, sizeof(buf.string));
		size = strlen(buf.string) + 1;
		break;
	case KIND_STRUCT:
		size = get_struct(ctl->id, call->abi32, &buf);
		break;
	case KIND_COMM:
		get_task_comm(buf.string, current);
		size = strlen(buf.string) + 1;
		break;
	}

	/* A caller that only sets the value gives no place for the old one */
	if (call->args[2] || call->args[3]) {
		ret = darwin_sysctl_result(call, &buf, size);
		if (ret)
			return ret;
	}
	if (!call->args[4] || ctl->kind == KIND_HINT)
		return 0;
	return ctl->kind == KIND_COMM ? set_comm(call) : set_hostname(call);
}
