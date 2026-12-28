// SPDX-License-Identifier: GPL-2.0
/*
 * Common page of Darwin processes.
 *
 * XNU maps it in every process, always at the same address. libSystem and dyld
 * read what the machine is like in it, and the size of a page above all. The
 * layout is version 3, that of macOS 11 and 14.
 *
 * In macOS 14, a second page has what even XNU cannot change after the start: the
 * sizes of a page, and whether the kernel is one for development. They are at the
 * same offsets, and the first page still has them, so this can be the same page.
 */
#include <linux/cpufeature.h>
#include <linux/cpumask.h>
#include <linux/err.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/suspend.h>
#include <linux/timekeeping.h>

#include <asm/cacheflush.h>
#include <asm/darwin.h>
#include <asm/hwcap.h>

#define COMMPAGE_VERSION	3

struct commpage {
	char	signature[16];
	u64	capabilities64;
	u8	reserved1[6];
	u16	version;
	u32	capabilities;		/* the low half of the other one */
	u8	page_shift32;
	u8	page_shift64;
	u16	cache_line_size;
	u8	reserved2[8];
	u32	memory_pressure;
	u8	active_cpus;
	u8	physical_cpus;
	u8	logical_cpus;
	u8	kernel_page_shift;
	u64	memory_size;
	u8	reserved3[64];
	u32	cpu_family;		/* 0 when it is not one of Apple */
	u32	development;
	u64	timebase_offset;
	/*
	 * Whether the counter of the processor can be read to know the time. Its
	 * unit is not the one of mach_timebase_info() here, so user space has to
	 * ask with a trap.
	 */
	u8	user_timebase;
	u8	continuous_hwclock;
	u8	dtrace_dof;
	u8	reserved4[5];
	u64	continuous_base;	/* from absolute time to continuous time */
	u64	boot_time_usec;
	/*
	 * Then what stays at 0: no approximate time, no tracing, one user, no
	 * time of day, for which gettimeofday() does its system call, and no
	 * flags for dyld.
	 */
};
static_assert(offsetof(struct commpage, version) == 0x1e);
static_assert(offsetof(struct commpage, page_shift64) == 0x25);
static_assert(offsetof(struct commpage, kernel_page_shift) == 0x37);
static_assert(offsetof(struct commpage, cpu_family) == 0x80);
static_assert(offsetof(struct commpage, user_timebase) == 0x90);
static_assert(offsetof(struct commpage, boot_time_usec) == 0xa0);

/* Capabilities, with the number of processors in the third byte */
#define HAS_NEON_FP16		BIT_ULL(3)
#define CACHE_32		BIT_ULL(4)
#define CACHE_64		BIT_ULL(5)
#define CACHE_128		BIT_ULL(6)
#define FAST_TLS		BIT_ULL(7)
#define HAS_NEON		BIT_ULL(8)
#define HAS_NEON_HPFP		BIT_ULL(9)
#define HAS_VFP			BIT_ULL(10)
#define HAS_EVENT		BIT_ULL(12)
#define HAS_FMA			BIT_ULL(13)
#define HAS_FHM			BIT_ULL(14)
#define UNIPROCESSOR		BIT_ULL(15)
#define NR_CPUS_SHIFT		16
#define HAS_CRYPTO		BIT_ULL(24)
#define HAS_ATOMICS		BIT_ULL(25)
#define HAS_CRC32		BIT_ULL(26)
#define HAS_SHA512		BIT_ULL(31)
#define HAS_SHA3		BIT_ULL(32)

extern const char darwin_commpage_text[], darwin_commpage_text_end[];

static struct commpage *commpage __ro_after_init;
static struct page *data_pages[2] __ro_after_init, *text_pages[2] __ro_after_init;

static const struct vm_special_mapping data_mapping = {
	.name	= "[commpage]",
	.pages	= data_pages,
};

static const struct vm_special_mapping ro_mapping = {
	.name	= "[commpage_ro]",
	.pages	= data_pages,
};

static const struct vm_special_mapping text_mapping = {
	.name	= "[commpage_text]",
	.pages	= text_pages,
};

static int map_page(unsigned long address, vm_flags_t flags,
		    const struct vm_special_mapping *mapping)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;

	vma = find_vma_intersection(mm, address, address + PAGE_SIZE);
	/* It may already be there, when another thread has done this */
	if (vma)
		return vma_is_special_mapping(vma, mapping) ? 0 : -EEXIST;
	vma = _install_special_mapping(mm, address, PAGE_SIZE, flags, mapping);
	return PTR_ERR_OR_ZERO(vma);
}

int darwin_map_commpage(void)
{
	struct mm_struct *mm = current->mm;
	int ret;

	if (!commpage)
		return -ENOMEM;
	if (mmap_write_lock_killable(mm))
		return -EINTR;

	ret = map_page(DARWIN_COMMPAGE, VM_READ | VM_MAYREAD, &data_mapping);
	if (!ret)
		ret = map_page(DARWIN_COMMPAGE_RO, VM_READ | VM_MAYREAD, &ro_mapping);
	if (!ret)
		ret = map_page(DARWIN_COMMPAGE_TEXT,
			       VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYEXEC, &text_mapping);

	mmap_write_unlock(mm);
	return ret;
}

/* Continuous time goes on while the system sleeps, and absolute time does not */
static int commpage_resume(struct notifier_block *nb, unsigned long action, void *data)
{
	if (action == PM_POST_SUSPEND || action == PM_POST_HIBERNATION)
		WRITE_ONCE(commpage->continuous_base,
			   ktime_to_ns(ktime_mono_to_any(0, TK_OFFS_BOOT)));
	return NOTIFY_OK;
}

static struct notifier_block commpage_pm_nb = {
	.notifier_call = commpage_resume,
};

static u64 __init capabilities(unsigned int cpus, unsigned int line)
{
	static const struct {
		unsigned int feature;
		u64 flags;
	} map[] = {
		{ KERNEL_HWCAP_ASIMD,		HAS_NEON | HAS_NEON_HPFP },
		{ KERNEL_HWCAP_ASIMDHP,		HAS_NEON_FP16 },
		{ KERNEL_HWCAP_FP,		HAS_VFP | HAS_FMA },
		{ KERNEL_HWCAP_EVTSTRM,		HAS_EVENT },
		{ KERNEL_HWCAP_ASIMDFHM,	HAS_FHM },
		{ KERNEL_HWCAP_ATOMICS,		HAS_ATOMICS },
		{ KERNEL_HWCAP_CRC32,		HAS_CRC32 },
		{ KERNEL_HWCAP_SHA512,		HAS_SHA512 },
		{ KERNEL_HWCAP_SHA3,		HAS_SHA3 },
	};
	u64 caps = FAST_TLS | (u64)cpus << NR_CPUS_SHIFT;

	if (cpus == 1)
		caps |= UNIPROCESSOR;
	caps |= line == 128 ? CACHE_128 : line == 32 ? CACHE_32 : CACHE_64;
	for (int i = 0; i < ARRAY_SIZE(map); i++)
		if (cpu_have_feature(map[i].feature))
			caps |= map[i].flags;
	if (cpu_have_named_feature(AES) && cpu_have_named_feature(PMULL) &&
	    cpu_have_named_feature(SHA1) && cpu_have_named_feature(SHA2))
		caps |= HAS_CRYPTO;
	return caps;
}

/* After the features of the processors are known */
static int __init commpage_init(void)
{
	unsigned int cpus = min(num_present_cpus(), 255U);
	struct commpage *data = (void *)get_zeroed_page(GFP_KERNEL);
	void *text = (void *)get_zeroed_page(GFP_KERNEL);
	struct timespec64 boot;

	if (!data || !text) {
		free_page((unsigned long)data);
		free_page((unsigned long)text);
		return -ENOMEM;
	}

	strscpy(data->signature, "commpage 64-bit");
	data->version = COMMPAGE_VERSION;
	data->cache_line_size = cache_line_size();
	data->capabilities64 = capabilities(cpus, data->cache_line_size);
	data->capabilities = data->capabilities64;
	data->page_shift32 = PAGE_SHIFT;
	data->page_shift64 = PAGE_SHIFT;
	data->kernel_page_shift = PAGE_SHIFT;
	data->active_cpus = cpus;
	data->physical_cpus = cpus;
	data->logical_cpus = cpus;
	data->memory_size = (u64)totalram_pages() << PAGE_SHIFT;
	getboottime64(&boot);
	data->boot_time_usec = timespec64_to_ns(&boot) / NSEC_PER_USEC;

	memcpy(text, darwin_commpage_text, darwin_commpage_text_end - darwin_commpage_text);
	flush_icache_range((unsigned long)text, (unsigned long)text + PAGE_SIZE);

	data_pages[0] = virt_to_page(data);
	text_pages[0] = virt_to_page(text);
	commpage = data;
	return register_pm_notifier(&commpage_pm_nb);
}
late_initcall(commpage_init);
