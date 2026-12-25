// SPDX-License-Identifier: GPL-2.0
/*
 * Common page of Darwin processes.
 *
 * XNU maps it in every process, at the end of the address space. libSystem and
 * dyld call their memory copies, atomic operations and locks in it.
 */
#include <linux/clocksource.h>
#include <linux/cpumask.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/once.h>
#include <linux/pvclock_gtod.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/timekeeper_internal.h>
#include <linux/vmalloc.h>

#include <asm/cpufeature.h>
#include <asm/darwin.h>
#include <asm/processor.h>
#include <asm/tsc.h>

#define COMMPAGE_VERSION	11	/* the one of Mac OS X 10.6 */

struct commpage_data {
	char	signature[30];
	u16	version;
	u32	capabilities;
	u16	unused;
	u16	cache_line_size;
	u8	reserved1[12];
	/* Since Mac OS X 10.7, unused before */
	u8	active_cpus;
	u8	physical_cpus;
	u8	logical_cpus;
	u8	unused2;
	u64	memory_size;
	u8	reserved2[16];
	/* ns_base + ((TSC - tsc_base) * scale >> 32) is mach_absolute_time() */
	u64	tsc_base;
	u32	scale;
	u32	shift;		/* for processors below 1 GHz, unused */
	u64	ns_base;
	u32	generation;	/* 0 during an update */
	u8	reserved3[DARWIN_COMMPAGE_DATA_SIZE - 108];
};
static_assert(offsetof(struct commpage_data, active_cpus) == 0x34);
static_assert(offsetof(struct commpage_data, tsc_base) == 0x50);
static_assert(offsetof(struct commpage_data, generation) == 0x68);
static_assert(sizeof(struct commpage_data) == DARWIN_COMMPAGE_DATA_SIZE);

/* Capabilities, with the number of processors in the third byte */
#define HAS_MMX			0x00000001
#define HAS_SSE			0x00000002
#define HAS_SSE2		0x00000004
#define HAS_SSE3		0x00000008
#define CACHE_32		0x00000010
#define CACHE_64		0x00000020
#define CACHE_128		0x00000040
#define FAST_TLS		0x00000080
#define HAS_SSSE3		0x00000100
#define HAS_64BIT		0x00000200
#define HAS_SSE4_1		0x00000400
#define HAS_SSE4_2		0x00000800
#define HAS_AES			0x00001000
#define UNIPROCESSOR		0x00008000
#define NR_CPUS_SHIFT		16

struct commpage {
	unsigned long			address;
	/* The image is read-only once the kernel has started: a writable alias */
	struct commpage_data		*data;
	struct page			*pages[DARWIN_COMMPAGE_SIZE / PAGE_SIZE + 1];
	struct vm_special_mapping	mapping;
};

enum { COMMPAGE64, COMMPAGE32, NR_COMMPAGES };

static struct commpage commpages[NR_COMMPAGES] __ro_after_init;

static void commpage_set_time(struct commpage_data *data, u64 tsc, u32 scale, u64 ns)
{
	u32 generation = data->generation + 1;

	/* User space reads the generation before and after the rest */
	WRITE_ONCE(data->generation, 0);
	smp_wmb();
	data->tsc_base = tsc;
	data->scale = scale;
	data->ns_base = ns;
	smp_wmb();
	WRITE_ONCE(data->generation, generation ?: 1);
}

/*
 * dyld and libSystem of Mac OS X 10.7 compute mach_absolute_time() by
 * themselves, and wait for as long as the generation is 0. Called at each
 * update of the time, with interrupts disabled and one at a time.
 */
static int commpage_update_time(struct notifier_block *nb, unsigned long was_set,
				void *arg)
{
	const struct timekeeper *tk = arg;
	const struct tk_read_base *tkr = &tk->tkr_mono;
	u64 tsc, ns = tkr->xtime_nsec, scale = 0;

	if (tk->cs_id == CSID_X86_TSC || tk->cs_id == CSID_X86_TSC_EARLY) {
		tsc = tkr->cycle_last;
		scale = ((u64)tkr->mult << 32) >> tkr->shift;
	} else {
		/*
		 * Another clock is in use: follow it at each update, and rely
		 * on the TSC in between, or on nothing if it is not usable.
		 */
		u64 delta = tkr->clock->read(tkr->clock) - tkr->cycle_last;

		tsc = rdtsc_ordered();
		ns += (delta & tkr->mask) * tkr->mult;
		if (tsc_khz && !check_tsc_unstable())
			scale = div_u64((u64)NSEC_PER_MSEC << 32, tsc_khz);
	}

	scale = min_t(u64, scale, U32_MAX);
	ns = ktime_to_ns(tkr->base) + (ns >> tkr->shift);
	for (int i = 0; i < NR_COMMPAGES; i++)
		if (commpages[i].data)
			commpage_set_time(commpages[i].data, tsc, scale, ns);
	return NOTIFY_OK;
}

static struct notifier_block commpage_time_nb = {
	.notifier_call = commpage_update_time,
};

/* From the first Darwin process on, and never before */
static void commpage_start_time(void)
{
	pvclock_gtod_register_notifier(&commpage_time_nb);
}

int darwin_map_commpage(void)
{
	const struct commpage *page =
		&commpages[test_thread_flag(TIF_ADDR32) ? COMMPAGE32 : COMMPAGE64];
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;

	if (!page->data)
		return -ENOMEM;
	DO_ONCE_SLEEPABLE(commpage_start_time);

	if (mmap_write_lock_killable(mm))
		return -EINTR;

	vma = find_vma_intersection(mm, page->address,
				    page->address + DARWIN_COMMPAGE_SIZE);
	/* It may already be there, when another thread has done this */
	if (vma && !vma_is_special_mapping(vma, &page->mapping))
		vma = ERR_PTR(-EEXIST);
	else if (!vma)
		vma = _install_special_mapping(mm, page->address,
					       DARWIN_COMMPAGE_SIZE,
					       VM_READ | VM_EXEC | VM_MAYREAD |
					       VM_MAYWRITE | VM_MAYEXEC,
					       &page->mapping);

	mmap_write_unlock(mm);
	return PTR_ERR_OR_ZERO(vma);
}

static int __init commpage_setup(struct commpage *page, unsigned long address,
				 char *image, const char *signature)
{
	static const struct {
		int feature;
		u32 flag;
	} map[] = {
		{ X86_FEATURE_MMX,	HAS_MMX },
		{ X86_FEATURE_XMM,	HAS_SSE },
		{ X86_FEATURE_XMM2,	HAS_SSE2 },
		{ X86_FEATURE_XMM3,	HAS_SSE3 },
		{ X86_FEATURE_SSSE3,	HAS_SSSE3 },
		{ X86_FEATURE_XMM4_1,	HAS_SSE4_1 },
		{ X86_FEATURE_XMM4_2,	HAS_SSE4_2 },
		{ X86_FEATURE_AES,	HAS_AES },
		{ X86_FEATURE_LM,	HAS_64BIT },
	};
	struct commpage_data *data = (void *)image;
	unsigned int cpus = num_present_cpus();
	unsigned int line = cache_line_size();

	strscpy(data->signature, signature);
	data->version = COMMPAGE_VERSION;
	data->cache_line_size = line;

	data->capabilities = FAST_TLS | min(cpus, 255U) << NR_CPUS_SHIFT;
	if (cpus == 1)
		data->capabilities |= UNIPROCESSOR;
	data->capabilities |= line == 128 ? CACHE_128 : line == 32 ? CACHE_32 : CACHE_64;
	for (int i = 0; i < ARRAY_SIZE(map); i++)
		if (boot_cpu_has(map[i].feature))
			data->capabilities |= map[i].flag;

	data->active_cpus = min(cpus, 255U);
	data->physical_cpus = min(cpus, 255U);
	data->logical_cpus = min(cpus, 255U);
	data->memory_size = (u64)totalram_pages() << PAGE_SHIFT;

	for (int i = 0; i < DARWIN_COMMPAGE_SIZE / PAGE_SIZE; i++)
		page->pages[i] = virt_to_page(image + i * PAGE_SIZE);
	page->address = address;
	page->mapping.name = "[commpage]";
	page->mapping.pages = page->pages;
	page->data = vmap(page->pages, 1, VM_MAP, PAGE_KERNEL);
	return page->data ? 0 : -ENOMEM;
}

static int __init commpage_init(void)
{
	int ret;

	ret = commpage_setup(&commpages[COMMPAGE64], DARWIN_COMMPAGE64,
			     darwin_commpage64_image, "commpage 64-bit");
	if (!ret && IS_ENABLED(CONFIG_IA32_EMULATION))
		ret = commpage_setup(&commpages[COMMPAGE32], DARWIN_COMMPAGE32,
				     darwin_commpage32_image, "commpage 32-bit");
	return ret;
}
subsys_initcall(commpage_init);
