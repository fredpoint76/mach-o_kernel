// SPDX-License-Identifier: GPL-2.0
/*
 * Common page of i386 Darwin processes.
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
	u8	reserved1[40];
	/* ns_base + ((TSC - tsc_base) * scale >> 32) is mach_absolute_time() */
	u64	tsc_base;
	u32	scale;
	u32	shift;		/* for processors below 1 GHz, unused */
	u64	ns_base;
	u32	generation;	/* 0 during an update */
	u8	reserved2[DARWIN_COMMPAGE_DATA_SIZE - 108];
};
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

static struct page *commpage_pages[DARWIN_COMMPAGE32_SIZE / PAGE_SIZE + 1] __ro_after_init;

static const struct vm_special_mapping commpage_mapping = {
	.name	= "[commpage]",
	.pages	= commpage_pages,
};

/* The image is read-only once the kernel has started: this is a writable alias */
static struct commpage_data *commpage_time __ro_after_init;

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
	u32 generation = commpage_time->generation + 1;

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

	WRITE_ONCE(commpage_time->generation, 0);
	smp_wmb();
	commpage_time->tsc_base = tsc;
	commpage_time->scale = min_t(u64, scale, U32_MAX);
	commpage_time->ns_base = ktime_to_ns(tkr->base) + (ns >> tkr->shift);
	smp_wmb();
	WRITE_ONCE(commpage_time->generation, generation ?: 1);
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

int darwin_map_commpage32(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;

	if (!commpage_time)
		return -ENOMEM;
	DO_ONCE_SLEEPABLE(commpage_start_time);

	if (mmap_write_lock_killable(mm))
		return -EINTR;

	vma = find_vma_intersection(mm, DARWIN_COMMPAGE32,
				    DARWIN_COMMPAGE32 + DARWIN_COMMPAGE32_SIZE);
	/* It may already be there, when another thread has done this */
	if (vma && !vma_is_special_mapping(vma, &commpage_mapping))
		vma = ERR_PTR(-EEXIST);
	else if (!vma)
		vma = _install_special_mapping(mm, DARWIN_COMMPAGE32,
					       DARWIN_COMMPAGE32_SIZE,
					       VM_READ | VM_EXEC | VM_MAYREAD |
					       VM_MAYWRITE | VM_MAYEXEC,
					       &commpage_mapping);

	mmap_write_unlock(mm);
	return PTR_ERR_OR_ZERO(vma);
}

static int __init commpage_init(void)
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
	struct commpage_data *data = (void *)darwin_commpage32_image;
	unsigned int cpus = num_present_cpus();
	unsigned int line = cache_line_size();

	strscpy(data->signature, "commpage 32-bit");
	data->version = COMMPAGE_VERSION;
	data->cache_line_size = line;

	data->capabilities = FAST_TLS | min(cpus, 255U) << NR_CPUS_SHIFT;
	if (cpus == 1)
		data->capabilities |= UNIPROCESSOR;
	data->capabilities |= line == 128 ? CACHE_128 : line == 32 ? CACHE_32 : CACHE_64;
	for (int i = 0; i < ARRAY_SIZE(map); i++)
		if (boot_cpu_has(map[i].feature))
			data->capabilities |= map[i].flag;

	for (int i = 0; i < DARWIN_COMMPAGE32_SIZE / PAGE_SIZE; i++)
		commpage_pages[i] = virt_to_page(darwin_commpage32_image + i * PAGE_SIZE);

	commpage_time = vmap(commpage_pages, 1, VM_MAP, PAGE_KERNEL);
	return commpage_time ? 0 : -ENOMEM;
}
subsys_initcall(commpage_init);
