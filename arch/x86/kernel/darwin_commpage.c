// SPDX-License-Identifier: GPL-2.0
/*
 * Common page of i386 Darwin processes.
 *
 * XNU maps it in every process, at the end of the address space. libSystem and
 * dyld call their memory copies, atomic operations and locks in it.
 */
#include <linux/cpumask.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/string.h>

#include <asm/cpufeature.h>
#include <asm/darwin.h>
#include <asm/processor.h>

#define COMMPAGE_VERSION	11	/* the one of Mac OS X 10.6 */

struct commpage_data {
	char	signature[30];
	u16	version;
	u32	capabilities;
	u16	unused;
	u16	cache_line_size;
	u8	reserved[DARWIN_COMMPAGE_DATA_SIZE - 40];
};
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

int darwin_map_commpage32(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;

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
	return 0;
}
subsys_initcall(commpage_init);
