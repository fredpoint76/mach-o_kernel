// SPDX-License-Identifier: GPL-2.0
/*
 * Memory of the current process.
 *
 * Linux has no maximum protection and no inheritance setting other than shared
 * or private, so these are not enforced.
 */
#include <linux/darwin.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/overflow.h>

#include "internal.h"

static int vm_error(long err)
{
	switch (err) {
	case 0:
		return KERN_SUCCESS;
	case -ENOMEM:
	case -EEXIST:
		return KERN_NO_SPACE;
	case -EACCES:
		return KERN_PROTECTION_FAILURE;
	case -EPERM:	/* Below the lowest address allowed */
		return KERN_INVALID_ADDRESS;
	case -EINTR:
		return KERN_ABORTED;
	default:
		return KERN_INVALID_ARGUMENT;
	}
}

/* Extend a range to whole pages. What the process can use is checked by Linux. */
static bool page_range(u64 address, u64 size, unsigned long *start, unsigned long *len)
{
	u64 end;

	if (check_add_overflow(address, size, &end) || end > PAGE_ALIGN_DOWN(U64_MAX))
		return false;
	*start = PAGE_ALIGN_DOWN(address);
	*len = PAGE_ALIGN(end) - *start;
	return true;
}

int mach_vm_map(u64 *address, u64 size, u64 mask, u32 flags, u32 prot, u32 inherit)
{
	/*
	 * Memory is only counted once it is used, as in XNU: programs reserve
	 * much more than there is.
	 */
	unsigned long map = MAP_ANONYMOUS | MAP_NORESERVE;
	unsigned long start, len, extra = 0, ret, aligned, total;

	if (prot & ~VM_PROT_ALL || inherit > VM_INHERIT_NONE || mask & (mask + 1))
		return KERN_INVALID_ARGUMENT;
	if (!page_range(flags & VM_FLAGS_ANYWHERE ? 0 : *address, size, &start, &len))
		return KERN_NO_SPACE;
	if (!len)
		return KERN_INVALID_ARGUMENT;
	map |= inherit == VM_INHERIT_SHARE ? MAP_SHARED : MAP_PRIVATE;

	if (!(flags & VM_FLAGS_ANYWHERE)) {
		if (start & mask)
			return KERN_NO_SPACE;
		map |= flags & VM_FLAGS_OVERWRITE ? MAP_FIXED : MAP_FIXED_NOREPLACE;
	} else if (mask >= PAGE_SIZE) {
		extra = mask - PAGE_SIZE + 1;
	}
	if (check_add_overflow(len, extra, &total))
		return KERN_NO_SPACE;

	ret = vm_mmap(NULL, start, total, prot, map, 0);
	if (IS_ERR_VALUE(ret))
		return vm_error(ret);
	if (extra) {
		aligned = (ret + mask) & ~mask;
		if (aligned > ret)
			vm_munmap(ret, aligned - ret);
		if (ret + extra > aligned)
			vm_munmap(aligned + len, ret + extra - aligned);
		ret = aligned;
	}
	*address = ret;
	return KERN_SUCCESS;
}

int mach_vm_allocate(u64 *address, u64 size, u32 flags)
{
	if (!size) {
		*address = 0;
		return KERN_SUCCESS;
	}
	return mach_vm_map(address, size, 0, flags, PROT_READ | PROT_WRITE,
			   VM_INHERIT_COPY);
}

int mach_vm_deallocate(u64 address, u64 size)
{
	unsigned long start, len;

	if (!size)
		return KERN_SUCCESS;
	if (!page_range(address, size, &start, &len))
		return KERN_INVALID_ARGUMENT;
	return vm_error(vm_munmap(start, len));
}

int mach_vm_protect(u64 address, u64 size, u32 prot)
{
	unsigned long start, len;
	int ret;

	/* Private mappings are always copied on write */
	prot &= ~VM_PROT_COPY;
	if (prot & ~VM_PROT_ALL || !page_range(address, size, &start, &len))
		return KERN_INVALID_ARGUMENT;
	if (!size)
		return KERN_SUCCESS;
	ret = darwin_mprotect(start, len, prot);
	/* Here this is about pages that are not mapped */
	return ret == -ENOMEM ? KERN_INVALID_ADDRESS : vm_error(ret);
}
