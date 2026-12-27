// SPDX-License-Identifier: GPL-2.0
/*
 * Memory of the current process.
 *
 * Linux has no maximum protection and no inheritance setting other than shared
 * or private, so these are not enforced.
 */
#include <linux/darwin.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/overflow.h>
#include <linux/sched/signal.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "internal.h"

/* How much is copied at a time */
#define COPY_SIZE	SZ_64K

int mach_vm_error(long err)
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
bool mach_page_range(u64 address, u64 size, unsigned long *start, unsigned long *len)
{
	u64 end;

	if (check_add_overflow(address, size, &end) || end > PAGE_ALIGN_DOWN(U64_MAX))
		return false;
	*start = PAGE_ALIGN_DOWN(address);
	*len = PAGE_ALIGN(end) - *start;
	return true;
}

int mach_vm_map(u64 *address, u64 size, u64 mask, u32 flags, u32 prot, u32 inherit,
		struct file *file, u64 offset, bool copy)
{
	/*
	 * Memory is only counted once it is used, as in XNU: programs reserve
	 * much more than there is.
	 */
	unsigned long map = MAP_NORESERVE | (file ? 0 : MAP_ANONYMOUS);
	unsigned long start, len, extra = 0, ret, aligned, total;

	if (prot & ~VM_PROT_ALL || inherit > VM_INHERIT_NONE || mask & (mask + 1))
		return KERN_INVALID_ARGUMENT;
	if (!mach_page_range(flags & VM_FLAGS_ANYWHERE ? 0 : *address, size, &start, &len))
		return KERN_NO_SPACE;
	if (!len)
		return KERN_INVALID_ARGUMENT;
	/*
	 * A copy of a file sees changes made to the file, until it is written to.
	 * In XNU it never does.
	 */
	if (file ? !copy : inherit == VM_INHERIT_SHARE)
		map |= MAP_SHARED;
	else
		map |= MAP_PRIVATE;

	if (!(flags & VM_FLAGS_ANYWHERE)) {
		if (start & mask)
			return KERN_NO_SPACE;
		map |= flags & VM_FLAGS_OVERWRITE ? MAP_FIXED : MAP_FIXED_NOREPLACE;
	} else if (mask >= PAGE_SIZE) {
		extra = mask - PAGE_SIZE + 1;
	}
	if (check_add_overflow(len, extra, &total))
		return KERN_NO_SPACE;

	ret = vm_mmap(file, start, total, prot, map, offset);
	if (IS_ERR_VALUE(ret))
		return mach_vm_error(ret);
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
			   VM_INHERIT_COPY, NULL, 0, false);
}

int mach_vm_deallocate(u64 address, u64 size)
{
	unsigned long start, len;

	if (!size)
		return KERN_SUCCESS;
	if (!mach_page_range(address, size, &start, &len))
		return KERN_INVALID_ARGUMENT;
	return mach_vm_error(vm_munmap(start, len));
}

int mach_vm_protect(u64 address, u64 size, bool set_maximum, u32 prot)
{
	unsigned long start, len;
	int ret;

	/* Lowering the maximum: accepted, although nothing enforces it */
	if (set_maximum)
		return prot & ~VM_PROT_ALL ? KERN_INVALID_ARGUMENT : KERN_SUCCESS;

	/* Private mappings are always copied on write */
	prot &= ~VM_PROT_COPY;
	if (prot & ~VM_PROT_ALL || !mach_page_range(address, size, &start, &len))
		return KERN_INVALID_ARGUMENT;
	if (!size)
		return KERN_SUCCESS;
	ret = darwin_mprotect(start, len, prot);
	/* Here this is about pages that are not mapped */
	return ret == -ENOMEM ? KERN_INVALID_ADDRESS : mach_vm_error(ret);
}

/*
 * Only for private memory, and that a child does not get some of it is not
 * enforced: it has a copy that it does not expect.
 */
int mach_vm_inherit(u64 address, u64 size, u32 inherit)
{
	unsigned long start, len;

	if (inherit > VM_INHERIT_NONE || !mach_page_range(address, size, &start, &len))
		return KERN_INVALID_ARGUMENT;
	return size && inherit == VM_INHERIT_SHARE ? KERN_NOT_SUPPORTED : KERN_SUCCESS;
}

/*
 * Copy memory of the process to memory that is there already. If they overlap,
 * the destination gets what the source was before.
 */
int mach_vm_copy(u64 from, u64 size, u64 to)
{
	bool backwards = to > from && to - from < size;
	u64 done = 0, end, offset;
	int ret = KERN_SUCCESS;
	size_t len;
	void *buf;

	if (!size)
		return KERN_SUCCESS;
	if (check_add_overflow(from, size, &end) || check_add_overflow(to, size, &end))
		return KERN_INVALID_ADDRESS;
	buf = kvmalloc(COPY_SIZE, GFP_KERNEL);
	if (!buf)
		return KERN_RESOURCE_SHORTAGE;
	while (done < size) {
		len = min_t(u64, size - done, COPY_SIZE);
		offset = backwards ? size - done - len : done;
		if (copy_from_user(buf, (void __user *)(unsigned long)(from + offset), len) ||
		    copy_to_user((void __user *)(unsigned long)(to + offset), buf, len)) {
			ret = KERN_INVALID_ADDRESS;
			break;
		}
		if (fatal_signal_pending(current)) {
			ret = KERN_ABORTED;
			break;
		}
		done += len;
		cond_resched();
	}
	kvfree(buf);
	return ret;
}

int mach_vm_read(u64 address, u64 size, void **copy)
{
	void *data;
	u64 end;

	*copy = NULL;
	if (!size)
		return KERN_SUCCESS;
	if (size > U32_MAX || check_add_overflow(address, size, &end))
		return KERN_INVALID_ARGUMENT;
	if (size > MACH_MSG_OOL_MAX)
		return KERN_RESOURCE_SHORTAGE;
	data = kvmalloc(size, GFP_KERNEL_ACCOUNT);
	if (!data)
		return KERN_RESOURCE_SHORTAGE;
	if (copy_from_user(data, (void __user *)(unsigned long)address, size)) {
		kvfree(data);
		return KERN_INVALID_ADDRESS;
	}
	*copy = data;
	return KERN_SUCCESS;
}

/*
 * Write changes to files, if the caller waits for it. Otherwise there is nothing
 * to do: they will be written, and who reads the files sees them already.
 */
int mach_vm_msync(u64 address, u64 size, u32 flags)
{
	struct mm_struct *mm = current->mm;
	unsigned long start, len, end, stop;
	struct vm_area_struct *vma;
	bool write, hole = false;
	struct file *file;
	loff_t offset;
	int err = 0;

	write = flags & VM_SYNC_SYNCHRONOUS &&
		!(flags & (VM_SYNC_KILLPAGES | VM_SYNC_DEACTIVATE));
	if (flags & VM_SYNC_ASYNCHRONOUS && flags & VM_SYNC_SYNCHRONOUS)
		return KERN_INVALID_ARGUMENT;
	if (!mach_page_range(address, size, &start, &len))
		return KERN_INVALID_ARGUMENT;

	for (end = start + len; start < end; start = stop) {
		if (mmap_read_lock_killable(mm))
			return KERN_ABORTED;
		vma = find_vma(mm, start);
		if (!vma || vma->vm_start > start)
			hole = true;
		if (!vma || vma->vm_start >= end) {
			mmap_read_unlock(mm);
			break;
		}
		start = max(start, vma->vm_start);
		stop = min(end, vma->vm_end);
		file = NULL;
		if (write && vma->vm_flags & VM_SHARED && vma->vm_file)
			file = get_file(vma->vm_file);
		offset = ((loff_t)vma->vm_pgoff << PAGE_SHIFT) + start - vma->vm_start;
		mmap_read_unlock(mm);
		if (file) {
			err = vfs_fsync_range(file, offset, offset + (stop - start) - 1, 1) ?: err;
			fput(file);
		}
	}
	if (hole && flags & VM_SYNC_CONTIGUOUS)
		return KERN_INVALID_ADDRESS;
	return err ? KERN_FAILURE : KERN_SUCCESS;
}

struct region {
	u64		offset;
	vm_flags_t	flags;
	bool		file;
};

static bool find_region(struct mm_struct *mm, u64 *address, u64 *size, struct region *region)
{
	struct vm_area_struct *vma = *address <= ULONG_MAX ? find_vma(mm, *address) : NULL;

	if (!vma)
		return false;
	*address = vma->vm_start;
	*size = vma->vm_end - vma->vm_start;
	*region = (struct region){ .flags = vma->vm_flags, .file = vma->vm_file };
	if (vma->vm_file)
		region->offset = (u64)vma->vm_pgoff << PAGE_SHIFT;
	return true;
}

/* The pages that are there are not counted: those fields are 0 */
int mach_vm_region(u64 *address, u64 *size, u32 flavor, u32 *info, u32 *count)
{
	static const u8 counts[] = {
		[VM_REGION_BASIC_INFO_64] = VM_REGION_BASIC_INFO_COUNT_64,
		[VM_REGION_BASIC_INFO] = VM_REGION_BASIC_INFO_COUNT,
		[VM_REGION_EXTENDED_INFO] = VM_REGION_EXTENDED_INFO_COUNT,
		[VM_REGION_TOP_INFO] = VM_REGION_TOP_INFO_COUNT,
	};
	struct mm_struct *mm = current->mm;
	struct region region;
	bool found, shared;
	u32 mode;

	if (flavor >= ARRAY_SIZE(counts) || !counts[flavor] || *count < counts[flavor])
		return KERN_INVALID_ARGUMENT;
	if (mmap_read_lock_killable(mm))
		return KERN_ABORTED;
	found = find_region(mm, address, size, &region);
	mmap_read_unlock(mm);
	if (!found)
		return KERN_INVALID_ADDRESS;

	*count = counts[flavor];
	memset(info, 0, *count * sizeof(*info));
	shared = region.flags & VM_SHARED;
	mode = shared ? SM_SHARED : region.file ? SM_COW : SM_PRIVATE;
	switch (flavor) {
	case VM_REGION_BASIC_INFO_64:
	case VM_REGION_BASIC_INFO:
		/* The access flags have the same values */
		*info++ = region.flags & VM_PROT_ALL;
		/* VM_MAYREAD and so on */
		*info++ = shared ? region.flags >> 4 & VM_PROT_ALL : VM_PROT_ALL;
		*info++ = shared ? VM_INHERIT_SHARE : VM_INHERIT_COPY;
		*info++ = shared;
		*info++ = false;	/* A map in the map */
		*info++ = lower_32_bits(region.offset);
		if (flavor == VM_REGION_BASIC_INFO_64)
			*info++ = upper_32_bits(region.offset);
		*info++ = 0;		/* Advice on how it is used: none */
		*info = !!(region.flags & VM_LOCKED);
		break;
	case VM_REGION_EXTENDED_INFO:
		info[0] = region.flags & VM_PROT_ALL;
		info[6] = 1;		/* References */
		/* After the number of copies: whether it is a file, how it is shared */
		info[7] = region.file << 16 | mode << 24;
		break;
	case VM_REGION_TOP_INFO:
		info[1] = 1;
		info[4] = mode;
		break;
	}
	return KERN_SUCCESS;
}

/*
 * Whether memory may be thrown away when there is not enough. It never is, so
 * its state remains the same. XNU has an error if the memory was not allocated
 * for this.
 */
int mach_vm_purgable(u64 address, u32 control, u32 *state)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	int ret = KERN_SUCCESS;

	if (control > VM_PURGABLE_PURGE_ALL)
		return KERN_INVALID_ARGUMENT;
	if (control == VM_PURGABLE_PURGE_ALL)
		return KERN_SUCCESS;
	if (mmap_read_lock_killable(mm))
		return KERN_ABORTED;
	vma = address <= ULONG_MAX ? vma_lookup(mm, address) : NULL;
	if (!vma)
		ret = KERN_INVALID_ADDRESS;
	else if (!(vma->vm_flags & VM_WRITE))
		ret = KERN_PROTECTION_FAILURE;
	mmap_read_unlock(mm);
	*state = VM_PURGABLE_NONVOLATILE;
	return ret;
}
