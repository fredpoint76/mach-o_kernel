// SPDX-License-Identifier: GPL-2.0
/*
 * Memory shared between processes, for the memory objects of Mach.
 *
 * In Darwin, a program can share memory that it has already, whatever it is. In
 * Linux, private memory can't be shared: it is replaced by a file in memory with
 * the same data, at the same address.
 */
#include <linux/darwin.h>
#include <linux/export.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/userfaultfd_k.h>
#include <linux/workqueue.h>

#include <asm/tlb.h>

#define ACCESS_FLAGS	(VM_READ | VM_WRITE | VM_EXEC)
/* Not made of ordinary pages */
#define SPECIAL_FLAGS	(VM_IO | VM_DONTEXPAND | VM_PFNMAP | VM_MIXEDMAP)

struct shared_range {
	unsigned long	start;
	unsigned long	len;
	vm_flags_t	access;
	vm_flags_t	max_access;
	/* If it is shared already */
	struct file	*file;
	loff_t		offset;
};

/*
 * What is at @start, up to @len bytes. This is made shorter to stop where the
 * memory is no longer of the same kind.
 */
static int find_range(unsigned long start, unsigned long len, unsigned long prot,
		      struct shared_range *range)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma = vma_lookup(mm, start);
	unsigned long end = start + len, stop;

	if (!vma)
		return -EFAULT;
	if (vma->vm_flags & SPECIAL_FLAGS || vma_is_hugetlb(vma))
		return -EINVAL;
	*range = (struct shared_range){ .start = start, .access = vma->vm_flags & ACCESS_FLAGS,
				       .max_access = ACCESS_FLAGS };
	if ((range->access & prot) != prot)
		return -EACCES;

	stop = vma->vm_end;
	if (vma->vm_flags & VM_MAYSHARE) {
		if (!vma->vm_file || !S_ISREG(file_inode(vma->vm_file)->i_mode))
			return -EINVAL;
		range->file = vma->vm_file;
		/* VM_MAYREAD and so on */
		range->max_access = vma->vm_flags >> 4 & ACCESS_FLAGS;
		range->offset = ((loff_t)vma->vm_pgoff << PAGE_SHIFT) + start - vma->vm_start;
	} else {
		if (!(range->access & VM_READ))
			return -EACCES;
		while (stop < end) {
			vma = vma_lookup(mm, stop);
			if (!vma || vma->vm_flags & (SPECIAL_FLAGS | VM_MAYSHARE) ||
			    vma_is_hugetlb(vma) ||
			    (vma->vm_flags & ACCESS_FLAGS) != range->access)
				break;
			stop = vma->vm_end;
		}
	}
	range->len = min(end, stop) - start;
	return 0;
}

/* Copy a part of a mapping to @file, where it goes at @index */
static int copy_pages(struct vm_area_struct *vma, unsigned long address, unsigned long end,
		      struct file *file, pgoff_t index)
{
	struct page *from, *to;
	long ret;

	for (; address < end; address += PAGE_SIZE, index++) {
		/* Do not make pages that would only have zeroes */
		ret = get_user_pages_remote(vma->vm_mm, address, 1,
					    FOLL_GET | (vma_is_anonymous(vma) ? FOLL_DUMP : 0),
					    &from, NULL);
		if (ret == -EFAULT && vma_is_anonymous(vma))
			continue;
		if (ret != 1)
			return ret ?: -EAGAIN;
		to = shmem_read_mapping_page(file->f_mapping, index);
		if (IS_ERR(to)) {
			put_page(from);
			return PTR_ERR(to);
		}
		lock_page(to);
		copy_highpage(to, from);
		set_page_dirty(to);
		unlock_page(to);
		put_page(to);
		put_page(from);
	}
	return 0;
}

/*
 * Copy a range to @file. Other threads can't write to it from here on: they wait
 * for the lock of the memory map, which is held.
 */
static int copy_range(const struct shared_range *range, struct file *file)
{
	unsigned long end = range->start + range->len, from, to;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct mmu_gather tlb;
	bool writable;
	int ret = 0;

	VMA_ITERATOR(vmi, mm, range->start);

	mmap_assert_write_locked(mm);
	for_each_vma_range(vmi, vma, end) {
		from = max(range->start, vma->vm_start);
		to = min(end, vma->vm_end);
		writable = vma->vm_flags & VM_WRITE;
		vma_start_write(vma);
		if (writable) {
			vm_flags_clear(vma, VM_WRITE);
			vma_set_page_prot(vma);
			tlb_gather_mmu(&tlb, mm);
			change_protection(&tlb, vma, from, to, 0);
			tlb_finish_mmu(&tlb);
		}
		ret = copy_pages(vma, from, to, file, (from - range->start) >> PAGE_SHIFT);
		/* If this fails, the first write to each page gives it back */
		if (writable) {
			vm_flags_set(vma, VM_WRITE);
			vma_set_page_prot(vma);
		}
		if (ret)
			break;
	}
	return ret;
}

/* Replace private memory with a file. Returns it, or NULL if the memory changed. */
static struct file *make_shared(const struct shared_range *range, unsigned long prot)
{
	unsigned long flags = MAP_SHARED | MAP_FIXED | MAP_NORESERVE, populate = 0, address;
	struct mm_struct *mm = current->mm;
	struct shared_range now;
	struct file *file;
	LIST_HEAD(uf);
	int ret;

	file = shmem_file_setup("darwin memory", range->len, mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(file))
		return file;
	/* The access flags have the same values as PROT_* */
	ret = security_mmap_file(file, range->access, flags);
	if (ret)
		goto fail;
	if (mmap_write_lock_killable(mm)) {
		ret = -EINTR;
		goto fail;
	}
	ret = find_range(range->start, range->len, prot, &now);
	if (ret || now.file || now.len != range->len || now.access != range->access) {
		mmap_write_unlock(mm);
		fput(file);
		return ERR_PTR(ret);
	}
	ret = copy_range(range, file);
	if (!ret) {
		address = do_mmap(file, range->start, range->len, range->access, flags,
				  EMPTY_VMA_FLAGS, 0, &populate, &uf);
		if (IS_ERR_VALUE(address))
			ret = address;
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (ret)
		goto fail;
	if (populate)
		mm_populate(range->start, populate);
	return file;
fail:
	fput(file);
	return ERR_PTR(ret);
}

/* The memory is that of the current process here, and in what this calls */
static int share_memory(unsigned long start, unsigned long len, unsigned long prot,
			struct darwin_memory *memory)
{
	struct mm_struct *mm = current->mm;
	struct shared_range range;
	struct file *file = NULL;
	int ret;

	while (!file) {
		if (fatal_signal_pending(current) || mmap_read_lock_killable(mm))
			return -EINTR;
		ret = find_range(start, len, prot, &range);
		if (!ret && range.file)
			file = get_file(range.file);
		mmap_read_unlock(mm);
		if (ret)
			return ret;
		if (!file)
			file = make_shared(&range, prot);
	}
	if (IS_ERR(file))
		return PTR_ERR(file);
	*memory = (struct darwin_memory){
		.file		= file,
		.offset		= range.offset,
		.len		= range.len,
		.prot		= range.access,
		.max_prot	= range.max_access,
	};
	return 0;
}

static int copy_memory(unsigned long start, unsigned long len, unsigned long prot,
		       struct darwin_memory *memory)
{
	unsigned long address = start, end = start + len, stop;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct file *file;
	int ret = 0;

	file = shmem_file_setup("darwin memory", len, mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(file))
		return PTR_ERR(file);
	*memory = (struct darwin_memory){
		.file		= file,
		.len		= len,
		.prot		= ACCESS_FLAGS,
		.max_prot	= ACCESS_FLAGS,
	};
	if (mmap_read_lock_killable(mm)) {
		fput(file);
		return -EINTR;
	}
	while (!ret && address < end) {
		vma = vma_lookup(mm, address);
		if (!vma) {
			ret = -EFAULT;
			break;
		}
		memory->prot &= vma->vm_flags;
		if (!(vma->vm_flags & VM_READ) || (memory->prot & prot) != prot) {
			ret = -EACCES;
			break;
		}
		stop = min(end, vma->vm_end);
		ret = copy_pages(vma, address, stop, file, (address - start) >> PAGE_SHIFT);
		address = stop;
	}
	mmap_read_unlock(mm);
	if (ret)
		fput(file);
	return ret;
}

/*
 * Making and replacing mappings only works in the current memory map, so for that
 * of another process a kernel thread borrows it.
 */
struct remote_work {
	struct work_struct	work;
	struct mm_struct	*mm;
	void			(*func)(void *data);
	void			*data;
};

static void remote_work(struct work_struct *work)
{
	struct remote_work *remote = container_of(work, struct remote_work, work);

	kthread_use_mm(remote->mm);
	remote->func(remote->data);
	kthread_unuse_mm(remote->mm);
}

static void call_in_mm(struct mm_struct *mm, void (*func)(void *data), void *data)
{
	struct remote_work remote = { .mm = mm, .func = func, .data = data };

	if (mm == current->mm) {
		func(data);
		return;
	}
	INIT_WORK_ONSTACK(&remote.work, remote_work);
	schedule_work(&remote.work);
	flush_work(&remote.work);
	destroy_work_on_stack(&remote.work);
}

struct share {
	unsigned long		start;
	unsigned long		len;
	unsigned long		prot;
	bool			copy;
	struct darwin_memory	*memory;
	int			ret;
};

static void do_share(void *data)
{
	struct share *share = data;

	if (share->copy)
		share->ret = copy_memory(share->start, share->len, share->prot, share->memory);
	else
		share->ret = share_memory(share->start, share->len, share->prot, share->memory);
}

int darwin_share_memory(struct mm_struct *mm, unsigned long start, unsigned long len,
			unsigned long prot, bool copy, struct darwin_memory *memory)
{
	struct share share = {
		.start = start, .len = len, .prot = prot, .copy = copy, .memory = memory,
	};

	if (!len || !PAGE_ALIGNED(start | len) || start + len < start)
		return -EINVAL;
	call_in_mm(mm, do_share, &share);
	return share.ret;
}
EXPORT_SYMBOL_GPL(darwin_share_memory);

struct remote_map {
	struct file		*file;
	unsigned long		len;
	unsigned long		mask;
	unsigned long		prot;
	unsigned long		flags;
	pgoff_t			index;
	unsigned long		address;
};

/* What the architecture does depends on the current process, which this is not */
static unsigned long find_free(struct mm_struct *mm, unsigned long len, unsigned long mask)
{
	unsigned long lowest = max(PAGE_SIZE, PAGE_ALIGN(mmap_min_addr));
	bool topdown = mm_flags_test(MMF_TOPDOWN, mm);
	unsigned long base = mm->mmap_base, address;
	struct vm_unmapped_area_info info = {
		.flags		= topdown ? VM_UNMAPPED_AREA_TOPDOWN : 0,
		.length		= len,
		.align_mask	= mask & PAGE_MASK,
	};

#ifdef CONFIG_HAVE_ARCH_COMPAT_MMAP_BASES
	if (mm->task_size <= SZ_4G)
		base = mm->mmap_compat_base;
#endif
	base = min(base, mm->task_size);
	info.low_limit = topdown ? lowest : base;
	info.high_limit = topdown ? base : mm->task_size;
	address = vm_unmapped_area(&info);
	if (IS_ERR_VALUE(address)) {
		info.low_limit = lowest;
		info.high_limit = mm->task_size;
		address = vm_unmapped_area(&info);
	}
	return address;
}

/* The limits are checked here, as they are not the same for a kernel thread */
static unsigned long check_fixed(struct mm_struct *mm, unsigned long address, unsigned long len)
{
	if (address < mmap_min_addr)
		return -EPERM;
	if (len > mm->task_size || address > mm->task_size - len)
		return -ENOMEM;
	return address;
}

static void do_remote_map(void *data)
{
	struct mm_struct *mm = current->mm;
	struct remote_map *map = data;
	unsigned long populate;
	LIST_HEAD(uf);

	mmap_write_lock(mm);
	if (map->flags & MAP_FIXED_NOREPLACE)
		map->address = check_fixed(mm, map->address, map->len);
	else
		map->address = find_free(mm, map->len, map->mask);
	if (!IS_ERR_VALUE(map->address))
		map->address = do_mmap(map->file, map->address, map->len, map->prot,
				       map->flags | MAP_FIXED_NOREPLACE, EMPTY_VMA_FLAGS,
				       map->index, &populate, &uf);
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
}

unsigned long darwin_mmap_remote(struct mm_struct *mm, struct file *file, unsigned long address,
				 unsigned long len, unsigned long mask, unsigned long prot,
				 unsigned long flags, loff_t offset)
{
	struct remote_map map = {
		.file		= file,
		.address	= address,
		.len		= len,
		.mask		= mask,
		.prot		= prot,
		.flags		= flags,
		.index		= offset >> PAGE_SHIFT,
	};
	int ret;

	if (WARN_ON_ONCE(flags & MAP_FIXED))
		return -EINVAL;
	ret = security_mmap_file(file, prot, flags);
	if (ret)
		return ret;
	call_in_mm(mm, do_remote_map, &map);
	return map.address;
}
EXPORT_SYMBOL_GPL(darwin_mmap_remote);

struct remote_unmap {
	unsigned long		start;
	unsigned long		len;
	int			ret;
};

static void do_remote_unmap(void *data)
{
	struct remote_unmap *unmap = data;

	unmap->ret = vm_munmap(unmap->start, unmap->len);
}

int darwin_munmap_remote(struct mm_struct *mm, unsigned long start, unsigned long len)
{
	struct remote_unmap unmap = { .start = start, .len = len };

	if (len > mm->task_size || start > mm->task_size - len)
		return -EINVAL;
	call_in_mm(mm, do_remote_unmap, &unmap);
	return unmap.ret;
}
EXPORT_SYMBOL_GPL(darwin_munmap_remote);
