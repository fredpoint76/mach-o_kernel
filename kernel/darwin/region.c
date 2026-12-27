// SPDX-License-Identifier: GPL-2.0
/*
 * The shared region of macOS 11: where the dynamic linker maps the file that has
 * all the libraries of the system, the shared cache.
 *
 * The file is made for a given address, and the kernel moves it by a random
 * distance, the slide. The pages with pointers have to be changed for that. This is
 * done when they are first used, from what the file says about them. Programs that
 * map the same file get the same slide, so that they share these pages too: they
 * are the pages of a file that only the kernel knows, which it can drop and make
 * again. Programs map it privately, so what they write is their own.
 *
 * In Darwin, a new program finds the region already mapped if another one did it.
 * Here each program has to map the file, and so to be able to read it. This is why
 * the file can belong to anybody.
 */
#include <linux/align.h>
#include <linux/anon_inodes.h>
#include <linux/bitfield.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>

#include "internal.h"

/* For ARM64 */
#define REGION_START		0x180000000UL
#define REGION_SIZE		0x100000000UL

#define MAX_MAPPINGS		1024
#define MAX_SLID		8		/* mappings with pointers, in a file */
#define MAX_SLIDE_INFO		(2560 * SZ_1K)

/* The error that means KERN_FAILURE, where Darwin gives that */
#define KERN_FAILURE		EIO

struct shared_file {
	s32	fd;
	u32	nr_mappings;
	u32	max_slide;
};

/* Other bits of the protections, next to PROT_* */
#define VM_PROT_ZF		0x10		/* zeroes, not the file */
#define VM_PROT_SLIDE		0x20		/* there are pointers to change */

struct shared_mapping {
	u64	address;
	u64	size;
	u64	offset;				/* in the file */
	u64	slide_info_size;
	u64	slide_info;			/* its address, once mapped */
	u32	max_prot;
	u32	prot;
};

/*
 * Where the pointers are: for each page, the offset of the first one. Each pointer
 * has the distance to the next one. This is the format for arm64e, whose pointers
 * can also ask for a signature. They do not get one: this is for programs that run
 * without the keys, where the instructions that check a signature do nothing.
 */
#define SLIDE_VERSION		3
#define SLIDE_PAGE_SIZE		SZ_4K
#define SLIDE_NO_POINTER	0xffff

struct slide_info {
	u32	version;
	u32	page_size;
	u32	nr_pages;
	u32	pad;
	u64	base;				/* what signed pointers are relative to */
	u16	first[];
};

#define POINTER_SIGNED		BIT_ULL(63)
#define POINTER_BIND		BIT_ULL(62)
#define POINTER_NEXT		GENMASK_ULL(61, 51)	/* in units of 8 bytes */
#define POINTER_HIGH		GENMASK_ULL(50, 43)	/* the 8 bits at the top */
#define POINTER_LOW		GENMASK_ULL(42, 0)

struct slid_range {
	u64			offset;
	u64			size;
	u64			info_size;
	struct slide_info	*info;
};

struct region {
	struct list_head	list;
	struct file		*slid;		/* the file that programs map */
	struct file		*file;		/* the one that it is made from */
	loff_t			file_size;
	struct timespec64	file_ctime;
	u64			start;		/* before the slide */
	u32			slide;
	unsigned int		nr_ranges;
	struct slid_range	ranges[MAX_SLID];
};

static DEFINE_MUTEX(regions_lock);
static LIST_HEAD(regions);

static void free_region(struct region *region)
{
	for (unsigned int i = 0; i < region->nr_ranges; i++)
		kvfree(region->ranges[i].info);
	if (region->file)
		fput(region->file);
	kfree(region);
}

static int slide_page(void *page, u32 next, u64 base, u32 slide)
{
	u32 at = 0;
	u64 value;

	do {
		at += next;
		if (at > SLIDE_PAGE_SIZE - sizeof(value))
			return -EIO;
		value = get_unaligned((u64 *)(page + at));
		if (value & POINTER_BIND)
			return -EIO;
		next = FIELD_GET(POINTER_NEXT, value) * sizeof(value);
		if (value & POINTER_SIGNED)
			value = base + lower_32_bits(value);
		else
			value = FIELD_GET(POINTER_HIGH, value) << 56 | (value & POINTER_LOW);
		put_unaligned(value + slide, (u64 *)(page + at));
	} while (next);
	return 0;
}

/* @offset is the one in the file */
static int slide_page_at(const struct region *region, void *page, u64 offset)
{
	const struct slid_range *range = region->ranges;
	u64 index;

	for (unsigned int i = 0; i < region->nr_ranges; i++, range++) {
		if (offset < range->offset || offset - range->offset >= range->size)
			continue;
		index = (offset - range->offset) / SLIDE_PAGE_SIZE;
		if (index >= range->info->nr_pages)
			return -EIO;
		if (range->info->first[index] == SLIDE_NO_POINTER)
			return 0;
		return slide_page(page, range->info->first[index], range->info->base,
				  region->slide);
	}
	return 0;
}

/*
 * The page comes from the page cache of the file, not from a read: the lock of the
 * memory map can be held, which some file systems take after their own locks.
 */
static struct folio *read_file(struct file *file, pgoff_t index)
{
	struct address_space *mapping = file->f_mapping;

	if (shmem_mapping(mapping))
		return shmem_read_folio(mapping, index);
	return read_mapping_folio(mapping, index, file);
}

static int region_read_folio(struct file *file, struct folio *folio)
{
	const struct region *region = folio->mapping->host->i_private;
	struct folio *from = read_file(region->file, folio->index);
	int ret = 0;

	if (IS_ERR(from)) {
		ret = PTR_ERR(from);
		goto out;
	}
	copy_highpage(folio_page(folio, 0), folio_file_page(from, folio->index));
	folio_put(from);
	for (size_t i = 0; i < PAGE_SIZE && !ret; i += SLIDE_PAGE_SIZE)
		ret = slide_page_at(region, folio_address(folio) + i, folio_pos(folio) + i);
	flush_dcache_folio(folio);
out:
	folio_end_read(folio, !ret);
	return ret;
}

static const struct address_space_operations region_aops = {
	.read_folio	= region_read_folio,
	.dirty_folio	= noop_dirty_folio,
};

static int region_release(struct inode *inode, struct file *file)
{
	struct region *region = file->private_data;

	mutex_lock(&regions_lock);
	list_del(&region->list);
	mutex_unlock(&regions_lock);
	free_region(region);
	return 0;
}

static const struct file_operations region_fops = {
	.mmap_prepare	= generic_file_readonly_mmap_prepare,
	.release	= region_release,
};

/* Whether @old can be used by one that asks for @new, with a slide below @max_slide */
static bool same_region(const struct region *old, const struct region *new, u32 max_slide)
{
	if (file_inode(old->file) != file_inode(new->file) ||
	    old->file_size != new->file_size ||
	    !timespec64_equal(&old->file_ctime, &new->file_ctime) ||
	    old->start != new->start || old->nr_ranges != new->nr_ranges ||
	    (max_slide ? old->slide >= max_slide : old->slide))
		return false;
	for (unsigned int i = 0; i < new->nr_ranges; i++) {
		const struct slid_range *a = &old->ranges[i], *b = &new->ranges[i];

		if (a->offset != b->offset || a->size != b->size ||
		    a->info_size != b->info_size || memcmp(a->info, b->info, a->info_size))
			return false;
	}
	return true;
}

/* Returns the file to map, for @new or for one that is the same. @new is used up. */
static struct file *get_region(struct region *new, u32 max_slide)
{
	struct region *region;
	struct inode *inode;
	struct file *file;

	mutex_lock(&regions_lock);
	list_for_each_entry(region, &regions, list) {
		if (!same_region(region, new, max_slide))
			continue;
		/* It can be about to go away */
		file = get_file_active(&region->slid);
		if (!file)
			continue;
		mutex_unlock(&regions_lock);
		free_region(new);
		return file;
	}

	if (max_slide)
		new->slide = ALIGN_DOWN(get_random_u32_below(max_slide),
					max(SZ_16K, PAGE_SIZE));
	file = anon_inode_create_getfile("[darwin-region]", &region_fops, new, O_RDONLY, NULL);
	if (IS_ERR(file)) {
		mutex_unlock(&regions_lock);
		free_region(new);
		return file;
	}
	inode = file_inode(file);
	inode->i_private = new;
	inode->i_flags |= S_NOATIME;
	inode->i_mapping->a_ops = &region_aops;
	i_size_write(inode, new->file_size);
	new->slid = file;
	list_add(&new->list, &regions);
	mutex_unlock(&regions_lock);
	return file;
}

static int read_slide_info(struct file *file, const struct shared_mapping *mappings,
			   unsigned int nr, const struct shared_mapping *of,
			   struct slid_range *range)
{
	const struct shared_mapping *in;
	u64 start = of->slide_info, size = of->slide_info_size;
	struct slide_info *info;
	loff_t pos;
	ssize_t ret;

	if (size < sizeof(*info) || size > MAX_SLIDE_INFO)
		return -EINVAL;
	/* Nothing is mapped yet: find it in the file */
	for (in = mappings; in < mappings + nr; in++)
		if (!(in->prot & VM_PROT_ZF) && start >= in->address &&
		    start - in->address < in->size && size <= in->size - (start - in->address))
			break;
	if (in == mappings + nr)
		return -EFAULT;

	info = kvmalloc(size, GFP_KERNEL_ACCOUNT);
	if (!info)
		return -ENOMEM;
	pos = in->offset + (start - in->address);
	ret = kernel_read(file, info, size, &pos);
	if (ret != size)
		ret = ret < 0 ? ret : -EINVAL;
	else if (info->version != SLIDE_VERSION || info->page_size != SLIDE_PAGE_SIZE ||
		 struct_size(info, first, info->nr_pages) > size)
		ret = -EINVAL;
	if (ret < 0) {
		kvfree(info);
		return ret;
	}
	*range = (struct slid_range){ .offset = of->offset, .size = of->size,
				      .info_size = size, .info = info };
	return 0;
}

static bool is_slid(const struct shared_mapping *mapping)
{
	return mapping->prot & VM_PROT_SLIDE && mapping->slide_info_size && mapping->size;
}

/* Takes a reference on @file, if this works */
static struct region *new_region(struct file *file, const struct shared_mapping *mappings,
				 unsigned int nr)
{
	const struct address_space *mapping = file->f_mapping;
	struct region *region;
	struct kstat stat;
	int ret;

	if (!mapping->a_ops->read_folio && !shmem_mapping(mapping))
		return ERR_PTR(-EINVAL);
	ret = vfs_getattr(&file->f_path, &stat, STATX_CTIME | STATX_SIZE, AT_STATX_SYNC_AS_STAT);
	if (ret)
		return ERR_PTR(ret);
	region = kzalloc_obj(*region, GFP_KERNEL_ACCOUNT);
	if (!region)
		return ERR_PTR(-ENOMEM);
	region->file = get_file(file);
	region->file_size = stat.size;
	region->file_ctime = stat.ctime;
	region->start = mappings[0].address;
	for (unsigned int i = 0; i < nr; i++) {
		if (!is_slid(&mappings[i]))
			continue;
		ret = -EINVAL;
		if (region->nr_ranges < MAX_SLID)
			ret = read_slide_info(file, mappings, nr, &mappings[i],
					      &region->ranges[region->nr_ranges]);
		if (ret) {
			free_region(region);
			return ERR_PTR(ret);
		}
		region->nr_ranges++;
	}
	return region;
}

static int check_mapping(const struct shared_mapping *mapping, u64 slide)
{
	u64 start = mapping->address + slide - REGION_START;

	if (mapping->address < REGION_START || start > REGION_SIZE ||
	    mapping->size > REGION_SIZE - start)
		return -EFAULT;
	if (!PAGE_ALIGNED(mapping->address) || !PAGE_ALIGNED(mapping->offset) ||
	    mapping->offset > MAX_LFS_FILESIZE - REGION_SIZE)
		return -EINVAL;
	return 0;
}

/* Undo the first @nr of them */
static void unmap(const struct shared_mapping *mappings, unsigned int nr, u64 slide)
{
	while (nr--)
		if (mappings[nr].size)
			vm_munmap(mappings[nr].address + slide, mappings[nr].size);
}

static int map(struct file *file, struct file *slid, const struct shared_mapping *mapping,
	       u64 slide)
{
	unsigned long flags = MAP_PRIVATE | MAP_FIXED_NOREPLACE, address, ret;
	unsigned long prot = mapping->prot & (PROT_READ | PROT_WRITE | PROT_EXEC);

	if (!mapping->size)
		return 0;
	address = mapping->address + slide;
	if (mapping->prot & VM_PROT_ZF)
		ret = vm_mmap(NULL, address, mapping->size, prot, flags | MAP_ANONYMOUS, 0);
	else
		ret = vm_mmap(is_slid(mapping) ? slid : file, address, mapping->size, prot, flags,
			      mapping->offset);
	if (!IS_ERR_VALUE(ret))
		return 0;
	/* There is something at this address */
	return ret == -EEXIST ? -ENOMEM : ret;
}

static int map_region(struct file *file, const struct shared_mapping *mappings, unsigned int nr,
		      u32 max_slide)
{
	struct region *region;
	struct file *slid;
	int ret = 0;

	if (!S_ISREG(file_inode(file)->i_mode))
		return -EINVAL;
	if (!(file->f_mode & FMODE_READ))
		return -EPERM;
	region = new_region(file, mappings, nr);
	if (IS_ERR(region))
		return PTR_ERR(region);
	slid = get_region(region, max_slide);
	if (IS_ERR(slid))
		return PTR_ERR(slid);
	region = slid->private_data;

	for (unsigned int i = 0; i < nr; i++) {
		ret = check_mapping(&mappings[i], region->slide) ?:
		      map(file, slid, &mappings[i], region->slide);
		if (ret) {
			unmap(mappings, i, region->slide);
			break;
		}
	}
	fput(slid);
	return ret;
}

/*
 * shared_region_map_and_slide_2_np(uint32_t files_count, const struct shared_file_np *files,
 *				    uint32_t mappings_count,
 *				    const struct shared_file_mapping_slide_np *mappings)
 *
 * Darwin takes a second file, that nothing in macOS 11 gives for ARM64.
 */
s64 darwin_shared_region_map(struct darwin_call *call)
{
	u32 nr_files = call->args[0], nr = call->args[2];
	struct shared_mapping *mappings;
	struct shared_file shared;
	int ret;

	if (!nr_files || !nr)
		return 0;
	if (nr_files > 1 || nr > MAX_MAPPINGS)
		return -KERN_FAILURE;
	if (copy_from_user(&shared, u64_to_user_ptr(call->args[1]), sizeof(shared)))
		return -EFAULT;
	if (shared.nr_mappings > nr)
		return -KERN_FAILURE;
	nr = shared.nr_mappings;
	if (!nr)
		return 0;

	CLASS(fd, f)(shared.fd);
	if (fd_empty(f))
		return -EBADF;
	mappings = vmemdup_array_user(u64_to_user_ptr(call->args[3]), nr, sizeof(*mappings));
	if (IS_ERR(mappings))
		return PTR_ERR(mappings);
	ret = map_region(fd_file(f), mappings, nr,
			 current->flags & PF_RANDOMIZE ? shared.max_slide : 0);
	kvfree(mappings);
	return ret;
}

/*
 * shared_region_check_np(uint64_t *start)
 *
 * Tells where the file is mapped. This is found from the memory of the process, so
 * that it is right after fork and exec.
 */
s64 darwin_shared_region_check(struct darwin_call *call)
{
	struct mm_struct *mm = current->mm;
	const struct region *region;
	struct vm_area_struct *vma;
	u64 start = 0;

	VMA_ITERATOR(vmi, mm, REGION_START);

	if (mmap_read_lock_killable(mm))
		return -EINTR;
	for_each_vma_range(vmi, vma, REGION_START + REGION_SIZE) {
		if (!vma->vm_file || vma->vm_file->f_op != &region_fops)
			continue;
		region = vma->vm_file->private_data;
		start = region->start + region->slide;
		break;
	}
	mmap_read_unlock(mm);
	if (!start)
		return -ENOMEM;
	return put_user(start, (u64 __user *)u64_to_user_ptr(call->args[0]));
}
