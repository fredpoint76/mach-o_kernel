// SPDX-License-Identifier: GPL-2.0
/*
 * The shared region of macOS 11 and later: where the dynamic linker maps the files
 * that have all the libraries of the system, the shared cache. There is one file in
 * macOS 11, and there are several in macOS 14, which are all mapped by one call.
 *
 * The files are made for a given address, and the kernel moves them by a random
 * distance, the slide. The pages with pointers have to be changed for that. This is
 * done when they are first used, from what the file says about them. Programs that
 * map the same files get the same slide, so that they share these pages too: they
 * are the pages of a file that only the kernel knows, which it can drop and make
 * again. Programs map it privately, so what they write is their own.
 *
 * In Darwin, a new program finds the region already mapped if another one did it.
 * Here each program has to map the files, and so to be able to read them. This is
 * why they can belong to anybody.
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
#include <linux/overflow.h>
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
#define REGION_SIZE		0x180000000UL	/* that of macOS 14, which made it larger */

#define MAX_MAPPINGS		1024
#define MAX_FILES		32
#define MAX_SLID		64		/* mappings with pointers */
#define MAX_SLIDE_INFO		(2560 * SZ_1K)
#define MAX_DATA		SZ_1M		/* what does not come from a file */

/* The error that means KERN_FAILURE, where Darwin gives that */
#define KERN_FAILURE		EIO

struct shared_file {
	s32	fd;				/* -1: the memory of the process */
	u32	nr_mappings;
	u32	max_slide;			/* only that of the first one counts */
};

/* Other bits of the protections, next to PROT_* */
#define VM_PROT_ZF		0x10		/* zeroes, not the file */
#define VM_PROT_SLIDE		0x20		/* there are pointers to change */

struct shared_mapping {
	u64	address;
	u64	size;
	u64	offset;				/* in the file, or an address */
	u64	slide_info_size;
	u64	slide_info;			/* its address, once mapped */
	u32	max_prot;
	u32	prot;
};

/*
 * Where the pointers are: for each page, the offset of the first one. Each pointer
 * has the distance to the next one. These are the formats for arm64e, version 3 for
 * macOS 11 and version 5 for macOS 14, whose pointers can also ask for a signature.
 * They do not get one: this is for programs that run without the keys, where the
 * instructions that check a signature do nothing.
 */
#define SLIDE_VERSION_3		3
#define SLIDE_VERSION_5		5
#define SLIDE_PAGE_SIZE_3	SZ_4K
#define SLIDE_PAGE_SIZE_5	SZ_16K
#define SLIDE_NO_POINTER	0xffff

struct slide_info {
	u32	version;
	u32	page_size;
	u32	nr_pages;
	u32	pad;
	u64	base;				/* what offsets are relative to */
	u16	first[];
};

#define POINTER_SIGNED		BIT_ULL(63)

/* Version 3: only the signed pointers are offsets, of 32 bits */
#define POINTER3_BIND		BIT_ULL(62)
#define POINTER3_NEXT		GENMASK_ULL(61, 51)	/* in units of 8 bytes */
#define POINTER3_HIGH		GENMASK_ULL(50, 43)	/* the 8 bits at the top */
#define POINTER3_LOW		GENMASK_ULL(42, 0)

/* Version 5: all of them are offsets */
#define POINTER5_NEXT		GENMASK_ULL(62, 52)
#define POINTER5_HIGH		GENMASK_ULL(41, 34)
#define POINTER5_LOW		GENMASK_ULL(33, 0)

struct slid_range {
	u64			offset;		/* in the file that programs map */
	u64			size;
	u64			info_size;
	struct slide_info	*info;
};

/* A file that the pages come from, or none */
struct region_file {
	struct file		*file;
	loff_t			size;
	struct timespec64	ctime;
	u64			base;		/* its offset in the one that programs map */
};

struct region {
	struct list_head	list;
	struct file		*slid;		/* the file that programs map */
	u64			start;		/* before the slide */
	u32			slide;
	unsigned int		nr_files;
	unsigned int		nr_ranges;
	struct region_file	files[MAX_FILES];
	struct slid_range	ranges[MAX_SLID];
};

/* What a program asks for, for one file */
struct request {
	struct file			*file;
	const struct shared_mapping	*mappings;
	unsigned int			nr;
};

static DEFINE_MUTEX(regions_lock);
static LIST_HEAD(regions);

static void free_region(struct region *region)
{
	for (unsigned int i = 0; i < region->nr_ranges; i++)
		kvfree(region->ranges[i].info);
	for (unsigned int i = 0; i < region->nr_files; i++)
		if (region->files[i].file)
			fput(region->files[i].file);
	kfree(region);
}

static int slide_page(void *page, u32 next, const struct slide_info *info, u32 slide)
{
	u32 at = 0;
	u64 value;

	do {
		at += next;
		if (at > info->page_size - sizeof(value))
			return -EIO;
		value = get_unaligned((u64 *)(page + at));
		if (info->version == SLIDE_VERSION_5) {
			next = FIELD_GET(POINTER5_NEXT, value);
			if (value & POINTER_SIGNED)
				value = info->base + (value & POINTER5_LOW);
			else
				value = (FIELD_GET(POINTER5_HIGH, value) << 56) +
					info->base + (value & POINTER5_LOW);
		} else {
			if (value & POINTER3_BIND)
				return -EIO;
			next = FIELD_GET(POINTER3_NEXT, value);
			if (value & POINTER_SIGNED)
				value = info->base + lower_32_bits(value);
			else
				value = FIELD_GET(POINTER3_HIGH, value) << 56 |
					(value & POINTER3_LOW);
		}
		put_unaligned(value + slide, (u64 *)(page + at));
		next *= sizeof(value);
	} while (next);
	return 0;
}

/* @page is a page of memory, at @offset in the file that programs map */
static int slide_pages(const struct region *region, void *page, u64 offset)
{
	const struct slid_range *range = region->ranges;
	const struct slide_info *info;
	unsigned int i;
	u64 index;
	int ret;

	for (i = 0; i < region->nr_ranges; i++, range++)
		if (offset >= range->offset && offset - range->offset < range->size)
			break;
	if (i == region->nr_ranges)
		return 0;

	info = range->info;
	index = (offset - range->offset) / info->page_size;
	for (u32 at = 0; at < PAGE_SIZE; at += info->page_size, index++) {
		if (index >= info->nr_pages)
			return offset - range->offset + at < range->size ? -EIO : 0;
		if (info->first[index] == SLIDE_NO_POINTER)
			continue;
		ret = slide_page(page + at, info->first[index], info, region->slide);
		if (ret)
			return ret;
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
	const struct region_file *in = region->files;
	u64 offset = folio_pos(folio);
	struct folio *from;
	int ret;

	while (!in->file || offset - in->base >= in->size)
		in++;
	from = read_file(in->file, (offset - in->base) >> PAGE_SHIFT);
	if (IS_ERR(from)) {
		ret = PTR_ERR(from);
		goto out;
	}
	copy_highpage(folio_page(folio, 0),
		      folio_file_page(from, (offset - in->base) >> PAGE_SHIFT));
	folio_put(from);
	ret = slide_pages(region, folio_address(folio), offset);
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
	if (old->start != new->start || old->nr_files != new->nr_files ||
	    old->nr_ranges != new->nr_ranges ||
	    (max_slide ? old->slide >= max_slide : old->slide))
		return false;
	for (unsigned int i = 0; i < new->nr_files; i++) {
		const struct region_file *a = &old->files[i], *b = &new->files[i];

		if (!a->file != !b->file)
			return false;
		if (a->file && (file_inode(a->file) != file_inode(b->file) ||
				a->size != b->size || !timespec64_equal(&a->ctime, &b->ctime)))
			return false;
	}
	for (unsigned int i = 0; i < new->nr_ranges; i++) {
		const struct slid_range *a = &old->ranges[i], *b = &new->ranges[i];

		if (a->offset != b->offset || a->size != b->size ||
		    a->info_size != b->info_size || memcmp(a->info, b->info, a->info_size))
			return false;
	}
	return true;
}

/* Returns the file to map, for @new or for one that is the same. @new is used up. */
static struct file *get_region(struct region *new, u64 size, u32 max_slide)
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
	i_size_write(inode, size);
	new->slid = file;
	list_add(&new->list, &regions);
	mutex_unlock(&regions_lock);
	return file;
}

static bool good_slide_info(const struct slide_info *info, u64 size)
{
	if (struct_size(info, first, info->nr_pages) > size)
		return false;
	if (info->version == SLIDE_VERSION_3)
		return info->page_size == SLIDE_PAGE_SIZE_3;
	/* The pointers are followed inside one page of memory */
	return info->version == SLIDE_VERSION_5 && info->page_size == SLIDE_PAGE_SIZE_5 &&
	       info->page_size <= PAGE_SIZE;
}

static struct slide_info *read_slide_info(const struct request *request,
					  const struct shared_mapping *of)
{
	const struct shared_mapping *in, *end = request->mappings + request->nr;
	u64 start = of->slide_info, size = of->slide_info_size;
	struct slide_info *info;
	loff_t pos;
	ssize_t ret;

	if (size < sizeof(*info) || size > MAX_SLIDE_INFO)
		return ERR_PTR(-EINVAL);
	/* Nothing is mapped yet: find it in the file */
	for (in = request->mappings; in < end; in++)
		if (!(in->prot & VM_PROT_ZF) && start >= in->address &&
		    start - in->address < in->size && size <= in->size - (start - in->address))
			break;
	if (in == end)
		return ERR_PTR(-EFAULT);

	info = kvmalloc(size, GFP_KERNEL_ACCOUNT);
	if (!info)
		return ERR_PTR(-ENOMEM);
	pos = in->offset + (start - in->address);
	ret = kernel_read(request->file, info, size, &pos);
	if (ret == size && good_slide_info(info, size))
		return info;
	kvfree(info);
	return ERR_PTR(ret < 0 ? ret : -EINVAL);
}

static bool is_slid(const struct shared_mapping *mapping)
{
	return mapping->prot & VM_PROT_SLIDE && mapping->slide_info_size && mapping->size;
}

static int add_ranges(struct region *region, const struct request *request,
		      const struct region_file *file)
{
	const struct shared_mapping *mapping = request->mappings;
	struct slide_info *info;

	for (unsigned int i = 0; i < request->nr; i++, mapping++) {
		if (!is_slid(mapping))
			continue;
		/* What comes after is the next file */
		if (region->nr_ranges == MAX_SLID || !PAGE_ALIGNED(mapping->offset) ||
		    mapping->offset > file->size ||
		    mapping->size > PAGE_ALIGN(file->size) - mapping->offset)
			return -EINVAL;
		info = read_slide_info(request, mapping);
		if (IS_ERR(info))
			return PTR_ERR(info);
		region->ranges[region->nr_ranges++] = (struct slid_range){
			.offset = file->base + mapping->offset, .size = mapping->size,
			.info_size = mapping->slide_info_size, .info = info,
		};
	}
	return 0;
}

/* Takes a reference on the files, and gives the size of all of them */
static struct region *new_region(const struct request *requests, unsigned int nr, u64 *size)
{
	struct region *region;
	struct kstat stat;
	int ret;

	region = kzalloc_obj(*region, GFP_KERNEL_ACCOUNT);
	if (!region)
		return ERR_PTR(-ENOMEM);
	region->start = requests[0].mappings[0].address;
	*size = 0;
	for (unsigned int i = 0; i < nr; i++) {
		struct region_file *to = &region->files[region->nr_files++];
		struct file *file = requests[i].file;

		if (!file)
			continue;
		ret = vfs_getattr(&file->f_path, &stat, STATX_CTIME | STATX_SIZE,
				  AT_STATX_SYNC_AS_STAT);
		if (ret)
			goto fail;
		*to = (struct region_file){ .file = get_file(file), .size = stat.size,
					    .ctime = stat.ctime, .base = *size };
		ret = -EINVAL;
		if (check_add_overflow(*size, PAGE_ALIGN(stat.size), size) ||
		    *size > MAX_LFS_FILESIZE)
			goto fail;
		ret = add_ranges(region, &requests[i], to);
		if (ret)
			goto fail;
	}
	return region;
fail:
	free_region(region);
	return ERR_PTR(ret);
}

static int check_mapping(const struct shared_mapping *mapping, bool data, u64 slide)
{
	u64 start = mapping->address + slide - REGION_START;

	if (mapping->address < REGION_START || start > REGION_SIZE ||
	    mapping->size > REGION_SIZE - start)
		return -EFAULT;
	if (!PAGE_ALIGNED(mapping->address))
		return -EINVAL;
	if (data)
		return PAGE_ALIGNED(mapping->size) && mapping->size <= MAX_DATA ? 0 : -EINVAL;
	if (!PAGE_ALIGNED(mapping->offset) || mapping->offset > MAX_LFS_FILESIZE - REGION_SIZE)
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

/* @file is none for zeroes */
static int map(struct file *file, u64 offset, const struct shared_mapping *mapping, u64 slide)
{
	unsigned long flags = MAP_PRIVATE | MAP_FIXED_NOREPLACE, ret;
	unsigned long prot = mapping->prot & (PROT_READ | PROT_WRITE | PROT_EXEC);

	if (!file)
		flags |= MAP_ANONYMOUS;
	ret = vm_mmap(file, mapping->address + slide, mapping->size, prot, flags, offset);
	if (!IS_ERR_VALUE(ret))
		return 0;
	/* There is something at this address */
	return ret == -EEXIST ? -ENOMEM : ret;
}

/* The dynamic linker of macOS 14 writes there where the files are */
static int map_data(const struct shared_mapping *mapping, u64 slide)
{
	void *data = vmemdup_user(u64_to_user_ptr(mapping->offset), mapping->size);
	int ret;

	if (IS_ERR(data))
		return PTR_ERR(data);
	ret = map(NULL, 0, mapping, slide);
	/* The process may not have the right to write */
	if (!ret && access_process_vm(current, mapping->address + slide, data, mapping->size,
				      FOLL_WRITE | FOLL_FORCE) != mapping->size) {
		unmap(mapping, 1, slide);
		ret = -EFAULT;
	}
	kvfree(data);
	return ret;
}

static int map_file(const struct request *request, const struct region *region,
		    const struct region_file *file)
{
	const struct shared_mapping *mapping = request->mappings;
	int ret;

	for (unsigned int i = 0; i < request->nr; i++, mapping++) {
		ret = check_mapping(mapping, !request->file, region->slide);
		if (ret || !mapping->size)
			;
		else if (!request->file)
			ret = map_data(mapping, region->slide);
		else if (mapping->prot & VM_PROT_ZF)
			ret = map(NULL, 0, mapping, region->slide);
		else if (is_slid(mapping))
			ret = map(region->slid, file->base + mapping->offset, mapping,
				  region->slide);
		else
			ret = map(request->file, mapping->offset, mapping, region->slide);
		if (ret) {
			unmap(request->mappings, i, region->slide);
			return ret;
		}
	}
	return 0;
}

static int map_region(const struct request *requests, unsigned int nr, u32 max_slide)
{
	struct region *region;
	struct file *slid;
	int ret = 0;
	u64 size;

	region = new_region(requests, nr, &size);
	if (IS_ERR(region))
		return PTR_ERR(region);
	slid = get_region(region, size, max_slide);
	if (IS_ERR(slid))
		return PTR_ERR(slid);
	region = slid->private_data;

	for (unsigned int i = 0; i < nr; i++) {
		ret = map_file(&requests[i], region, &region->files[i]);
		if (!ret)
			continue;
		while (i--)
			unmap(requests[i].mappings, requests[i].nr, region->slide);
		break;
	}
	fput(slid);
	return ret;
}

static int check_file(const struct file *file)
{
	const struct address_space *mapping = file->f_mapping;

	if (!S_ISREG(file_inode(file)->i_mode))
		return -EINVAL;
	if (!(file->f_mode & FMODE_READ))
		return -EPERM;
	if (!mapping->a_ops->read_folio && !shmem_mapping(mapping))
		return -EINVAL;
	return 0;
}

/* Fills in @requests, without the files that have no mapping, and returns their number */
static int get_requests(struct request *requests, const struct shared_file *files,
			unsigned int nr_files, const struct shared_mapping *mappings,
			unsigned int nr_mappings)
{
	int nr = 0, ret;

	for (; nr_files--; files++) {
		struct file *file = NULL;

		if (files->nr_mappings > nr_mappings) {
			ret = -KERN_FAILURE;
			goto fail;
		}
		if (!files->nr_mappings)
			continue;
		if (files->fd == -1) {
			ret = files->nr_mappings == 1 ? 0 : -EINVAL;
		} else {
			file = fget(files->fd);
			ret = file ? check_file(file) : -EBADF;
		}
		requests[nr++] = (struct request){ file, mappings, files->nr_mappings };
		if (ret)
			goto fail;
		mappings += files->nr_mappings;
		nr_mappings -= files->nr_mappings;
	}
	return nr;
fail:
	while (nr--)
		if (requests[nr].file)
			fput(requests[nr].file);
	return ret;
}

/*
 * shared_region_map_and_slide_2_np(uint32_t files_count, const struct shared_file_np *files,
 *				    uint32_t mappings_count,
 *				    const struct shared_file_mapping_slide_np *mappings)
 */
s64 darwin_shared_region_map(struct darwin_call *call)
{
	u32 nr_files = call->args[0], nr_mappings = call->args[2];
	struct request *requests __free(kfree) = NULL;
	struct shared_mapping *mappings;
	struct shared_file *files;
	int nr, ret;

	if (!nr_files || !nr_mappings)
		return 0;
	if (nr_files > MAX_FILES || nr_mappings > MAX_MAPPINGS)
		return -KERN_FAILURE;
	requests = kmalloc_objs(*requests, nr_files);
	if (!requests)
		return -ENOMEM;
	files = memdup_array_user(u64_to_user_ptr(call->args[1]), nr_files, sizeof(*files));
	if (IS_ERR(files))
		return PTR_ERR(files);
	mappings = vmemdup_array_user(u64_to_user_ptr(call->args[3]), nr_mappings,
				      sizeof(*mappings));
	if (IS_ERR(mappings)) {
		kfree(files);
		return PTR_ERR(mappings);
	}

	nr = get_requests(requests, files, nr_files, mappings, nr_mappings);
	ret = nr;
	if (nr > 0) {
		ret = map_region(requests, nr,
				 current->flags & PF_RANDOMIZE ? files[0].max_slide : 0);
		while (nr--)
			if (requests[nr].file)
				fput(requests[nr].file);
	}
	kvfree(mappings);
	kfree(files);
	return ret;
}

/*
 * shared_region_check_np(uint64_t *start)
 *
 * Tells where the files are mapped. This is found from the memory of the process, so
 * that it is right after fork and exec. Without an address, this takes the region
 * away from the process.
 */
s64 darwin_shared_region_check(struct darwin_call *call)
{
	struct mm_struct *mm = current->mm;
	const struct region *region;
	struct vm_area_struct *vma;
	u64 start = 0;

	VMA_ITERATOR(vmi, mm, REGION_START);

	/* The process gives up map_with_linking_np(), that nobody has here */
	if (call->args[0] == U64_MAX)
		return 0;
	if (!call->args[0])
		return vm_munmap(REGION_START, REGION_SIZE);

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
