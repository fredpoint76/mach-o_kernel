// SPDX-License-Identifier: GPL-2.0
/*
 * linux/fs/mach-o/binfmt.c
 *
 * These are the functions used to load Mach-O format executables as used
 * on Mac OS X and Darwin machines.
 *
 * Copyright (C) 2006, Kyle Moffett <mrmacman_g4@mac.com>
 * Copyright (C) 2008, Frederic Point <fredpoint@gmail.com>
 *
 * Designed from public documentation and Darwin sources as well as the Linux
 * ELF loader by Eric Youngdale (ericy@cais.com).
 */

#include <linux/module.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/overflow.h>
#include <linux/personality.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "debug.h"
#include "cpus.h"
#include "headers.h"
#include "files.h"
#include "loadcmds.h"
#include "arch.h"

bool macho_debug;
module_param_named(debug, macho_debug, bool, 0644);
MODULE_PARM_DESC(debug, "Log every step of Mach-O loading");

/* So that the module can also be built for Linux 6.12 (Debian 13) */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 17, 0)
static inline bool can_mmap_file(struct file *file)
{
	return file->f_op->mmap;
}
#endif

/* Load commands are read in one go: refuse more than 1MB of them */
#define MACHO_MAX_CMD_SIZE	(1U << 20)

/* An architecture list never needs more than a page */
#define MAX_ARCH_COUNT		(PAGE_SIZE / sizeof(struct macho_fat_arch))

/*
 * Lowest address reserved for __PAGEZERO. Everything below is already
 * unreachable with the default vm.mmap_min_addr.
 */
#define MACHO_GUARD_MIN		0x10000UL

/* Linux keeps the last pages of a 32-bit address space for itself */
#define MACHO_VM_MAX_32		0xffffe000UL

/* What we need to know about an image before we can map it */
struct macho_image {
	unsigned long	arch_offset;	/* of this architecture in the file */
	u32		cpu_type;
	u32		cpu_subtype;
	bool		is64;
	bool		exec_stack;
	u32		cmd_count;
	u32		cmd_size;
	void		*cmds;		/* all the load commands */
	bool		has_entry;	/* LC_UNIXTHREAD */
	bool		has_main;	/* LC_MAIN, only dyld can use it */
	u64		entry;
	bool		has_header;	/* a segment maps the Mach-O header */
	u64		header;		/* its address */
	const char	*dyld;		/* points into cmds */
};

/* A segment load command, 32-bit or 64-bit */
struct macho_segment {
	char	name[17];
	u64	vm_addr;
	u64	vm_size;
	u64	file_off;
	u64	file_size;
	u32	prot_max;
	u32	prot_init;
};

static int load_macho_binary(struct linux_binprm *bprm);

/* Mach-O binary format */
static struct linux_binfmt binfmt_macho = {
	.module		= THIS_MODULE,
	.load_binary	= load_macho_binary,
};

static void macho_show_vma(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	VMA_ITERATOR(vmi, mm, 0);

	if (!macho_debug)
		return;

	macho_dbg("Mapping :\n");
	mmap_read_lock(mm);
	for_each_vma(vmi, vma)
		macho_dbg("      %08lx-%08lx %c%c%c%c %08lx\n",
			vma->vm_start,
			vma->vm_end,
			vma->vm_flags & VM_READ ? 'r' : '-',
			vma->vm_flags & VM_WRITE ? 'w' : '-',
			vma->vm_flags & VM_EXEC ? 'x' : '-',
			vma->vm_flags & VM_MAYSHARE ? 's' : 'p',
			vma->vm_pgoff << PAGE_SHIFT);
	mmap_read_unlock(mm);
}

/* Read exactly len bytes, a short file is not a valid executable */
static int macho_read(struct file *file, void *buf, size_t len, loff_t pos)
{
	ssize_t ret = kernel_read(file, buf, len, &pos);

	if (ret < 0)
		return ret;
	return ret == len ? 0 : -ENOEXEC;
}

/*
 * Read Mach-O file headers to find out where our architecture-specific
 * portion is. Unless cpu_type is 0, no other CPU type will do.
 */
static int macho_find_arch(struct file *file, u32 cpu_type,
			   unsigned long *offset)
{
	struct macho_fat_header header;
	unsigned int best_pref = 0;
	struct macho_fat_arch *archs;
	unsigned long arch_count, i;
	int err;

	/* Without a FAT (multi-arch binary) header just assume no offset */
	*offset = 0;
	err = macho_read(file, &header, sizeof(header), 0);
	if (err)
		return err;
	if (header.magic != MACHO_FAT_MAGIC)
		return 0;

	/*
	 * Java class files share this magic. Their version number is read as
	 * the arch count here, and no entry will match a CPU type.
	 */
	arch_count = min_t(unsigned long, be32_to_cpu(header.arch_count),
			   MAX_ARCH_COUNT);
	if (!arch_count)
		return -ENOEXEC;

	archs = kmalloc_array(arch_count, sizeof(*archs), GFP_KERNEL);
	if (!archs)
		return -ENOMEM;

	err = macho_read(file, archs, arch_count * sizeof(*archs),
			 sizeof(header));
	if (err)
		goto out;

	/*
	 * Iterate over the architecture list looking for the most-preferred
	 * arch.  NOTE:  An architecture with a preference of 0 is not
	 * compatible with the current CPU.
	 */
	for (i = 0; i < arch_count; i++) {
		unsigned int pref;

		if (cpu_type && be32_to_cpu(archs[i].cpu_type) != cpu_type)
			continue;
		pref = macho_check_cpu(be32_to_cpu(archs[i].cpu_type),
				       be32_to_cpu(archs[i].cpu_subtype));
		if (best_pref < pref) {
			best_pref = pref;
			*offset = be32_to_cpu(archs[i].offset);
		}
	}

	if (!best_pref || !*offset) {
		macho_dbg("No compatible binaries in Mach-O FAT binary\n");
		err = -ENOEXEC;
	}
out:
	kfree(archs);
	return err;
}

/* Read a segment load command into a common format for 32 and 64 bits */
static bool macho_get_segment(const struct macho_loadcmd_hdr *hdr,
			      struct macho_segment *seg)
{
	const union macho_loadcmd *lc = (const void *)hdr;

#define MACHO_COPY_SEGMENT(_s) do {				\
	memcpy(seg->name, (_s).name, sizeof((_s).name));	\
	seg->vm_addr	= (_s).vm_addr;				\
	seg->vm_size	= (_s).vm_size;				\
	seg->file_off	= (_s).file_off;			\
	seg->file_size	= (_s).file_size;			\
	seg->prot_max	= (_s).prot_max;			\
	seg->prot_init	= (_s).prot_init;			\
} while (0)
	if (hdr->cmd == MACHO_LC(SEGMENT64))
		MACHO_COPY_SEGMENT(lc->segment64);
	else if (hdr->cmd == MACHO_LC(SEGMENT32))
		MACHO_COPY_SEGMENT(lc->segment32);
	else
		return false;
#undef MACHO_COPY_SEGMENT

	/* Names are not terminated when they use all the 16 bytes */
	seg->name[16] = '\0';
	return true;
}

/* __PAGEZERO: no access at all, nothing in the file */
static bool macho_is_guard(const struct macho_segment *seg)
{
	return !seg->vm_addr && !seg->file_size && !seg->prot_init;
}

/* Check all that can be checked before the old program is gone */
static int macho_check_segment(const struct macho_image *img,
			       const struct macho_segment *seg)
{
	u64 vm_max = img->is64 ? TASK_SIZE_MAX :
				 min_t(u64, TASK_SIZE_MAX, MACHO_VM_MAX_32);
	u64 vm_end, file_end;

	macho_dbg("    => Segment %s:\n", seg->name);
	macho_dbg("         vm_addr    0x%llx\n", seg->vm_addr);
	macho_dbg("         vm_size    0x%llx\n", seg->vm_size);
	macho_dbg("         file_off   0x%llx (+ 0x%lx)\n", seg->file_off,
				img->arch_offset);
	macho_dbg("         file_size  0x%llx\n", seg->file_size);
	macho_dbg("         prot_max   %u\n", seg->prot_max);
	macho_dbg("         prot_init  %u\n", seg->prot_init);

	if (check_add_overflow(seg->vm_addr, seg->vm_size, &vm_end) ||
	    check_add_overflow(seg->file_off, seg->file_size, &file_end) ||
	    check_add_overflow(file_end, img->arch_offset, &file_end) ||
	    file_end > LONG_MAX || vm_end > vm_max)
		return -ENOEXEC;

	if (seg->file_size > seg->vm_size)
		return -ENOEXEC;

	if (offset_in_page(seg->vm_addr) ||
	    offset_in_page(seg->file_off + img->arch_offset)) {
		macho_dbg("Segment is not aligned on %lu bytes\n", PAGE_SIZE);
		return -ENOEXEC;
	}
	return 0;
}

/*
 * Get the program counter out of a LC_UNIXTHREAD command: a list of
 * { flavor, count, state[count] }, counted in 32-bit words.
 */
static int macho_check_thread(struct macho_image *img,
			      const struct macho_loadcmd_hdr *hdr)
{
	const u32 *word = (const void *)(hdr + 1);
	u32 left = (hdr->size - sizeof(*hdr)) / sizeof(*word);

	while (left >= 2) {
		u32 flavor = word[0], count = word[1];
		u64 sp;

		word += 2;
		left -= 2;
		if (count > left)
			return -ENOEXEC;

		if (macho_arch_thread(img->cpu_type, flavor, word, count,
				      &img->entry, &sp)) {
			/* A stack at a fixed address is not supported */
			if (img->has_entry || sp)
				return -ENOEXEC;
			img->has_entry = true;
		}
		word += count;
		left -= count;
	}
	return img->has_entry ? 0 : -ENOEXEC;
}

#define macho_for_each_cmd(img, hdr, i)					\
	for ((i) = 0, (hdr) = (img)->cmds; (i) < (img)->cmd_count;	\
	     (i)++, (hdr) = (void *)(hdr) + (hdr)->size)

/* Validate every load command, and pick what is needed to start */
static int macho_check_cmds(struct macho_image *img)
{
	const void *end = img->cmds + img->cmd_size;
	const struct macho_loadcmd_hdr *hdr;
	struct macho_segment seg;
	int err;
	u32 i;

	macho_for_each_cmd(img, hdr, i) {
		size_t left = end - (const void *)hdr;
		size_t min_size = sizeof(*hdr);

		if (left < sizeof(*hdr))
			return -ENOEXEC;

		macho_check_loadcmd(hdr->cmd);

		if (hdr->cmd == MACHO_LC(SEGMENT32))
			min_size = sizeof(struct macho_loadcmd_segment32);
		else if (hdr->cmd == MACHO_LC(SEGMENT64))
			min_size = sizeof(struct macho_loadcmd_segment64);
		else if (hdr->cmd == MACHO_LC(REF_DYLD))
			min_size = sizeof(struct macho_loadcmd_dyld);

		if (hdr->size & 3 || hdr->size < min_size || hdr->size > left) {
			macho_dbg("Invalid size for load command %u: %u\n",
				  i, hdr->size);
			return -ENOEXEC;
		}

		switch (hdr->cmd) {
		case MACHO_LC(SEGMENT32):
		case MACHO_LC(SEGMENT64):
			if ((hdr->cmd == MACHO_LC(SEGMENT64)) != img->is64)
				return -ENOEXEC;
			macho_get_segment(hdr, &seg);
			err = macho_check_segment(img, &seg);
			if (err)
				return err;
			if (!img->has_header && !seg.file_off && seg.file_size) {
				img->has_header = true;
				img->header = seg.vm_addr;
			}
			break;
		case MACHO_LC(THREAD):
			err = macho_check_thread(img, hdr);
			if (err)
				return err;
			break;
		case MACHO_LC(MAIN):
			img->has_main = true;
			break;
		case MACHO_LC(REF_DYLD):
			img->dyld = macho_loadcmd_varstr_get(
				(const struct macho_loadcmd_dyld *)hdr, path);
			if (!img->dyld)
				return -ENOEXEC;
			break;
		}
	}
	return 0;
}

/*
 * Read and check the headers of the image for our architecture. With main, the
 * file is the dynamic linker of this program.
 */
static int macho_read_image(struct file *file, struct macho_image *img,
			    const struct macho_image *main)
{
	union {
		/* The first 4 bytes of either header are the magic */
		__u32 magic;
		struct macho_mach32_header mach32;
		struct macho_mach64_header mach64;
	} header;
	loff_t pos;
	int err;

	err = macho_find_arch(file, main ? main->cpu_type : 0,
			      &img->arch_offset);
	if (err)
		return err;

	/* The fields we use line up between 32-bit and 64-bit headers */
	err = macho_read(file, &header, sizeof(header), img->arch_offset);
	if (err)
		return err;

	if (header.magic == MACHO_MACH32_CIGAM ||
	    header.magic == MACHO_MACH64_CIGAM) {
		macho_dbg("Wrong endianness in Mach-O file\n");
		return -ENOEXEC;
	}

	if (header.magic != MACHO_MACH32_MAGIC &&
	    header.magic != MACHO_MACH64_MAGIC)
		return -ENOEXEC;

	img->is64 = header.magic == MACHO_MACH64_MAGIC;
	img->cpu_type = header.mach32.cpu_type;
	img->cpu_subtype = header.mach32.cpu_subtype;
	if (img->is64 != !!(img->cpu_type & MACHO_CPU_ABI64) ||
	    (main && img->cpu_type != main->cpu_type) ||
	    !macho_check_cpu(header.mach32.cpu_type,
			     header.mach32.cpu_subtype)) {
		macho_dbg("Wrong architecture in Mach-O file\n");
		return -ENOEXEC;
	}

	if (!macho_check_file(header.mach32.filetype, header.mach32.flags) &&
	    !main) {
		macho_dbg("Attempted to execute nonexecutable Mach-O file\n");
		return -ENOEXEC;
	}
	if (main && header.mach32.filetype != MACHO_FILE_TYPE_DYLD) {
		macho_dbg("%s is not a dynamic linker\n", main->dyld);
		return -ENOEXEC;
	}
	img->exec_stack = header.mach32.flags & BIT(MACHO_FILE_FLAG_EXECSTACK);

	img->cmd_count = header.mach32.cmd_count;
	img->cmd_size  = header.mach32.cmd_size;
	if (!img->cmd_size || img->cmd_size > MACHO_MAX_CMD_SIZE) {
		macho_dbg("Bad size of load commands: %u\n", img->cmd_size);
		return -ENOEXEC;
	}

	img->cmds = kvmalloc(img->cmd_size, GFP_KERNEL);
	if (!img->cmds)
		return -ENOMEM;

	pos = img->arch_offset + (img->is64 ? sizeof(header.mach64)
					    : sizeof(header.mach32));
	err = macho_read(file, img->cmds, img->cmd_size, pos);
	if (err)
		return err;

	return macho_check_cmds(img);
}

/* fixed is MAP_FIXED_NOREPLACE, or MAP_FIXED over a range already reserved */
static int macho_map(struct file *file, unsigned long addr, unsigned long len,
		     int prot, unsigned long off, unsigned long fixed)
{
	unsigned long flags = MAP_PRIVATE | fixed;
	unsigned long ret;

	if (!len)
		return 0;
	if (!file)
		flags |= MAP_ANONYMOUS;

	ret = vm_mmap(file, addr, len, prot, flags, off);
	macho_dbg("           MAP 0x%08lx - 0x%08lx: %ld\n", addr, addr + len,
		  IS_ERR_VALUE(ret) ? (long)ret : 0L);
	if (ret == -EPERM)
		pr_warn_ratelimited("binfmt_mach-o: %s: mapping at 0x%lx refused, see vm.mmap_min_addr\n",
				    current->comm, addr);
	return IS_ERR_VALUE(ret) ? (int)ret : 0;
}

static int macho_map_segment(struct file *file, const struct macho_image *img,
			     const struct macho_segment *seg,
			     unsigned long slide, unsigned long fixed)
{
	unsigned long addr = seg->vm_addr + slide;
	unsigned long file_len = PAGE_ALIGN(seg->file_size);
	unsigned long vm_len = PAGE_ALIGN(seg->vm_size);
	int prot = 0;
	int err;

	if (macho_is_guard(seg)) {
		if (vm_len <= MACHO_GUARD_MIN)
			return 0;
		return macho_map(NULL, MACHO_GUARD_MIN,
				 vm_len - MACHO_GUARD_MIN, PROT_NONE, 0, fixed);
	}

	if (seg->prot_init & MACHO_PERM_R)
		prot |= PROT_READ;
	if (seg->prot_init & MACHO_PERM_W)
		prot |= PROT_WRITE;
	if (seg->prot_init & MACHO_PERM_X)
		prot |= PROT_EXEC;

	err = macho_map(file, addr, file_len, prot,
			seg->file_off + img->arch_offset, fixed);
	if (err)
		return err;

	/* What the file does not provide reads as zeroes */
	if (prot & PROT_WRITE && file_len != seg->file_size &&
	    clear_user((void __user *)addr + seg->file_size,
		       file_len - seg->file_size))
		return -EFAULT;

	return macho_map(NULL, addr + file_len, vm_len - file_len, prot, 0,
			 fixed);
}

static int macho_map_image(struct file *file, const struct macho_image *img)
{
	struct mm_struct *mm = current->mm;
	const struct macho_loadcmd_hdr *hdr;
	struct macho_segment seg;
	unsigned long end;
	int err;
	u32 i;

	mm->start_code = mm->end_code = 0;
	mm->start_data = mm->end_data = 0;
	mm->start_brk = mm->brk = 0;

	macho_for_each_cmd(img, hdr, i) {
		if (!macho_get_segment(hdr, &seg))
			continue;

		err = macho_map_segment(file, img, &seg, 0,
					MAP_FIXED_NOREPLACE);
		if (err)
			return err;

		end = seg.vm_addr + seg.vm_size;
		if (seg.prot_init & MACHO_PERM_X && !mm->end_code) {
			mm->start_code = seg.vm_addr;
			mm->end_code = end;
		} else if (seg.prot_init & MACHO_PERM_W && !mm->end_data) {
			mm->start_data = seg.vm_addr;
			mm->end_data = end;
		}
		if (PAGE_ALIGN(end) > mm->brk)
			mm->start_brk = mm->brk = PAGE_ALIGN(end);
	}
	return 0;
}

/*
 * Debuggers, and dyld itself, ask the kernel where dyld keeps the list of the
 * libraries: that is a section of its own.
 */
static void macho_find_dyld_info(const struct macho_loadcmd_hdr *hdr,
				 const struct macho_segment *seg,
				 unsigned long slide)
{
	const union macho_loadcmd *lc = (const void *)hdr;
	static const char name[] = "__all_image_info";	/* 16 bytes and a NUL */
	u32 i, count;

	if (strcmp(seg->name, "__DATA") && strcmp(seg->name, "__DATA_DIRTY"))
		return;

	if (hdr->cmd == MACHO_LC(SEGMENT64)) {
		const struct macho_loadcmd_section64 *sect =
			(const void *)(&lc->segment64 + 1);

		count = min_t(u32, lc->segment64.sect_count,
			      (hdr->size - sizeof(lc->segment64)) / sizeof(*sect));
		for (i = 0; i < count; i++)
			if (!strncmp(sect[i].name, name, sizeof(sect[i].name)))
				macho_set_dyld_info(sect[i].vm_addr + slide,
						    sect[i].vm_size);
	} else {
		const struct macho_loadcmd_section32 *sect =
			(const void *)(&lc->segment32 + 1);

		count = min_t(u32, lc->segment32.sect_count,
			      (hdr->size - sizeof(lc->segment32)) / sizeof(*sect));
		for (i = 0; i < count; i++)
			if (!strncmp(sect[i].name, name, sizeof(sect[i].name)))
				macho_set_dyld_info(sect[i].vm_addr + slide,
						    sect[i].vm_size);
	}
}

/*
 * Map the dynamic linker at the address it was linked for or, if something is
 * there already, anywhere else: it relocates itself. Its entry point in img is
 * updated.
 */
static int macho_map_dyld(struct file *file, struct macho_image *img)
{
	const struct macho_loadcmd_hdr *hdr;
	unsigned long start = ULONG_MAX, end = 0, addr, slide;
	struct macho_segment seg;
	int err;
	u32 i;

	macho_for_each_cmd(img, hdr, i) {
		if (!macho_get_segment(hdr, &seg) || macho_is_guard(&seg))
			continue;
		start = min_t(u64, start, seg.vm_addr);
		end = max_t(u64, end, PAGE_ALIGN(seg.vm_addr + seg.vm_size));
	}
	if (start >= end)
		return -ENOEXEC;

	/* Keep the segments together: reserve the whole range first */
	addr = -EINVAL;
	if (start)
		addr = vm_mmap(NULL, start, end - start, PROT_NONE,
			       MAP_PRIVATE | MAP_ANONYMOUS |
			       MAP_FIXED_NOREPLACE, 0);
	if (IS_ERR_VALUE(addr))
		addr = vm_mmap(NULL, 0, end - start, PROT_NONE,
			       MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(addr))
		return addr;

	slide = addr - start;
	macho_dbg("Dynamic linker at 0x%lx, slide 0x%lx\n", addr, slide);

	macho_for_each_cmd(img, hdr, i) {
		if (!macho_get_segment(hdr, &seg) || macho_is_guard(&seg))
			continue;
		err = macho_map_segment(file, img, &seg, slide, MAP_FIXED);
		if (err)
			return err;
		macho_find_dyld_info(hdr, &seg, slide);
	}
	img->entry += slide;
	return 0;
}

/* Write a user pointer or integer, in the word size of the program */
static int macho_put_word(void __user **sp, unsigned long val, bool is64)
{
	int err;

	if (is64)
		err = put_user((u64)val, (u64 __user *)*sp);
	else
		err = put_user((u32)val, (u32 __user *)*sp);
	*sp += is64 ? sizeof(u64) : sizeof(u32);
	return err;
}

/* Write the addresses of count strings, and the NULL which ends the list */
static int macho_put_strings(void __user **sp, unsigned long *str, int count,
			     bool is64)
{
	while (count-- > 0) {
		long len = strnlen_user((void __user *)*str, MAX_ARG_STRLEN);

		if (!len || len > MAX_ARG_STRLEN)
			return -EINVAL;
		if (macho_put_word(sp, *str, is64))
			return -EFAULT;
		*str += len;
	}
	return macho_put_word(sp, 0, is64);
}

#define MACHO_APPLE_MAX		7
#define MACHO_APPLE_SIZE	(PATH_MAX + 512)

/*
 * Since Mac OS X 10.7, more and more strings follow the environment. These are
 * those that the libraries of macOS 11 need, and the path has a name there. They
 * go below bprm->p. Return their number, and their addresses in @addrs.
 */
static int macho_put_apple(struct linux_binprm *bprm,
			   const struct macho_image *img, u64 *addrs)
{
	unsigned long top = bprm->vma->vm_end;
	unsigned long size = PAGE_ALIGN_DOWN(min(rlimit(RLIMIT_STACK), SZ_64M));
	size_t offsets[MACHO_APPLE_MAX], len = 0;
	u64 random[4];
	int i, count = 0, err;
	char *buf;

	buf = kmalloc(MACHO_APPLE_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	get_random_bytes(random, sizeof(random));

#define MACHO_ADD_APPLE(fmt, ...) do {					\
	offsets[count++] = len;						\
	len += scnprintf(buf + len, MACHO_APPLE_SIZE - len, fmt,	\
			 __VA_ARGS__) + 1;				\
} while (0)
	MACHO_ADD_APPLE("executable_path=%s", bprm->filename);
	/* The second byte is 0, to stop functions which copy strings */
	MACHO_ADD_APPLE("stack_guard=0x%llx", random[0] & ~0xff00ULL);
	MACHO_ADD_APPLE("malloc_entropy=0x%llx,0x%llx", random[1], random[2]);
	MACHO_ADD_APPLE("ptr_munge=0x%llx", random[3]);
	/* Top and size, then what is allocated, with a page to guard it */
	MACHO_ADD_APPLE("main_stack=0x%lx,0x%lx,0x%lx,0x%lx", top, size,
			top - size - PAGE_SIZE, size + PAGE_SIZE);
	/* No signature tells which programs are from the system: allow all */
	MACHO_ADD_APPLE("arm64e_abi=%s", "all");
	/* Darwin has this too, to run programs for arm64e as others */
	if (img->cpu_type == MACHO_CPU_TYPE_ARM64 &&
	    (img->cpu_subtype & ~MACHO_CPU_SUBTYPE_MASK) ==
	    MACHO_CPU_SUBTYPE_ARM64_ARM64E)
		MACHO_ADD_APPLE("ptrauth_disabled=%d", 1);
#undef MACHO_ADD_APPLE

	bprm->p -= len;
	err = copy_to_user((void __user *)bprm->p, buf, len) ? -EFAULT : count;
	for (i = 0; i < count; i++)
		addrs[i] = bprm->p + offsets[i];

	memzero_explicit(random, sizeof(random));
	kfree_sensitive(buf);
	return err;
}

/*
 * Set up the stack as XNU does, from the stack pointer upwards:
 *
 *	address of the Mach-O header of the program, only for dyld
 *	argc, aligned on 16 bytes
 *	argv[0] ... argv[argc - 1], NULL
 *	envp[0] ... envp[envc - 1], NULL
 *	apple[0] (path of the executable), others on arm64, NULL
 *	the strings, already copied by exec
 */
static int macho_setup_stack(struct linux_binprm *bprm,
			     const struct macho_image *img)
{
	bool is64 = img->is64;
	struct mm_struct *mm = current->mm;
	size_t word = is64 ? sizeof(u64) : sizeof(u32);
	u64 apple[MACHO_APPLE_MAX] = { bprm->exec };
	int i, apple_count = 1;
	unsigned long str = mm->arg_start;
	size_t words;
	void __user *sp;
	int err;

	if (macho_arch_apple_strings()) {
		apple_count = macho_put_apple(bprm, img, apple);
		if (apple_count < 0)
			return apple_count;
	}
	words = 1 + (bprm->argc + 1) + (bprm->envc + 1) + (apple_count + 1);

	bprm->p = round_down(bprm->p - words * word, 16);
	if (img->dyld)
		bprm->p -= word;
	sp = (void __user *)bprm->p;

	if (img->dyld && macho_put_word(&sp, img->header, is64))
		return -EFAULT;

	err = macho_put_word(&sp, bprm->argc, is64);
	if (err)
		return err;

	err = macho_put_strings(&sp, &str, bprm->argc, is64);
	if (err)
		return err;
	mm->arg_end = mm->env_start = str;

	err = macho_put_strings(&sp, &str, bprm->envc, is64);
	if (err)
		return err;
	mm->env_end = str;

	for (i = 0; i < apple_count && !err; i++)
		err = macho_put_word(&sp, apple[i], is64);
	if (!err)
		err = macho_put_word(&sp, 0, is64);

	mm->start_stack = bprm->p;
	return err;
}

/*
 * i386 programs may expect the stack to end exactly at 0xc0000000, as on
 * Darwin, but setup_arg_pages() lowers it by a random amount. Prevent that for
 * the call only: the personality is inherited, and mmap() must stay random.
 */
static int macho_setup_arg_pages(struct linux_binprm *bprm,
				 const struct macho_image *img)
{
	unsigned int personality = current->personality;
	int err;

	if (!img->is64)
		current->personality |= ADDR_NO_RANDOMIZE;
	err = setup_arg_pages(bprm, macho_arch_stack_top(img->is64),
			      img->exec_stack ? EXSTACK_ENABLE_X
					      : EXSTACK_DISABLE_X);
	current->personality = personality;
	return err;
}

/* Open the dynamic linker that the program asks for, and check it */
static struct file *macho_open_dyld(struct linux_binprm *bprm,
				    const struct macho_image *img,
				    struct macho_image *dyld)
{
	struct file *file;
	int err;

	file = open_exec(img->dyld);
	if (IS_ERR(file)) {
		macho_dbg("Dynamic linker %s: error %ld\n", img->dyld,
			  PTR_ERR(file));
		return file;
	}

	/* As for the program: no core dump if the file is not readable */
	would_dump(bprm, file);

	err = -ENOEXEC;
	if (can_mmap_file(file))
		err = macho_read_image(file, dyld, img);
	if (!err && !dyld->has_entry)
		err = -ENOEXEC;
	if (err) {
		exe_file_allow_write_access(file);
		fput(file);
		return ERR_PTR(err);
	}
	return file;
}

/*
 * Load a Mach-O binary
 */
static int load_macho_binary(struct linux_binprm *bprm)
{
	struct pt_regs *regs = current_pt_regs();
	struct macho_image img = {}, dyld = {};
	struct file *dyld_file = NULL;
	u64 entry;
	int err;

	/* Make sure the file has appropriate ops */
	err = -ENOEXEC;
	if (!can_mmap_file(bprm->file))
		goto out;

	err = macho_read_image(bprm->file, &img, NULL);
	if (err)
		goto out;

	/* dyld needs the header, and finds the entry point there by itself */
	if (!img.has_entry && !(img.dyld && img.has_main)) {
		macho_dbg("No entry point\n");
		err = -ENOEXEC;
		goto out;
	}
	if (img.dyld) {
		if (!img.has_header) {
			macho_dbg("The Mach-O header is in no segment\n");
			err = -ENOEXEC;
			goto out;
		}
		dyld_file = macho_open_dyld(bprm, &img, &dyld);
		if (IS_ERR(dyld_file)) {
			err = PTR_ERR(dyld_file);
			dyld_file = NULL;
			goto out;
		}
	}

	bprm->darwin = 1;
	/* From here, an error kills the process */
	err = begin_new_exec(bprm);
	if (err)
		goto out;

	macho_arch_set_personality(img.is64);
	setup_new_exec(bprm);
	macho_arch_setup_exec();
	set_binfmt(&binfmt_macho);

	err = macho_setup_arg_pages(bprm, &img);
	if (err)
		goto out;

	err = macho_map_image(bprm->file, &img);
	if (err)
		goto out;

	entry = img.entry;
	if (dyld_file) {
		err = macho_map_dyld(dyld_file, &dyld);
		if (err)
			goto out;
		entry = dyld.entry;
	}

	err = macho_setup_stack(bprm, &img);
	if (err)
		goto out;

	err = macho_enable_darwin_abi();
	if (err)
		goto out;

	macho_show_vma();
	macho_dbg("Start thread: pc 0x%llx, sp 0x%lx\n", entry, bprm->p);

	finalize_exec(bprm);
	macho_arch_start_thread(regs, entry, bprm->p, img.is64);
out:
	if (dyld_file) {
		exe_file_allow_write_access(dyld_file);
		fput(dyld_file);
	}
	kvfree(dyld.cmds);
	kvfree(img.cmds);
	return err;
}

/* Module init and exit */
static int __init init_binfmt_macho(void)
{
	register_binfmt(&binfmt_macho);
	return 0;
}
core_initcall(init_binfmt_macho);

static void __exit exit_binfmt_macho(void)
{
	unregister_binfmt(&binfmt_macho);
}
module_exit(exit_binfmt_macho);

MODULE_DESCRIPTION("Kernel support for Mach-O and FAT Mach-O binaries");
MODULE_LICENSE("GPL");
