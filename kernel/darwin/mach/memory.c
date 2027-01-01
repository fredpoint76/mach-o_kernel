// SPDX-License-Identifier: GPL-2.0
/*
 * Memory objects: memory that a program gives to others with a port.
 *
 * The object is a part of a file. It does not change once it is made, so there
 * is no need for a lock to look at it with a reference on its port.
 */
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/shmem_fs.h>

#include "internal.h"

/* Takes over the reference on @file */
static int create(struct file *file, u64 offset, u64 size, u32 prot, u32 data,
		  struct mach_right *result)
{
	struct mach_port *port;

	mach_lock();
	port = mach_port_alloc(MACH_PORT_MEMORY);
	if (port) {
		port->memory.file = file;
		port->memory.offset = offset;
		port->memory.size = size;
		port->memory.prot = prot;
		port->memory.data = data;
		*result = mach_make_send(port);
		mach_port_put(port);
	}
	mach_unlock();
	if (port)
		return KERN_SUCCESS;
	fput(file);
	return KERN_RESOURCE_SHORTAGE;
}

static int share_error(long err)
{
	switch (err) {
	case -EFAULT:
		return KERN_INVALID_ADDRESS;
	case -ENOMEM:
		return KERN_RESOURCE_SHORTAGE;
	default:
		return mach_vm_error(err);
	}
}

static bool is_same(const struct mach_port *port, struct file *file, u64 offset, u64 size,
		    u32 prot, u32 data)
{
	return file_inode(port->memory.file) == file_inode(file) &&
	       port->memory.offset == offset && port->memory.size == size &&
	       port->memory.prot == prot && port->memory.data == data;
}

/*
 * The memory of the process that a port is for, if the current one can control
 * it. Until put_controlled(), that process can't start another program.
 */
static int get_controlled(struct mach_port *port, struct task_struct **taskp,
			  struct mm_struct **mmp)
{
	struct mm_struct *mm = NULL;
	struct task_struct *task;
	struct pid *pid = NULL;

	mach_lock();
	if (port->space)
		pid = get_pid(port->space->key->pids[PIDTYPE_TGID]);
	mach_unlock();
	task = get_pid_task(pid, PIDTYPE_TGID);
	put_pid(pid);
	if (!task)
		return KERN_INVALID_ARGUMENT;
	if (!mach_control_begin(task)) {
		put_task_struct(task);
		return KERN_FAILURE;
	}
	/* The process may have started a program for Linux just before */
	mach_lock();
	if (port->space)
		mm = get_task_mm(task);
	mach_unlock();
	if (!mm) {
		mach_control_end(task);
		put_task_struct(task);
		return KERN_INVALID_ARGUMENT;
	}
	*taskp = task;
	*mmp = mm;
	return KERN_SUCCESS;
}

static void put_controlled(struct task_struct *task, struct mm_struct *mm)
{
	mmput(mm);
	mach_control_end(task);
	put_task_struct(task);
}

/* A kern_return_t. The caller has to give back the file. */
static int share_memory(struct mach_space *space, struct mach_port *port, unsigned long start,
			unsigned long len, u32 prot, bool copy, struct darwin_memory *memory)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int ret;

	if (READ_ONCE(port->space) == space) {
		ret = darwin_share_memory(current->mm, start, len, prot, copy, memory);
	} else {
		ret = get_controlled(port, &task, &mm);
		if (ret)
			return ret;
		ret = darwin_share_memory(mm, start, len, prot, copy, memory);
		put_controlled(task, mm);
	}
	return ret ? share_error(ret) : KERN_SUCCESS;
}

int mach_memory_deallocate(struct mach_space *space, struct mach_port *port, u64 address, u64 size)
{
	struct task_struct *task;
	unsigned long start, len;
	struct mm_struct *mm;
	int ret;

	if (READ_ONCE(port->space) == space)
		return mach_vm_deallocate(address, size);
	if (!mach_page_range(address, size, &start, &len))
		return KERN_INVALID_ARGUMENT;
	ret = get_controlled(port, &task, &mm);
	if (ret)
		return ret;
	/* As in the current process, no size is not an error */
	ret = size ? mach_vm_error(darwin_munmap_remote(mm, start, len)) : KERN_SUCCESS;
	put_controlled(task, mm);
	return ret;
}

int mach_memory_create(struct mach_space *space, struct mach_port *port, u64 *size, u64 offset,
		       u32 permission, struct mach_right *parent, struct mach_right *result)
{
	struct mach_port *from = NULL;
	u32 prot = permission & VM_PROT_ALL;
	struct darwin_memory shared;
	unsigned long start, len;
	loff_t position = 0;
	struct file *file;
	u32 data = 0;
	int ret;

	if (permission & MAP_MEM_FLAGS & ~(MAP_MEM_ONLY | MAP_MEM_NAMED_CREATE |
					   MAP_MEM_PURGABLE | MAP_MEM_NAMED_REUSE |
					   MAP_MEM_USE_DATA_ADDR | MAP_MEM_VM_COPY |
					   MAP_MEM_VM_SHARE))
		return KERN_INVALID_VALUE;
	result->type = MACH_MSG_TYPE_MOVE_SEND;
	if (mach_right_valid(parent) && parent->port->kind == MACH_PORT_MEMORY)
		from = parent->port;
	/* This only changes how the parent is cached, which is always the best way */
	if (permission & MAP_MEM_ONLY)
		return from ? KERN_SUCCESS : KERN_INVALID_ARGUMENT;
	if (!mach_page_range(permission & MAP_MEM_NAMED_CREATE ? 0 : offset, *size, &start, &len) ||
	    !len)
		return KERN_INVALID_ARGUMENT;
	if (permission & MAP_MEM_USE_DATA_ADDR) {
		if (permission & MAP_MEM_NAMED_CREATE)
			return KERN_INVALID_ARGUMENT;
		data = offset_in_page(offset);
	}

	if (permission & MAP_MEM_VM_COPY) {
		/* Whoever gets it can write to the copy, even if this can't be written */
		ret = share_memory(space, port, start, len, PROT_READ, true, &shared);
		if (ret)
			return ret;
		file = shared.file;
		len = shared.len;
		position = shared.offset;
	} else if (permission & MAP_MEM_NAMED_CREATE) {
		file = shmem_file_setup("darwin memory", len, mk_vma_flags(VMA_NORESERVE_BIT));
	} else if (from && !(permission & (MAP_MEM_NAMED_REUSE | MAP_MEM_VM_SHARE))) {
		if (start > from->memory.size || len > from->memory.size - start)
			return KERN_INVALID_ARGUMENT;
		if (permission & VM_PROT_IS_MASK)
			prot &= from->memory.prot;
		if (prot & ~from->memory.prot)
			return KERN_PROTECTION_FAILURE;
		file = get_file(from->memory.file);
		position = from->memory.offset + start;
	} else {
		/* Taking what there is of the access is only done for objects */
		ret = share_memory(space, port, start, len, prot, false, &shared);
		if (ret)
			return ret == KERN_PROTECTION_FAILURE ? KERN_INVALID_RIGHT : ret;
		file = shared.file;
		len = shared.len;
		position = shared.offset;
	}
	if (IS_ERR(file))
		return share_error(PTR_ERR(file));
	*size = len - data;
	if (from && permission & MAP_MEM_NAMED_REUSE &&
	    is_same(from, file, position, len, prot, data)) {
		fput(file);
		mach_lock();
		*result = mach_make_send(from);
		mach_unlock();
		return KERN_SUCCESS;
	}
	return create(file, position, len, prot, data, result);
}

/* Map a part of @file, or zeroes, in the process that @port is for */
static int map_file(struct mach_space *space, struct mach_port *port, u64 *address, u64 size,
		    u64 mask, u32 flags, u32 prot, u32 inherit, struct file *file, u64 offset,
		    bool copy)
{
	bool shared = file ? !copy : inherit == VM_INHERIT_SHARE;
	unsigned long start, len, ret, map = MAP_NORESERVE;
	struct task_struct *task;
	struct mm_struct *mm;
	int err;

	if (READ_ONCE(port->space) == space)
		return mach_vm_map(address, size, mask, flags, prot, inherit, file, offset, copy);

	/* The same, but memory in use never changes */
	if (prot & ~VM_PROT_ALL || inherit > VM_INHERIT_NONE || mask & (mask + 1))
		return KERN_INVALID_ARGUMENT;
	if (!mach_page_range(flags & VM_FLAGS_ANYWHERE ? 0 : *address, size, &start, &len))
		return KERN_NO_SPACE;
	if (!len)
		return KERN_INVALID_ARGUMENT;
	map |= (shared ? MAP_SHARED : MAP_PRIVATE) | (file ? 0 : MAP_ANONYMOUS);
	if (!(flags & VM_FLAGS_ANYWHERE)) {
		if (flags & VM_FLAGS_OVERWRITE)
			return KERN_FAILURE;
		if (start & mask)
			return KERN_NO_SPACE;
		map |= MAP_FIXED_NOREPLACE;
	}
	err = get_controlled(port, &task, &mm);
	if (err)
		return err;
	ret = darwin_mmap_remote(mm, file, start, len, mask, prot, map, offset);
	put_controlled(task, mm);
	if (IS_ERR_VALUE(ret))
		return mach_vm_error(ret);
	*address = ret;
	return KERN_SUCCESS;
}

int mach_memory_map(struct mach_space *space, struct mach_port *task, struct mach_port *memory,
		    u64 *address, u64 size, u64 mask, u32 flags, u64 offset, bool copy,
		    u32 prot, u32 max_prot, u32 inherit)
{
	unsigned long start, len;
	struct file *file;
	u32 into = 0;
	int ret;

	if (IS_ERR_OR_NULL(memory))
		return map_file(space, task, address, size, mask, flags, prot, inherit, NULL, 0,
				false);
	if (memory->kind != MACH_PORT_MEMORY)
		return KERN_INVALID_OBJECT;

	if (prot & VM_PROT_IS_MASK)
		prot &= memory->memory.prot;
	if (max_prot & VM_PROT_IS_MASK)
		max_prot &= memory->memory.prot;
	if ((prot | max_prot) & ~VM_PROT_ALL || inherit > VM_INHERIT_NONE || mask & (mask + 1))
		return KERN_INVALID_ARGUMENT;
	if ((prot | max_prot) & ~memory->memory.prot)
		return KERN_INVALID_RIGHT;
	if (!size)
		return KERN_INVALID_ARGUMENT;
	/* The address asked for can be that of the data, not of its page */
	if (flags & VM_FLAGS_RETURN_DATA_ADDR) {
		if (check_add_overflow(offset, (u64)memory->memory.data, &offset))
			return KERN_INVALID_ARGUMENT;
		into = offset_in_page(offset);
	}
	if (check_add_overflow(size, (u64)into, &size) ||
	    !mach_page_range(0, size, &start, &len) || !len)
		return KERN_INVALID_ARGUMENT;
	offset = round_down(offset, PAGE_SIZE);
	if (offset > memory->memory.size || len > memory->memory.size - offset)
		return KERN_INVALID_ARGUMENT;
	offset += memory->memory.offset;

	/* So that vm_protect() can't make it writable later */
	if (!copy && !((prot | max_prot) & PROT_WRITE) &&
	    memory->memory.file->f_mode & FMODE_WRITE)
		file = dentry_open(&memory->memory.file->f_path, O_RDONLY | O_LARGEFILE,
				   memory->memory.file->f_cred);
	else
		file = get_file(memory->memory.file);
	if (IS_ERR(file))
		return mach_vm_error(PTR_ERR(file));
	ret = map_file(space, task, address, size, mask, flags, prot, inherit, file, offset, copy);
	fput(file);
	if (!ret)
		*address += into;
	return ret;
}

/* The protections are those of the source, unless they are given */
int mach_memory_remap(struct mach_space *space, struct mach_port *target, u64 *address, u64 size,
		      u64 mask, u32 flags, struct mach_port *source, u64 from, bool copy,
		      u32 *prot, u32 *max_prot, u32 inherit)
{
	struct darwin_memory memory;
	u32 wanted = *prot | *max_prot, into = 0;
	unsigned long start, len;
	int ret;

	if (flags & VM_FLAGS_RETURN_DATA_ADDR)
		into = offset_in_page(from);
	if (IS_ERR_OR_NULL(source) || source->kind != MACH_PORT_TASK ||
	    inherit > VM_INHERIT_NONE || !size)
		return KERN_INVALID_ARGUMENT;
	/*
	 * As in XNU, the size alone is extended to whole pages, unless the address
	 * asked for is that of the data
	 */
	if (check_add_overflow(size, (u64)into, &size) ||
	    !mach_page_range(round_down(from, PAGE_SIZE), size, &start, &len))
		return KERN_INVALID_ADDRESS;

	ret = share_memory(space, source, start, len, 0, copy, &memory);
	if (ret)
		return ret;
	if (!wanted) {
		*prot = memory.prot;
		*max_prot = memory.max_prot;
	}
	/* Sharing several kinds of memory at once is not done */
	if (wanted & ~memory.max_prot)
		ret = KERN_PROTECTION_FAILURE;
	else if (memory.len == len)
		ret = map_file(space, target, address, len, mask, flags, *prot, inherit,
			       memory.file, memory.offset, copy);
	else
		ret = KERN_NOT_SUPPORTED;
	fput(memory.file);
	if (!ret)
		*address += into;
	return ret;
}
