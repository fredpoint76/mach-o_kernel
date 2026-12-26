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
static int create(struct file *file, u64 offset, u64 size, u32 prot, struct mach_right *result)
{
	struct mach_port *port;

	mach_lock();
	port = mach_port_alloc(MACH_PORT_MEMORY);
	if (port) {
		port->memory.file = file;
		port->memory.offset = offset;
		port->memory.size = size;
		port->memory.prot = prot;
		*result = mach_make_send(port);
		mach_port_put(port);
	}
	mach_unlock();
	if (port)
		return KERN_SUCCESS;
	fput(file);
	return KERN_RESOURCE_SHORTAGE;
}

static bool is_same(const struct mach_port *port, struct file *file, u64 offset, u64 size,
		    u32 prot)
{
	return file_inode(port->memory.file) == file_inode(file) &&
	       port->memory.offset == offset && port->memory.size == size &&
	       port->memory.prot == prot;
}

int mach_memory_create(u64 *size, u64 offset, u32 permission, struct mach_right *parent,
		       struct mach_right *result)
{
	struct mach_port *from = NULL;
	u32 prot = permission & VM_PROT_ALL;
	unsigned long start, len;
	loff_t position = 0;
	struct file *file;

	if (permission & MAP_MEM_FLAGS & ~(MAP_MEM_ONLY | MAP_MEM_NAMED_CREATE |
					   MAP_MEM_PURGABLE | MAP_MEM_NAMED_REUSE))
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

	if (permission & MAP_MEM_NAMED_CREATE) {
		file = shmem_file_setup("darwin memory", len, mk_vma_flags(VMA_NORESERVE_BIT));
	} else if (from && !(permission & MAP_MEM_NAMED_REUSE)) {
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
		file = darwin_share_memory(start, &len, prot, &position);
	}
	if (IS_ERR(file)) {
		switch (PTR_ERR(file)) {
		case -EFAULT:
			return KERN_INVALID_ADDRESS;
		case -EACCES:
			return KERN_INVALID_RIGHT;
		case -ENOMEM:
			return KERN_RESOURCE_SHORTAGE;
		default:
			return mach_vm_error(PTR_ERR(file));
		}
	}
	*size = len;
	if (from && permission & MAP_MEM_NAMED_REUSE && is_same(from, file, position, len, prot)) {
		fput(file);
		mach_lock();
		*result = mach_make_send(from);
		mach_unlock();
		return KERN_SUCCESS;
	}
	return create(file, position, len, prot, result);
}

/* Free memory of another process, if the current one can control it */
static int map_remote(struct mach_port *task_port, u64 *address, unsigned long len, u64 mask,
		      u32 prot, struct file *file, u64 offset, bool copy)
{
	struct mm_struct *mm = NULL;
	struct task_struct *task;
	struct pid *pid = NULL;
	unsigned long ret;

	mach_lock();
	if (task_port->space)
		pid = get_pid(task_port->space->key->pids[PIDTYPE_TGID]);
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
	if (task_port->space)
		mm = get_task_mm(task);
	mach_unlock();
	ret = -EINVAL;
	if (mm) {
		ret = darwin_mmap_remote(mm, file, len, mask, prot, !copy, offset);
		mmput(mm);
	}
	mach_control_end(task);
	put_task_struct(task);
	if (IS_ERR_VALUE(ret))
		return mach_vm_error(ret);
	*address = ret;
	return KERN_SUCCESS;
}

int mach_memory_map(struct mach_space *space, struct mach_port *task, struct mach_port *memory,
		    u64 *address, u64 size, u64 mask, u32 flags, u64 offset, bool copy,
		    u32 prot, u32 max_prot, u32 inherit)
{
	bool remote = READ_ONCE(task->space) != space;
	unsigned long start, len;
	struct file *file;
	int ret;

	/* Only a free address and an object, so that no memory in use can change */
	if (remote && (IS_ERR_OR_NULL(memory) || !(flags & VM_FLAGS_ANYWHERE)))
		return KERN_FAILURE;
	if (IS_ERR_OR_NULL(memory))
		return mach_vm_map(address, size, mask, flags, prot, inherit, NULL, 0, false);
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
	if (!mach_page_range(0, size, &start, &len) || !len)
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
	if (remote)
		ret = map_remote(task, address, len, mask, prot, file, offset, copy);
	else
		ret = mach_vm_map(address, size, mask, flags, prot, inherit, file, offset, copy);
	fput(file);
	return ret;
}
