// SPDX-License-Identifier: GPL-2.0
/*
 * Traps that do the work of a request without a message, on the current process
 * only. OS X has had them since 10.8. The libraries send the request if the trap
 * returns MACH_SEND_INVALID_DEST, as it does for the task of another process.
 *
 * This is also about vouchers, which programs attach to messages. They tell on
 * whose behalf the work is done, for priorities and accounting. Nothing here uses
 * that, so there is a single voucher, which has nothing in it.
 */
#include <linux/atomic.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "internal.h"

static bool is_self(struct mach_space *space, u32 name)
{
	bool ret;

	mach_lock();
	ret = mach_task_space(space, name) == space;
	mach_unlock();
	return ret;
}

static int put_name(int err, u32 name, void __user *to)
{
	if (err)
		return err;
	return put_user(name, (u32 __user *)to) ? KERN_INVALID_ADDRESS : KERN_SUCCESS;
}

/* Memory */

/* task, address, size, flags */
static int fast_vm_allocate(const unsigned long *args)
{
	u64 __user *user = (void __user *)args[1];
	u64 address;
	int ret;

	if (get_user(address, user))
		return MACH_SEND_INVALID_DEST;
	ret = mach_vm_allocate(&address, args[2], args[3]);
	if (!ret && put_user(address, user))
		return KERN_INVALID_ADDRESS;
	return ret;
}

/* task, address, size, mask, flags, protection */
static int fast_vm_map(const unsigned long *args)
{
	u64 __user *user = (void __user *)args[1];
	u64 address;
	int ret;

	if (get_user(address, user))
		return MACH_SEND_INVALID_DEST;
	ret = mach_vm_map(&address, args[2], args[3], args[4], args[5], VM_INHERIT_COPY,
			  NULL, 0, false);
	if (!ret && put_user(address, user))
		return KERN_INVALID_ADDRESS;
	return ret;
}

/* task, address, control, state */
static int fast_vm_purgable(const unsigned long *args)
{
	u32 __user *user = (void __user *)args[3];
	u32 state;
	int ret;

	if (get_user(state, user))
		return MACH_SEND_INVALID_DEST;
	ret = mach_vm_purgable(args[1], args[2], &state);
	if (!ret && put_user(state, user))
		return KERN_INVALID_ADDRESS;
	return ret;
}

/* Ports */

/* task, name, right, disposition */
static int fast_insert_right(struct mach_space *space, const unsigned long *args)
{
	struct mach_right right;
	int ret;

	mach_lock();
	ret = mach_right_copy_in(space, args[2], args[3], &right);
	if (!ret) {
		ret = mach_right_insert_at(space, &right, args[1]);
		mach_right_drop(&right);
	}
	mach_unlock();
	return ret;
}

/* task, name, flavor, information, room for it */
static int fast_get_attributes(struct mach_space *space, const unsigned long *args)
{
	u32 __user *user_count = (void __user *)args[4];
	u32 info[MACH_PORT_INFO_MAX] = {};
	u32 count;
	int ret;

	if (get_user(count, user_count))
		return MACH_SEND_INVALID_DATA;
	count = min(count, MACH_PORT_INFO_MAX);
	mach_lock();
	ret = mach_port_get_attributes(space, args[1], args[2], info, &count);
	mach_unlock();
	if (ret)
		return ret;
	if (put_user(count, user_count) ||
	    copy_to_user((void __user *)args[3], info, count * sizeof(*info)))
		return KERN_INVALID_ADDRESS;
	return KERN_SUCCESS;
}

/* task, name, id, sync, right to notify, disposition, previous right */
static int fast_request_notification(struct mach_space *space, const unsigned long *args)
{
	struct mach_right notify = {}, previous = {};
	u32 right = args[4], disposition = args[5], name = MACH_PORT_NULL;
	int ret = KERN_SUCCESS;

	if (disposition != MACH_MSG_TYPE_MAKE_SEND_ONCE &&
	    disposition != MACH_MSG_TYPE_MOVE_SEND_ONCE)
		return MACH_SEND_INVALID_DEST;
	mach_lock();
	if (right == MACH_PORT_DEAD)
		ret = KERN_INVALID_CAPABILITY;
	else if (right)
		ret = mach_right_copy_in(space, right, disposition, &notify);
	if (!ret) {
		ret = mach_port_request_notification(space, args[1], args[2], args[3], &notify,
						     &previous);
		mach_right_drop(&notify);
	}
	if (!ret)
		ret = mach_right_insert(space, &previous, &name);
	mach_right_drop(&previous);
	mach_unlock();
	return put_name(ret, name, (void __user *)args[6]);
}

/* task, options, context, name */
static int fast_port_construct(struct mach_space *space, const unsigned long *args)
{
	struct mach_port_options options;
	u32 name = MACH_PORT_NULL;
	int ret;

	if (copy_from_user(&options, (void __user *)args[1], sizeof(options)))
		return MACH_SEND_INVALID_DATA;
	mach_lock();
	ret = mach_port_construct(space, &options, args[2], &name);
	mach_unlock();
	return put_name(ret, name, (void __user *)args[3]);
}

/* Vouchers */

/* A send right on one, that is */
static bool is_voucher(struct mach_space *space, u32 name)
{
	struct mach_entry *entry = mach_entry_find(space, name);

	return entry && entry->port && entry->port->kind == MACH_PORT_VOUCHER;
}

/* A list of what goes in the voucher. It has to be well-formed, but is not used. */
static int check_recipes(struct mach_space *space, const u8 *recipes, u32 size)
{
	struct mach_voucher_recipe recipe;
	int ret = KERN_SUCCESS;

	mach_lock();
	while (size && !ret) {
		if (size < sizeof(recipe)) {
			ret = KERN_INVALID_ARGUMENT;
			break;
		}
		memcpy(&recipe, recipes, sizeof(recipe));
		recipes += sizeof(recipe);
		size -= sizeof(recipe);
		if (recipe.size > size) {
			ret = KERN_INVALID_ARGUMENT;
			break;
		}
		if (recipe.previous && !is_voucher(space, recipe.previous))
			ret = KERN_INVALID_CAPABILITY;
		recipes += recipe.size;
		size -= recipe.size;
	}
	mach_unlock();
	return ret;
}

/* host, recipes, their size, voucher */
static int create_voucher(struct mach_space *space, const unsigned long *args)
{
	u32 size = args[2], name = MACH_PORT_NULL;
	struct mach_entry *entry;
	bool valid;
	void *recipes;
	int ret;

	mach_lock();
	entry = mach_entry_find(space, args[0]);
	valid = entry && entry->port == mach_host_port;
	mach_unlock();
	if (!valid)
		return MACH_SEND_INVALID_DEST;
	if ((s32)size < 0)
		return KERN_INVALID_ARGUMENT;
	if (size > MACH_VOUCHER_RECIPES_MAX)
		return MIG_ARRAY_TOO_LARGE;
	/* Without anything, it is the null one */
	if (size) {
		recipes = memdup_user((void __user *)args[1], size);
		if (IS_ERR(recipes))
			return PTR_ERR(recipes) == -EFAULT ? KERN_MEMORY_ERROR :
							     KERN_RESOURCE_SHORTAGE;
		ret = check_recipes(space, recipes, size);
		kfree(recipes);
		if (ret)
			return ret;
		mach_lock();
		name = mach_give_send(space, mach_voucher_port);
		mach_unlock();
		if (!name)
			return KERN_RESOURCE_SHORTAGE;
	}
	return put_name(KERN_SUCCESS, name, (void __user *)args[3]);
}

/* voucher, key, recipe, its size: this is for a key without a value */
static int extract_recipe(struct mach_space *space, const unsigned long *args)
{
	u32 __user *user = (void __user *)args[3];
	bool valid;
	u32 size;

	if (get_user(size, user))
		return KERN_MEMORY_ERROR;
	if (size > MACH_VOUCHER_RECIPES_MAX)
		return MIG_ARRAY_TOO_LARGE;
	mach_lock();
	valid = is_voucher(space, args[0]);
	mach_unlock();
	if (!valid)
		return MACH_SEND_INVALID_DEST;
	return put_name(KERN_SUCCESS, 0, user);
}

/* task, count, identifiers: gives the first one of several that follow each other */
static int generate_activity_id(struct mach_space *space, const unsigned long *args)
{
	static atomic64_t last = ATOMIC64_INIT(0);
	s32 count = args[1];
	u64 id;

	if (count <= 0 || count > MACH_ACTIVITY_ID_MAX || !is_self(space, args[0]))
		return KERN_INVALID_ARGUMENT;
	id = atomic64_fetch_add(count, &last) + 1;
	return put_user(id, (u64 __user *)args[2]) ? KERN_INVALID_ADDRESS : KERN_SUCCESS;
}

/* A port that stays with the thread, which XNU uses to lend its priority */
static u32 special_reply_port(struct mach_space *space)
{
	struct mach_port_options options = { .flags = MPO_INSERT_SEND_RIGHT };
	u32 name;

	mach_lock();
	if (mach_port_construct(space, &options, 0, &name))
		name = MACH_PORT_NULL;
	mach_unlock();
	return name;
}

/* These have a task as their first argument */
static int on_ports(struct mach_space *space, unsigned int nr, const unsigned long *args)
{
	u32 value = 0;
	int ret;

	switch (nr) {
	case TRAP_PORT_INSERT_RIGHT:
		return fast_insert_right(space, args);
	case TRAP_PORT_CONSTRUCT:
		return fast_port_construct(space, args);
	case TRAP_PORT_GET_ATTRIBUTES:
		return fast_get_attributes(space, args);
	case TRAP_PORT_REQUEST_NOTIFICATION:
		return fast_request_notification(space, args);
	}

	mach_lock();
	switch (nr) {
	case TRAP_PORT_ALLOCATE:
		ret = mach_port_allocate(space, args[1], &value);
		break;
	case TRAP_PORT_DEALLOCATE:
		ret = mach_port_deallocate(space, args[1]);
		break;
	case TRAP_PORT_MOD_REFS:
		ret = mach_port_mod_refs(space, args[1], args[2], args[3]);
		break;
	case TRAP_PORT_MOVE_MEMBER:
		ret = mach_set_move(space, args[1], args[2]);
		break;
	case TRAP_PORT_INSERT_MEMBER:
		ret = mach_set_insert(space, args[1], args[2]);
		break;
	case TRAP_PORT_EXTRACT_MEMBER:
		ret = mach_set_extract(space, args[1], args[2]);
		break;
	case TRAP_PORT_DESTRUCT:
		ret = mach_port_destruct(space, args[1], args[2], args[3]);
		break;
	case TRAP_PORT_GUARD:
		ret = mach_port_guard(space, args[1], args[2],
				      (u32)args[3] ? MPG_STRICT : 0);
		break;
	case TRAP_PORT_UNGUARD:
		ret = mach_port_unguard(space, args[1], args[2]);
		break;
	case TRAP_PORT_TYPE:
		ret = mach_port_type(space, args[1], &value);
		break;
	default:
		ret = MACH_SEND_INVALID_DEST;
		break;
	}
	mach_unlock();
	if (nr == TRAP_PORT_ALLOCATE || nr == TRAP_PORT_TYPE)
		return put_name(ret, value, (void __user *)args[2]);
	return ret;
}

/* The ports that a debugger gave, to be told of what dyld loads: there are none */
static u32 dyld_notify_get(const unsigned long *args)
{
	u32 __user *count = (u32 __user *)args[1];
	u32 room;

	if (!args[0] || !count)
		return KERN_INVALID_ARGUMENT;
	if (get_user(room, count))
		return KERN_MEMORY_ERROR;
	if (!room)
		return KERN_NO_SPACE;
	return put_user(0, count) ? KERN_MEMORY_ERROR : KERN_SUCCESS;
}

u32 mach_fast_trap(struct mach_space *space, unsigned int nr, const unsigned long *args)
{
	switch (nr) {
	case TRAP_THREAD_GET_SPECIAL_REPLY_PORT:
		return special_reply_port(space);
	case TRAP_GENERATE_ACTIVITY_ID:
		return generate_activity_id(space, args);
	case TRAP_HOST_CREATE_VOUCHER:
		return create_voucher(space, args);
	case TRAP_VOUCHER_EXTRACT_RECIPE:
		return extract_recipe(space, args);
	case TRAP_DYLD_NOTIFY_GET:
		return dyld_notify_get(args);
	case TRAP_EXCLAVES_CTL:
		/* As on a Mac that has no such second kernel */
		return KERN_NOT_SUPPORTED;
	case TRAP_MK_TIMER_ARM_LEEWAY:
		/* name, flags, time, how late it can be */
		return mach_timer_arm(space, args[0], args[2]);
	}

	if (!is_self(space, args[0]))
		return MACH_SEND_INVALID_DEST;
	switch (nr) {
	case TRAP_VM_ALLOCATE:
		return fast_vm_allocate(args);
	case TRAP_VM_PURGABLE_CONTROL:
		return fast_vm_purgable(args);
	case TRAP_VM_DEALLOCATE:
		return mach_vm_deallocate(args[1], args[2]);
	case TRAP_VM_PROTECT:
		return mach_vm_protect(args[1], args[2], (u32)args[3], args[4]);
	case TRAP_VM_MAP:
		return fast_vm_map(args);
	}
	return on_ports(space, nr, args);
}
