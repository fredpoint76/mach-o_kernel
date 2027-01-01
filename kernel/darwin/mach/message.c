// SPDX-License-Identifier: GPL-2.0
/*
 * mach_msg(): send a message to a port, receive one from a port, or both.
 *
 * Everything is copied, out-of-line memory included. The rights in a message
 * leave the sender when the message does.
 */
#include <linux/darwin.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "internal.h"

/* What a program gives to send a message, receive one, or both */
struct msg_args {
	u32			option;
	u32			timeout;
	/* All that follows is as mach_msg2_trap() has it */
	bool			msg2;
	bool			vector;

	void __user		*send;
	u32			send_size;
	u32			send_aux_size;
	void __user		*send_aux;
	/* In registers, and not read from the message */
	struct mach_msg_header	header;
	u32			nr_descriptors;

	u32			rcv_name;
	void __user		*rcv;
	u32			rcv_size;
	u32			rcv_aux_size;	/* At least the header, or 0 */
	struct mach_msg_aux_header __user *rcv_aux;
};

/* The sizes are multiples of 4 */
struct mach_message *mach_message_alloc(u32 body_size, gfp_t gfp)
{
	struct mach_message *msg;

	msg = kvzalloc(struct_size(msg, data, body_size / sizeof(u32)), gfp | __GFP_ACCOUNT);
	if (!msg)
		return NULL;
	msg->body = msg->data;
	msg->body_size = body_size;
	return msg;
}

void mach_message_free(struct mach_message *msg)
{
	unsigned int i;

	for (i = 0; i < msg->nr_descriptors; i++) {
		kvfree(msg->descriptors[i].data);
		kvfree(msg->descriptors[i].ports);
	}
	kvfree(msg->descriptors);
	kfree(msg->aux);
	put_pid(msg->pid);
	kvfree(msg);
}

/* As the current process sees it */
static u32 user_descriptor_size(unsigned int type)
{
	if (type != MACH_MSG_PORT_DESCRIPTOR && mach_is_64bit())
		return sizeof(struct mach_msg_descriptor64);
	return sizeof(struct mach_msg_descriptor);
}

/* Size of a message for the current process, which may not be the sender */
u32 mach_message_size(const struct mach_message *msg)
{
	u32 size = sizeof(msg->header) + msg->body_size;
	unsigned int i;

	if (msg->header.bits & MACH_MSGH_BITS_COMPLEX)
		size += sizeof(u32);
	for (i = 0; i < msg->nr_descriptors; i++)
		size += user_descriptor_size(msg->descriptors[i].type);
	return size;
}

/* Take a descriptor from the start of the body. Returns false if it is cut. */
static bool decode_descriptor(struct mach_message *msg, struct mach_descriptor *desc)
{
	const struct mach_msg_descriptor *user = (void *)msg->body;
	const struct mach_msg_descriptor64 *user64 = (void *)msg->body;
	u32 size;

	if (msg->body_size < sizeof(*user))
		return false;
	size = user_descriptor_size(user->flags >> 24);
	if (msg->body_size < size)
		return false;

	desc->deallocate = user->flags;
	desc->copy = user->flags >> 8;
	desc->disposition = user->flags >> 16;
	desc->type = user->flags >> 24;
	if (size == sizeof(*user64)) {
		desc->address = user64->address[0] | (u64)user64->address[1] << 32;
		desc->size = user64->size;
	} else if (desc->type == MACH_MSG_PORT_DESCRIPTOR) {
		desc->name = user->address;
	} else {
		desc->address = user->address;
		desc->size = user->size;
	}
	if (desc->type == MACH_MSG_GUARDED_PORT_DESCRIPTOR) {
		desc->name = desc->size;
		desc->size = 0;
	}
	msg->body += size / sizeof(u32);
	msg->body_size -= size;
	return true;
}

static int put_descriptor(const struct mach_descriptor *desc, void __user *to)
{
	u32 flags = MACH_MSG_FLAGS(desc->deallocate, desc->copy, desc->disposition, desc->type);
	u32 size = desc->type == MACH_MSG_GUARDED_PORT_DESCRIPTOR ? desc->name : desc->size;
	struct mach_msg_descriptor user = {
		.address = desc->type == MACH_MSG_PORT_DESCRIPTOR ? desc->name : desc->address,
		.size = size,
		.flags = flags,
	};
	struct mach_msg_descriptor64 user64 = {
		.address = { lower_32_bits(desc->address), upper_32_bits(desc->address) },
		.flags = flags,
		.size = size,
	};

	if (user_descriptor_size(desc->type) == sizeof(user64))
		return copy_to_user(to, &user64, sizeof(user64)) ? -EFAULT : 0;
	return copy_to_user(to, &user, sizeof(user)) ? -EFAULT : 0;
}

/* Size of the memory of a descriptor. The number of ports has been checked. */
static u32 out_of_line_size(const struct mach_descriptor *desc)
{
	if (desc->type == MACH_MSG_OOL_PORTS_DESCRIPTOR)
		return desc->size * sizeof(u32);
	return desc->size;
}

/* Sending */

/* For now only receive rights can have a guard. The flags are 16 bits long. */
static bool is_valid_guard(const struct mach_descriptor *desc)
{
	u32 flags = desc->deallocate | desc->copy << 8;

	return flags && desc->disposition == MACH_MSG_TYPE_MOVE_RECEIVE &&
	       !(flags & ~(MACH_MSG_GUARD_FLAGS_IMMOVABLE_RECEIVE |
			   MACH_MSG_GUARD_FLAGS_UNGUARDED_ON_SEND)) &&
	       !(flags & MACH_MSG_GUARD_FLAGS_UNGUARDED_ON_SEND && desc->address);
}

static u32 copy_in_descriptors(struct mach_message *msg)
{
	struct mach_descriptor *desc;
	u32 total = 0, count, size, cost;
	unsigned int i;

	if (msg->body_size < sizeof(u32))
		return MACH_SEND_MSG_TOO_SMALL;
	count = *msg->body++;
	msg->body_size -= sizeof(u32);
	if (count > msg->body_size / sizeof(struct mach_msg_descriptor))
		return MACH_SEND_MSG_TOO_SMALL;
	if (!count)
		return 0;

	msg->descriptors = kvcalloc(count, sizeof(*desc), GFP_KERNEL_ACCOUNT);
	if (!msg->descriptors)
		return MACH_SEND_NO_BUFFER;
	msg->nr_descriptors = count;

	for (i = 0; i < count; i++) {
		desc = &msg->descriptors[i];
		if (!decode_descriptor(msg, desc))
			return MACH_SEND_MSG_TOO_SMALL;
		switch (desc->type) {
		case MACH_MSG_PORT_DESCRIPTOR:
			break;
		case MACH_MSG_GUARDED_PORT_DESCRIPTOR:
			if (!is_valid_guard(desc))
				return MACH_SEND_INVALID_TYPE;
			break;
		case MACH_MSG_OOL_PORTS_DESCRIPTOR:
			if (desc->size > MACH_MSG_PORTS_MAX)
				return MACH_SEND_NO_BUFFER;
			fallthrough;
		case MACH_MSG_OOL_DESCRIPTOR:
		case MACH_MSG_OOL_VOLATILE_DESCRIPTOR:
			size = out_of_line_size(desc);
			if (!size)
				break;
			/* A name takes less memory than the right */
			cost = size;
			if (desc->type == MACH_MSG_OOL_PORTS_DESCRIPTOR)
				cost += desc->size * sizeof(*desc->ports);
			if (cost > MACH_MSG_OOL_MAX - total)
				return MACH_SEND_NO_BUFFER;
			total += cost;
			desc->data = kvmalloc(size, GFP_KERNEL_ACCOUNT);
			if (!desc->data)
				return MACH_SEND_NO_BUFFER;
			if (copy_from_user(desc->data,
					   (void __user *)(unsigned long)desc->address, size))
				return MACH_SEND_INVALID_MEMORY;
			if (desc->type != MACH_MSG_OOL_PORTS_DESCRIPTOR)
				break;
			desc->ports = kvcalloc(desc->size, sizeof(*desc->ports),
					       GFP_KERNEL_ACCOUNT);
			if (!desc->ports)
				return MACH_SEND_NO_BUFFER;
			break;
		default:
			return MACH_SEND_INVALID_TYPE;
		}
	}
	return 0;
}

static bool is_send_disposition(unsigned int disposition)
{
	return disposition >= MACH_MSG_TYPE_MOVE_SEND &&
	       disposition <= MACH_MSG_TYPE_MAKE_SEND_ONCE;
}

/*
 * The name of the voucher of a message, or NULL if it has none. As all vouchers are
 * the same port, it can also be the one of another right of the header, which is
 * strange but not an error if there are enough references.
 */
static u32 find_voucher(struct mach_space *space, struct mach_message *msg,
			const struct mach_entry *dest, const struct mach_entry *reply,
			struct mach_entry **ret)
{
	unsigned int type = MACH_MSGH_BITS_VOUCHER(msg->header.bits), needed = 0;
	u32 name = msg->header.voucher;
	struct mach_entry *entry;

	*ret = NULL;
	if (!type)
		return 0;
	if (name == MACH_PORT_DEAD ||
	    (type != MACH_MSG_TYPE_MOVE_SEND && type != MACH_MSG_TYPE_COPY_SEND))
		return MACH_SEND_INVALID_VOUCHER;
	if (name == MACH_PORT_NULL)
		return 0;
	entry = mach_entry_find(space, name);
	if (!entry || !entry->port || entry->port->kind != MACH_PORT_VOUCHER)
		return MACH_SEND_INVALID_VOUCHER;
	/* One for each right, even if it is only copied: the name has to stay */
	if (type == MACH_MSG_TYPE_MOVE_SEND && (entry == dest || entry == reply))
		needed = 1 + (entry == dest) + (entry == reply);
	if (entry->urefs < needed)
		return MACH_SEND_INVALID_VOUCHER;
	*ret = entry;
	return 0;
}

/* Take the rights of the header. An error leaves them alone. */
static u32 take_header_rights(struct mach_space *space, struct mach_message *msg, bool notify)
{
	unsigned int dest_type = MACH_MSGH_BITS_REMOTE(msg->header.bits);
	unsigned int reply_type = MACH_MSGH_BITS_LOCAL(msg->header.bits);
	u32 dest_name = msg->header.remote_port, reply_name = msg->header.local_port;
	struct mach_entry *dest, *reply = NULL, *voucher;
	u32 err;

	if (!is_send_disposition(dest_type) ||
	    (reply_type ? !is_send_disposition(reply_type) : reply_name != MACH_PORT_NULL))
		return MACH_SEND_INVALID_HEADER;

	/* Null and dead names are not in the space */
	dest = mach_entry_find(space, dest_name);
	if (!dest || !dest->port || !mach_right_can_take(dest, dest_type))
		return MACH_SEND_INVALID_DEST;
	if (reply_name != MACH_PORT_NULL && reply_name != MACH_PORT_DEAD) {
		reply = mach_entry_find(space, reply_name);
		if (!reply || !mach_right_can_take(reply, reply_type))
			return MACH_SEND_INVALID_REPLY;
		if (reply == dest && dest_type == MACH_MSG_TYPE_MOVE_SEND &&
		    reply_type == MACH_MSG_TYPE_MOVE_SEND && dest->urefs < 2)
			return MACH_SEND_INVALID_REPLY;
		if (reply == dest && dest->type & MACH_PORT_TYPE_SEND_ONCE)
			return MACH_SEND_INVALID_REPLY;
	}

	err = find_voucher(space, msg, dest, reply, &voucher);
	if (err)
		return err;
	if (voucher)
		msg->voucher = mach_right_take(space, voucher,
					       MACH_MSGH_BITS_VOUCHER(msg->header.bits));

	if (notify && dest_type != MACH_MSG_TYPE_MOVE_SEND_ONCE &&
	    dest_type != MACH_MSG_TYPE_MAKE_SEND_ONCE)
		mach_arm_send_possible(dest);

	/* Taking the last send right of a name can remove it: do that last */
	if (dest_type == MACH_MSG_TYPE_MOVE_SEND) {
		if (reply)
			msg->reply = mach_right_take(space, reply, reply_type);
		/* The reply can have been another right of the same name */
		msg->dest = mach_right_take(space, dest, dest_type);
	} else {
		msg->dest = mach_right_take(space, dest, dest_type);
		if (reply)
			msg->reply = mach_right_take(space, reply, reply_type);
	}
	if (reply_name == MACH_PORT_DEAD)
		msg->reply = (struct mach_right){ MACH_DEAD, MACH_MSG_TYPE_MOVE_SEND };
	return 0;
}

/* Would @port be queued, directly or not, in itself? Nothing would free it. */
bool mach_is_circular(struct mach_port *port, struct mach_port *dest)
{
	for (; dest && dest->kind == MACH_PORT_QUEUE; dest = dest->transit)
		if (dest == port)
			return true;
	return false;
}

/* Whether the sender knows the guard of the port */
static bool knows_guard(const struct mach_port *port, const struct mach_descriptor *desc)
{
	if (desc->type != MACH_MSG_GUARDED_PORT_DESCRIPTOR)
		return true;
	if (port->guarded)
		return port->context == desc->address;
	return desc->deallocate & MACH_MSG_GUARD_FLAGS_UNGUARDED_ON_SEND;
}

static u32 take_body_right(struct mach_space *space, struct mach_port *dest,
			   const struct mach_descriptor *desc, u32 name,
			   struct mach_right *right)
{
	unsigned int type = desc->disposition;
	struct mach_entry *entry;

	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD) {
		right->port = name ? MACH_DEAD : NULL;
		right->type = MACH_MSG_TYPE_MOVE_SEND;
		return 0;
	}
	entry = mach_entry_find(space, name);
	if (!entry || !mach_right_can_take(entry, type) || !knows_guard(entry->port, desc))
		return MACH_SEND_INVALID_RIGHT;
	if (type == MACH_MSG_TYPE_MOVE_RECEIVE && mach_is_circular(entry->port, dest))
		return MACH_SEND_INVALID_RIGHT;
	*right = mach_right_take(space, entry, type);
	if (type == MACH_MSG_TYPE_MOVE_RECEIVE)
		right->port->transit = dest;
	return 0;
}

static u32 take_body_rights(struct mach_space *space, struct mach_message *msg)
{
	struct mach_descriptor *desc;
	struct mach_right *rights;
	unsigned int i, j, count, type;
	const u32 *names;
	u32 err;

	for (i = 0; i < msg->nr_descriptors; i++) {
		desc = &msg->descriptors[i];
		if (!mach_descriptor_is_port(desc) &&
		    desc->type != MACH_MSG_OOL_PORTS_DESCRIPTOR)
			continue;
		type = desc->disposition;
		if (type < MACH_MSG_TYPE_MOVE_RECEIVE || type > MACH_MSG_TYPE_MAKE_SEND_ONCE)
			return MACH_SEND_INVALID_TYPE;
		rights = mach_descriptor_rights(desc, &count);
		names = desc->ports ? desc->data : &desc->name;
		for (j = 0; j < count; j++) {
			err = take_body_right(space, msg->dest.port, desc, names[j], &rights[j]);
			if (err)
				return err;
			cond_resched();
		}
	}
	return 0;
}

/* The type of the rights that come out of a disposition */
static unsigned int taken_type(unsigned int disposition)
{
	switch (disposition) {
	case MACH_MSG_TYPE_COPY_SEND:
	case MACH_MSG_TYPE_MAKE_SEND:
		return MACH_MSG_TYPE_MOVE_SEND;
	case MACH_MSG_TYPE_MAKE_SEND_ONCE:
		return MACH_MSG_TYPE_MOVE_SEND_ONCE;
	default:
		return disposition;
	}
}

/* The sender asked for memory it sent to be unmapped */
static void deallocate_sent(struct mach_message *msg)
{
	struct mach_descriptor *desc;
	unsigned int i;

	for (i = 0; i < msg->nr_descriptors; i++) {
		desc = &msg->descriptors[i];
		if (desc->data && desc->deallocate)
			mach_vm_deallocate(desc->address, out_of_line_size(desc));
	}
}

static u32 copy_in_header(struct mach_message *msg, const struct msg_args *args)
{
	if (!args->msg2) {
		if (copy_from_user(&msg->header, args->send, sizeof(msg->header)))
			return MACH_SEND_INVALID_DATA;
		return msg->header.bits & ~MACH_MSGH_BITS_USER ? MACH_SEND_INVALID_HEADER : 0;
	}

	msg->msg2 = true;
	msg->header = args->header;
	msg->header.bits &= MACH_MSGH_BITS_USER2;
	if (msg->header.bits & MACH_MSGH_BITS_COMPLEX) {
		if (msg->body_size < sizeof(u32))
			return MACH_SEND_MSG_TOO_SMALL;
		msg->data[0] = args->nr_descriptors;
	} else if (args->nr_descriptors) {
		return MACH_SEND_TOO_LARGE;
	}
	return 0;
}

static u32 copy_in_aux(struct mach_message *msg, const struct msg_args *args)
{
	if (!args->send_aux_size)
		return 0;
	msg->aux = memdup_user(args->send_aux, args->send_aux_size);
	if (IS_ERR(msg->aux)) {
		u32 err = PTR_ERR(msg->aux) == -EFAULT ? MACH_SEND_INVALID_DATA :
							 MACH_SEND_NO_BUFFER;

		msg->aux = NULL;
		return err;
	}
	*msg->aux = (struct mach_msg_aux_header){ .size = args->send_aux_size };
	return 0;
}

static u32 copy_in(struct mach_space *space, const struct msg_args *args,
		   struct mach_message **ret)
{
	const struct cred *cred = current_cred();
	struct mach_message *msg;
	u32 err, size = args->send_size;

	if (size < sizeof(struct mach_msg_header) || size % sizeof(u32))
		return MACH_SEND_MSG_TOO_SMALL;
	if (size > MACH_MSG_SIZE_MAX)
		return MACH_SEND_TOO_LARGE;
	msg = mach_message_alloc(size - sizeof(msg->header), GFP_KERNEL);
	if (!msg)
		return MACH_SEND_NO_BUFFER;

	err = MACH_SEND_INVALID_DATA;
	if (copy_from_user(msg->data, args->send + sizeof(msg->header), msg->body_size))
		goto free;
	err = copy_in_header(msg, args);
	if (err)
		goto free;
	err = copy_in_aux(msg, args);
	if (err)
		goto free;
	if (msg->header.bits & MACH_MSGH_BITS_COMPLEX) {
		err = copy_in_descriptors(msg);
		if (err)
			goto free;
	}
	msg->pid = get_pid(task_tgid(current));
	msg->uid = cred->uid;
	msg->euid = cred->euid;
	darwin_audit_ids(&msg->auid, &msg->asid);
	msg->pid_version = darwin_pid_version(current);
	msg->gid = cred->gid;
	msg->egid = cred->egid;

	mach_lock();
	err = take_header_rights(space, msg, args->option & MACH_SEND_NOTIFY);
	if (err) {
		mach_unlock();
		goto free;
	}
	/* From there on, an error destroys the rights taken, as in XNU */
	err = take_body_rights(space, msg);
	if (err)
		mach_message_drop(msg);
	mach_unlock();
	if (err)
		return err;
	deallocate_sent(msg);
	*ret = msg;
	return 0;
free:
	mach_message_free(msg);
	return err;
}

/* Whatever the limit is: for the kernel, and for send-once rights */
void mach_message_queue(struct mach_message *msg)
{
	struct mach_port *port = msg->dest.port;

	mach_assert_locked();
	if (port->dead) {
		mach_message_drop(msg);
		return;
	}
	list_add_tail(&msg->node, &port->messages);
	port->nr_messages++;
	mach_wake_receivers(port);
}

bool mach_port_is_full(const struct mach_port *port)
{
	return port->nr_messages >= port->limit;
}

/*
 * Sleep between two looks at a port, without the lock. Returns true if the
 * deadline is over.
 */
static bool sleep_unlocked(ktime_t *deadline)
{
	bool expired;

	mach_unlock_to_sleep();
	expired = !schedule_hrtimeout_range(deadline, 0, HRTIMER_MODE_ABS);
	mach_lock();
	return expired;
}

/* A message sent on a dead port is lost, which is not an error */
static u32 queue_message(struct mach_message *msg, ktime_t *deadline)
{
	struct mach_port *port = msg->dest.port;
	bool expired = false;
	DEFINE_WAIT(wait);
	u32 err = 0;

	mach_lock();
	/* Once queued, the message can go away, and the right in it */
	mach_port_get(port);
	if (msg->dest.type == MACH_MSG_TYPE_MOVE_SEND) {
		for (;;) {
			prepare_to_wait_exclusive(&port->senders, &wait, MACH_WAIT_STATE);
			if (port->dead || !mach_port_is_full(port))
				break;
			if (expired) {
				err = MACH_SEND_TIMED_OUT;
				break;
			}
			if (signal_pending(current)) {
				err = MACH_SEND_INTERRUPTED;
				break;
			}
			expired = sleep_unlocked(deadline);
		}
		finish_wait(&port->senders, &wait);
	}
	if (!err)
		mach_message_queue(msg);
	/* This task may have taken the wakeup of another */
	if (!mach_port_is_full(port))
		wake_up_interruptible(&port->senders);
	mach_unlock();
	mach_port_put(port);
	return err;
}

/* Receiving */

/*
 * A receiver that does not expect a guarded port loses it, and gets a null one in
 * a descriptor that it knows
 */
static void drop_guarded_ports(struct mach_message *msg)
{
	struct mach_descriptor *desc;
	unsigned int i;

	for (i = 0; i < msg->nr_descriptors; i++) {
		desc = &msg->descriptors[i];
		if (desc->type != MACH_MSG_GUARDED_PORT_DESCRIPTOR)
			continue;
		mach_right_drop(&desc->right);
		*desc = (struct mach_descriptor){
			.type = MACH_MSG_PORT_DESCRIPTOR,
			.right.type = MACH_MSG_TYPE_MOVE_RECEIVE,
		};
	}
}

/* The new guard is the address of the message, and goes in the descriptor */
static void make_guard(struct mach_port *port, struct mach_descriptor *desc,
		       const void __user *user, bool returned)
{
	desc->address = 0;
	if (IS_ERR_OR_NULL(port) || !(desc->deallocate & MACH_MSG_GUARD_FLAGS_IMMOVABLE_RECEIVE))
		return;
	/* It can be sent again if it comes back to its sender */
	mach_port_set_guard(port, (unsigned long)user, returned ? 0 : MPG_IMMOVABLE_RECEIVE);
	desc->address = (unsigned long)user;
	desc->deallocate &= ~MACH_MSG_GUARD_FLAGS_UNGUARDED_ON_SEND;
}

/*
 * Give the rights of a message to the receiver: names replace them. This is also
 * for a sender who gets a message @returned.
 */
static u32 insert_rights(struct mach_space *space, struct mach_message *msg,
			 const void __user *user, bool returned)
{
	struct mach_descriptor *desc;
	struct mach_right *rights;
	unsigned int i, j, count;
	struct mach_port *port;
	u32 err = 0, *names;

	for (i = 0; i < msg->nr_descriptors; i++) {
		desc = &msg->descriptors[i];
		rights = mach_descriptor_rights(desc, &count);
		names = desc->ports ? desc->data : &desc->name;
		if (mach_descriptor_is_port(desc))
			desc->disposition = desc->right.type;
		else if (desc->type == MACH_MSG_OOL_PORTS_DESCRIPTOR)
			desc->disposition = taken_type(desc->disposition);
		for (j = 0; j < count; j++) {
			port = rights[j].port;
			if (!mach_right_insert(space, &rights[j], &names[j])) {
				if (desc->type == MACH_MSG_GUARDED_PORT_DESCRIPTOR)
					make_guard(port, desc, user, returned);
			} else {
				mach_right_drop(&rights[j]);
				names[j] = MACH_PORT_NULL;
				err = MACH_RCV_BODY_ERROR | MACH_MSG_IPC_SPACE;
			}
			cond_resched();
		}
	}
	return err;
}

static u32 map_out_of_line(struct mach_message *msg)
{
	struct mach_descriptor *desc;
	unsigned long address;
	unsigned int i;
	u32 err = 0, size;

	for (i = 0; i < msg->nr_descriptors; i++) {
		desc = &msg->descriptors[i];
		if (mach_descriptor_is_port(desc))
			continue;
		address = 0;
		size = out_of_line_size(desc);
		if (desc->data) {
			address = vm_mmap(NULL, 0, size, PROT_READ | PROT_WRITE,
					  MAP_PRIVATE | MAP_ANONYMOUS, 0);
			if (IS_ERR_VALUE(address)) {
				address = 0;
			} else if (copy_to_user((void __user *)address, desc->data,
						size)) {
				vm_munmap(address, size);
				address = 0;
			}
			if (!address) {
				desc->size = 0;
				err = MACH_RCV_BODY_ERROR | MACH_MSG_VM_SPACE;
			}
		}
		desc->address = address;
		/*
		 * For the receiver, this tells if the memory is its own to free, no
		 * matter what the sender did with its copy
		 */
		desc->deallocate = desc->copy == MACH_MSG_VIRTUAL_COPY;
	}
	return err;
}

/* How much of the trailer the receiver asks for */
static u32 trailer_size(u32 option)
{
	switch (MACH_RCV_TRAILER_ELEMENTS(option)) {
	case 0:
		return offsetof(struct mach_msg_trailer, seqno);
	case 1:
		return offsetof(struct mach_msg_trailer, sender);
	case 2:
		return offsetof(struct mach_msg_trailer, audit);
	case 3:
		return offsetof(struct mach_msg_trailer, context);
	case 4:
		return offsetof(struct mach_msg_trailer, allowed);
	}
	return sizeof(struct mach_msg_trailer);
}

/*
 * For a program, launchd is whoever receives the messages to its bootstrap
 * port. The libraries of macOS only believe answers of process 1.
 */
static bool from_launchd(struct mach_space *space, const struct mach_message *msg)
{
	struct mach_port *port;
	bool ret = false;

	mach_lock();
	port = space->bootstrap.port;
	if (mach_right_valid(&space->bootstrap) && port->kind == MACH_PORT_QUEUE &&
	    port->space && port->space != space)
		ret = port->space->key->pids[PIDTYPE_TGID] == msg->pid;
	mach_unlock();
	return ret;
}

static void fill_trailer(struct mach_space *space, struct mach_msg_trailer *trailer,
			 const struct mach_message *msg, u32 size)
{
	struct user_namespace *ns = current_user_ns();

	*trailer = (struct mach_msg_trailer){ .size = size, .seqno = msg->seqno };
	trailer->context[0] = lower_32_bits(msg->context);
	trailer->context[1] = upper_32_bits(msg->context);
	if (!msg->pid) {
		/* The security token of the kernel */
		trailer->sender[1] = 1;
		return;
	}
	trailer->sender[0] = from_kuid_munged(ns, msg->euid);
	trailer->sender[1] = from_kgid_munged(ns, msg->egid);
	trailer->audit[0] = msg->auid;
	trailer->audit[1] = trailer->sender[0];
	trailer->audit[2] = trailer->sender[1];
	trailer->audit[3] = from_kuid_munged(ns, msg->uid);
	trailer->audit[4] = from_kgid_munged(ns, msg->gid);
	trailer->audit[5] = from_launchd(space, msg) ? 1 : pid_vnr(msg->pid);
	trailer->audit[6] = msg->asid;
	trailer->audit[7] = msg->pid_version;
}

static u32 copy_out(struct mach_message *msg, void __user *user,
		    const struct mach_msg_trailer *trailer)
{
	unsigned int i;

	msg->header.size = mach_message_size(msg);
	if (copy_to_user(user, &msg->header, sizeof(msg->header)))
		return MACH_RCV_INVALID_DATA;
	user += sizeof(msg->header);
	if (msg->header.bits & MACH_MSGH_BITS_COMPLEX) {
		if (put_user(msg->nr_descriptors, (u32 __user *)user))
			return MACH_RCV_INVALID_DATA;
		user += sizeof(u32);
	}
	for (i = 0; i < msg->nr_descriptors; i++) {
		if (put_descriptor(&msg->descriptors[i], user))
			return MACH_RCV_INVALID_DATA;
		user += user_descriptor_size(msg->descriptors[i].type);
	}
	if (copy_to_user(user, msg->body, msg->body_size) ||
	    (trailer && copy_to_user(user + msg->body_size, trailer, trailer->size)))
		return MACH_RCV_INVALID_DATA;
	return 0;
}

/* Whoever does not ask for the voucher does not see that there is one */
static void give_voucher(struct mach_space *space, struct mach_message *msg)
{
	struct mach_msg_header *header = &msg->header;

	header->voucher = MACH_PORT_NULL;
	if (!MACH_MSGH_BITS_VOUCHER(header->bits))
		return;
	if (mach_right_insert(space, &msg->voucher, &header->voucher))
		mach_right_drop(&msg->voucher);
	header->bits = (header->bits & ~MACH_MSGH_BITS_VOUCHER_MASK) |
		       MACH_MSG_TYPE_MOVE_SEND << 16;
}

/*
 * A message that could not be sent goes back to its sender, who can send it
 * again: the rights and the memory in it may have new names and addresses.
 */
static void return_message(struct mach_space *space, struct mach_message *msg,
			   void __user *user)
{
	struct mach_msg_header *header = &msg->header;

	mach_lock();
	header->bits = (header->bits & (MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS_VOUCHER_MASK)) |
		       MACH_MSGH_BITS(msg->dest.type, msg->reply.type);
	if (mach_right_insert(space, &msg->dest, &header->remote_port))
		header->remote_port = MACH_PORT_NULL;
	if (mach_right_insert(space, &msg->reply, &header->local_port))
		header->local_port = MACH_PORT_NULL;
	give_voucher(space, msg);
	insert_rights(space, msg, user, true);
	mach_right_drop(&msg->dest);
	mach_right_drop(&msg->reply);
	mach_unlock();

	map_out_of_line(msg);
	copy_out(msg, user, NULL);
	mach_message_free(msg);
}

static u32 send(struct mach_space *space, const struct msg_args *args, ktime_t *deadline)
{
	struct mach_message *msg;
	u32 err;

	err = copy_in(space, args, &msg);
	if (err)
		return err;
	if (msg->dest.port->kind != MACH_PORT_QUEUE) {
		mach_service(space, msg);
		return 0;
	}
	err = queue_message(msg, deadline);
	if (err)
		return_message(space, msg, args->send);
	return err;
}

/* What to tell about a message that is too large */
struct msg_needs {
	u32	size;
	u32	aux_size;
	u32	name;		/* Of the port that has it */
};

/* The data that goes along is only for programs that know of it */
static bool fits(const struct mach_message *msg, const struct msg_args *args, u32 trailer,
		 struct msg_needs *needs)
{
	needs->size = mach_message_size(msg);
	needs->aux_size = msg->aux ? msg->aux->size : 0;
	return (u64)needs->size + trailer <= args->rcv_size &&
	       (!args->vector || needs->aux_size <= args->rcv_aux_size);
}

/* Wait for a message that fits. If it does not, this is an error. */
static u32 dequeue_message(struct mach_space *space, const struct msg_args *args,
			   u32 trailer, ktime_t *deadline, struct mach_message **ret,
			   struct msg_needs *needs)
{
	u32 name = args->rcv_name;
	struct mach_port *port, *from;
	struct mach_message *msg;
	struct mach_entry *entry;
	bool expired = false;
	DEFINE_WAIT(wait);
	u32 err = 0;

	mach_lock();
	entry = mach_entry_find(space, name);
	if (!entry || !(entry->type & (MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_PORT_SET))) {
		mach_unlock();
		return MACH_RCV_INVALID_NAME;
	}
	port = mach_port_get(entry->port);

	for (;;) {
		prepare_to_wait_exclusive(&port->receivers, &wait, MACH_WAIT_STATE);
		if (port->dead) {
			err = MACH_RCV_PORT_DIED;
			break;
		}
		if (port->space != space) {
			err = MACH_RCV_PORT_CHANGED;
			break;
		}
		from = port->kind == MACH_PORT_SET ? mach_set_next(port) : port;
		if (from && !list_empty(&from->messages))
			break;
		if (expired) {
			err = MACH_RCV_TIMED_OUT;
			break;
		}
		if (signal_pending(current)) {
			err = MACH_RCV_INTERRUPTED;
			break;
		}
		expired = sleep_unlocked(deadline);
	}
	finish_wait(&port->receivers, &wait);

	if (!err) {
		msg = list_first_entry(&from->messages, struct mach_message, node);
		needs->name = from == port ? name : mach_port_name(space, from);
		if (!fits(msg, args, trailer, needs))
			err = MACH_RCV_TOO_LARGE;
	}
	if (!err || (err == MACH_RCV_TOO_LARGE && !(args->option & MACH_RCV_LARGE))) {
		list_del(&msg->node);
		from->nr_messages--;
		msg->seqno = from->seqno++;
		msg->context = from->context;
		msg->name = needs->name;
		*ret = msg;
		if (from != port)
			mach_set_rotate(port, from);
		if (!mach_port_is_full(from)) {
			wake_up_interruptible(&from->senders);
			mach_notify_send_possible(from);
		}
	}
	/* This task may have taken the wakeup of another */
	if (port->dead)
		from = NULL;
	else
		from = port->kind == MACH_PORT_SET ? mach_set_next(port) : port;
	if (from && !list_empty(&from->messages))
		mach_wake_receivers(from);
	mach_unlock();
	mach_port_put(port);
	return err;
}

/*
 * The message is still there, for a second try with more space. macOS 13 takes care
 * not to write out of what there is, older versions do not.
 */
static u32 tell_needs(const struct msg_args *args, const struct msg_needs *needs)
{
	u32 room = args->msg2 ? args->rcv_size : sizeof(struct mach_msg_header);
	struct mach_msg_header __user *to = args->rcv;

	if ((room >= offsetofend(struct mach_msg_header, size) &&
	     put_user(needs->size, &to->size)) ||
	    (room >= offsetofend(struct mach_msg_header, local_port) &&
	     args->option & MACH_RCV_LARGE_IDENTITY && put_user(needs->name, &to->local_port)) ||
	    (args->rcv_aux_size && put_user(needs->aux_size, &args->rcv_aux->size)))
		return MACH_RCV_INVALID_DATA;
	return MACH_RCV_TOO_LARGE;
}

/* A receiver that expects such data finds a header even if there is none */
static int copy_out_aux(const struct mach_message *msg, const struct msg_args *args)
{
	static const struct mach_msg_aux_header none;
	const struct mach_msg_aux_header *aux = msg->aux ?: &none;
	u32 size = max_t(u32, aux->size, sizeof(none));

	if (!args->rcv_aux_size)
		return 0;
	return copy_to_user(args->rcv_aux, aux, size) ? -EFAULT : 0;
}

static u32 receive(struct mach_space *space, const struct msg_args *args, ktime_t *deadline)
{
	u32 err, err2, option = args->option, trailer_len = trailer_size(option);
	void __user *user = args->rcv;
	struct mach_message *msg = NULL;
	struct mach_msg_trailer trailer;
	struct mach_msg_header *header;
	struct msg_needs needs;

	err = dequeue_message(space, args, trailer_len, deadline, &msg, &needs);
	if (!msg)
		return err == MACH_RCV_TOO_LARGE ? tell_needs(args, &needs) : err;

	header = &msg->header;
	if (!(option & MACH_RCV_VOUCHER))
		header->bits &= ~MACH_MSGH_BITS_VOUCHER_MASK;
	header->bits = (header->bits & (MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS_VOUCHER_MASK)) |
		       MACH_MSGH_BITS(msg->reply.type, msg->dest.type);
	header->local_port = msg->name;

	mach_lock();
	/* Sending it has used the right */
	mach_right_used(&msg->dest);
	if (err) {
		/* Only the header is left, if it fits at all */
		if (args->rcv_size < sizeof(*header) + trailer_len) {
			mach_message_drop(msg);
			mach_unlock();
			return err;
		}
		for (unsigned int i = 0; i < msg->nr_descriptors; i++) {
			mach_descriptor_drop(&msg->descriptors[i]);
			kvfree(msg->descriptors[i].data);
			kvfree(msg->descriptors[i].ports);
		}
		msg->nr_descriptors = 0;
		msg->body_size = 0;
		if (msg->aux)
			msg->aux->size = sizeof(*msg->aux);
		header->bits &= ~MACH_MSGH_BITS_COMPLEX;
	}
	if (mach_right_insert(space, &msg->reply, &header->remote_port)) {
		mach_right_drop(&msg->reply);
		header->remote_port = MACH_PORT_NULL;
		err = err ?: MACH_RCV_BODY_ERROR | MACH_MSG_IPC_SPACE;
	}
	give_voucher(space, msg);
	mach_right_drop(&msg->voucher);
	if (!(option & MACH_RCV_GUARDED_DESC))
		drop_guarded_ports(msg);
	err2 = insert_rights(space, msg, user, false);
	err = err ?: err2;
	mach_unlock();

	err2 = map_out_of_line(msg);
	err = err ?: err2;
	fill_trailer(space, &trailer, msg, trailer_len);
	if (copy_out(msg, user, &trailer) || copy_out_aux(msg, args))
		err = MACH_RCV_INVALID_DATA;
	mach_message_free(msg);
	return err;
}

static u32 send_and_receive(struct mach_space *space, const struct msg_args *args)
{
	ktime_t deadline;
	u32 err;

	/* The time given is for each part */
	if (args->option & MACH_SEND_MSG) {
		deadline = ktime_add_ms(ktime_get(), args->timeout);
		err = send(space, args, args->option & MACH_SEND_TIMEOUT ? &deadline : NULL);
		if (err)
			return err;
	}
	if (args->option & MACH_RCV_MSG) {
		if (args->vector && !args->rcv)
			return MACH_RCV_INVALID_ARGUMENTS;
		deadline = ktime_add_ms(ktime_get(), args->timeout);
		return receive(space, args, args->option & MACH_RCV_TIMEOUT ? &deadline : NULL);
	}
	return MACH_MSG_SUCCESS;
}

/* mach_msg_overwrite_trap(), and mach_msg_trap() with a last argument that is 0 */
u32 mach_msg(struct mach_space *space, const unsigned long *args)
{
	/* args[6] is for notifications that no longer exist */
	struct msg_args msg = {
		.option		= args[1],
		.timeout	= args[5],
		.send		= (void __user *)args[0],
		.send_size	= args[2],
		.rcv		= (void __user *)(args[7] ?: args[0]),
		.rcv_size	= args[3],
		.rcv_name	= args[4],
	};

	return send_and_receive(space, &msg);
}

/*
 * The message, or the message and what goes along with it. What is wrong for the
 * receiver does not keep the message from being sent.
 */
static u32 copy_in_vectors(struct msg_args *msg, const void __user *user, u32 nr_send,
			   u32 nr_rcv)
{
	bool sends = msg->option & MACH_SEND_MSG;
	struct mach_msg_vector vecs[2] = {}, *aux = &vecs[1];
	u32 nr = max(nr_send, nr_rcv);

	if (!nr)
		return sends ? MACH_SEND_MSG_TOO_SMALL : MACH_RCV_INVALID_ARGUMENTS;
	if (nr > ARRAY_SIZE(vecs) || copy_from_user(vecs, user, nr * sizeof(vecs[0])))
		return sends ? MACH_SEND_INVALID_DATA : MACH_RCV_INVALID_ARGUMENTS;

	if (sends) {
		if (!nr_send)
			return MACH_SEND_MSG_TOO_SMALL;
		if (!vecs[0].data)
			return MACH_SEND_INVALID_DATA;
		msg->send = u64_to_user_ptr(vecs[0].data);
		msg->send_size = vecs[0].send_size;
	}
	if (sends && nr_send == 2 && aux->send_size) {
		if (!aux->data)
			return MACH_SEND_INVALID_DATA;
		if (aux->send_size < sizeof(struct mach_msg_aux_header))
			return MACH_SEND_AUX_TOO_SMALL;
		if (aux->send_size > MACH_MSG_AUX_MAX)
			return MACH_SEND_AUX_TOO_LARGE;
		msg->send_aux = u64_to_user_ptr(aux->data);
		msg->send_aux_size = aux->send_size;
	}

	/* Nowhere to receive is an error, but only once the message has been sent */
	if (!nr_rcv)
		return 0;
	if (nr_rcv == 2) {
		msg->rcv_aux = u64_to_user_ptr(aux->rcv_data ?: aux->data);
		msg->rcv_aux_size = aux->rcv_size;
		if (!msg->rcv_aux || aux->rcv_size < sizeof(struct mach_msg_aux_header))
			return 0;
	}
	msg->rcv = u64_to_user_ptr(vecs[0].rcv_data ?: vecs[0].data);
	msg->rcv_size = vecs[0].rcv_size;
	return 0;
}

/*
 * What macOS 13 and later use for all messages. The program tells what it sends to,
 * but this is not checked: XNU only does it to find out programs that were misled.
 */
u32 mach_msg2(struct mach_space *space, const unsigned long *args)
{
	void __user *data = (void __user *)args[0];
	u64 option = args[1];
	struct msg_args msg = {
		.option		= option,
		.timeout	= args[7],
		.msg2		= true,
		.vector		= option & MACH64_MSG_VECTOR,
		.header		= {
			.bits		= args[2],
			.remote_port	= args[3],
			.local_port	= (u64)args[3] >> 32,
			.voucher	= args[4],
			.id		= (u64)args[4] >> 32,
		},
		.nr_descriptors	= args[5],
		.rcv_name	= (u64)args[5] >> 32,
	};
	u32 send_size = (u64)args[2] >> 32, rcv_size = args[6], err;

	if (option & MACH_SEND_MSG &&
	    (hweight64(option & MACH64_SEND_DEST_MASK) != 1 ||
	     (msg.vector && !(option & (MACH64_SEND_MQ_CALL | MACH64_SEND_ANY)))))
		return MACH_SEND_INVALID_OPTIONS;

	if (msg.vector) {
		err = copy_in_vectors(&msg, data, send_size, rcv_size);
		if (err)
			return err;
	} else {
		msg.send = data;
		msg.send_size = send_size;
		msg.rcv = data;
		msg.rcv_size = rcv_size;
	}
	return send_and_receive(space, &msg);
}
