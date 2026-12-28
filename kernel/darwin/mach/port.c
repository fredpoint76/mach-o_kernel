// SPDX-License-Identifier: GPL-2.0
/*
 * Ports, rights on them, and the names that processes give to these rights.
 */
#include <linux/darwin.h>
#include <linux/file.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/rbtree.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>

#include "internal.h"

/* As XNU, never give out small names: some programs take these as errors */
/* A name is an index, 6 bits for the generation, and 2 bits that are set */
#define MACH_NAME_INDEX_MAX	0xfffffe
#define MACH_NAME_GENERATIONS	64

static u32 mach_name(u32 index, u32 generation)
{
	return index << 8 | generation << 2 | 3;
}

static u32 mach_name_index(u32 name)
{
	return name >> 8;
}

static DEFINE_MUTEX(mutex);
/* Messages to free, whose rights are still to be dropped */
static LIST_HEAD(dropped);
static DEFINE_HASHTABLE(spaces, 8);

struct mach_port *mach_host_port;
struct mach_port *mach_clock_ports[2];
struct mach_port *mach_io_master_port;
struct mach_port *mach_io_power_port;
struct mach_port *mach_io_root_port;
struct mach_port *mach_voucher_port;

void mach_lock(void)
{
	mutex_lock(&mutex);
}

void mach_descriptor_drop(struct mach_descriptor *desc)
{
	unsigned int i, count;
	struct mach_right *rights = mach_descriptor_rights(desc, &count);

	for (i = 0; i < count; i++)
		mach_right_drop(&rights[i]);
}

static void free_dropped(void)
{
	struct mach_message *msg;
	unsigned int i;

	/* Dropping a receive right can add to the list */
	while ((msg = list_first_entry_or_null(&dropped, struct mach_message, node))) {
		list_del(&msg->node);
		mach_right_drop(&msg->dest);
		mach_right_drop(&msg->reply);
		mach_right_drop(&msg->voucher);
		for (i = 0; i < msg->nr_descriptors; i++)
			mach_descriptor_drop(&msg->descriptors[i]);
		mach_message_free(msg);
		cond_resched();
	}
}

void mach_unlock(void)
{
	free_dropped();
	mutex_unlock(&mutex);
}

void mach_unlock_to_sleep(void)
{
	WARN_ON_ONCE(!list_empty(&dropped));
	mutex_unlock(&mutex);
}

void mach_assert_locked(void)
{
	lockdep_assert_held(&mutex);
}

void mach_message_drop(struct mach_message *msg)
{
	mach_assert_locked();
	list_add_tail(&msg->node, &dropped);
}

/* Ports */

struct mach_port *mach_port_alloc(enum mach_port_kind kind)
{
	struct mach_port *port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);

	if (!port)
		return NULL;
	refcount_set(&port->refs, 1);
	port->kind = kind;
	INIT_LIST_HEAD(&port->requests);
	init_waitqueue_head(&port->receivers);
	if (kind == MACH_PORT_QUEUE) {
		INIT_LIST_HEAD(&port->messages);
		INIT_LIST_HEAD(&port->sets);
		port->limit = MACH_PORT_QLIMIT_DEFAULT;
		init_waitqueue_head(&port->senders);
	} else if (kind == MACH_PORT_SET) {
		INIT_LIST_HEAD(&port->members);
	} else {
		INIT_LIST_HEAD(&port->object);
	}
	return port;
}

struct mach_port *mach_port_get(struct mach_port *port)
{
	refcount_inc(&port->refs);
	return port;
}

void mach_port_put(struct mach_port *port)
{
	if (!refcount_dec_and_test(&port->refs))
		return;
	/* The receive right owns a reference: it went away, and the messages too */
	if (port->kind == MACH_PORT_QUEUE)
		WARN_ON_ONCE(!list_empty(&port->messages));
	if (port->kind == MACH_PORT_THREAD)
		put_pid(port->thread);
	if (port->kind == MACH_PORT_QUEUE)
		kfree(port->timer);
	if (port->kind == MACH_PORT_MEMORY)
		fput(port->memory.file);
	if (port->kind == MACH_PORT_FILE)
		fput(port->file);
	kfree(port);
}

static void member_remove(struct mach_member *member)
{
	list_del(&member->in_port);
	list_del(&member->in_set);
	kfree(member);
}

/* Whoever gets the receive right next makes its own */
static void clear_guard(struct mach_port *port)
{
	if (port->guarded)
		port->context = 0;
	port->guarded = false;
	port->strict = false;
	port->immovable = false;
}

static void leave_sets(struct mach_port *port)
{
	struct mach_member *member, *next;

	list_for_each_entry_safe(member, next, &port->sets, in_port)
		member_remove(member);
}

/* Notifications. Each is sent with the send-once right given for it. */

static struct mach_message *notification(struct mach_right *right, u32 id, unsigned int words)
{
	struct mach_message *msg = mach_message_alloc(words * sizeof(u32),
						      GFP_KERNEL | __GFP_NOFAIL);

	msg->header.id = id;
	msg->dest = *right;
	*right = (struct mach_right){};
	return msg;
}

/* About a name, or a count. No right means that nobody asked for it. */
static void notify_value(struct mach_right *right, u32 id, u32 value)
{
	static const struct mig_ndr_record ndr = { .int_rep = 1 };
	struct mach_message *msg;

	if (!mach_right_valid(right)) {
		*right = (struct mach_right){};
		return;
	}
	BUILD_BUG_ON(sizeof(ndr) != 2 * sizeof(u32));
	msg = notification(right, id, 3);
	memcpy(msg->body, &ndr, sizeof(ndr));
	msg->body[2] = value;
	mach_message_queue(msg);
}

/* The port has a new send right, not counting several ones of a name */
static void send_right_added(struct mach_port *port)
{
	if (port->kind == MACH_PORT_QUEUE)
		port->nr_send++;
}

static void send_right_removed(struct mach_port *port)
{
	if (port->kind != MACH_PORT_QUEUE || port->dead)
		return;
	if (WARN_ON_ONCE(!port->nr_send) || --port->nr_send)
		return;
	notify_value(&port->no_senders, MACH_NOTIFY_NO_SENDERS, port->make_send_count);
}

static struct mach_right entry_cancel_request(struct mach_entry *entry)
{
	struct mach_right notify = entry->notify;

	list_del_init(&entry->request);
	entry->notify = (struct mach_right){};
	entry->send_possible = false;
	entry->armed = false;
	return notify;
}

/* The dead name has one more reference, for the notification */
static void notify_dead_names(struct mach_port *port)
{
	struct mach_entry *entry, *next;
	struct mach_right notify;

	list_for_each_entry_safe(entry, next, &port->requests, request) {
		notify = entry_cancel_request(entry);
		if (entry->urefs < MACH_PORT_UREFS_MAX)
			entry->urefs++;
		notify_value(&notify, MACH_NOTIFY_DEAD_NAME, entry->name);
	}
}

/* The queue of the port has space again */
void mach_notify_send_possible(struct mach_port *port)
{
	struct mach_entry *entry, *next;
	struct mach_right notify;

	mach_assert_locked();
	list_for_each_entry_safe(entry, next, &port->requests, request) {
		if (!entry->armed)
			continue;
		notify = entry_cancel_request(entry);
		notify_value(&notify, MACH_NOTIFY_SEND_POSSIBLE, entry->name);
	}
}

/* A message to the port may fail: tell when to try again, if this was asked for */
void mach_arm_send_possible(struct mach_entry *entry)
{
	if (entry->send_possible && entry->port->kind == MACH_PORT_QUEUE &&
	    mach_port_is_full(entry->port))
		entry->armed = true;
}

/* Send the receive right to whoever wants it back. Returns false if nobody does. */
static bool send_back(struct mach_port *port)
{
	struct mach_descriptor *desc;
	struct mach_port *dest;
	struct mach_message *msg;

	if (port->kind != MACH_PORT_QUEUE || port->dead || !mach_right_valid(&port->destroyed))
		return false;
	dest = port->destroyed.port;
	if (dest->dead || dest->kind != MACH_PORT_QUEUE || mach_is_circular(port, dest))
		return false;

	port->space = NULL;
	clear_guard(port);
	leave_sets(port);
	wake_up_all(&port->receivers);

	desc = kvcalloc(1, sizeof(*desc), GFP_KERNEL_ACCOUNT | __GFP_NOFAIL);
	desc->type = MACH_MSG_PORT_DESCRIPTOR;
	desc->right = (struct mach_right){ mach_port_get(port), MACH_MSG_TYPE_MOVE_RECEIVE };
	port->transit = dest;
	msg = notification(&port->destroyed, MACH_NOTIFY_PORT_DESTROYED, 0);
	msg->header.bits = MACH_MSGH_BITS_COMPLEX;
	msg->descriptors = desc;
	msg->nr_descriptors = 1;
	mach_message_queue(msg);
	return true;
}

/* All send rights become dead names, when somebody looks at them */
/* Let a thread run again, no matter how many times it was suspended */
void mach_thread_release(struct mach_port *port)
{
	mach_assert_locked();
	port->suspended = 0;
	if (port->stop)
		darwin_thread_continue(port->stop);
	port->stop = NULL;
}

static void port_kill(struct mach_port *port)
{
	struct mach_member *member, *next;

	mach_assert_locked();
	if (port->dead)
		return;
	port->dead = true;
	port->space = NULL;
	notify_dead_names(port);
	if (port->kind == MACH_PORT_QUEUE) {
		port->transit = NULL;
		leave_sets(port);
		if (port->timer)
			mach_timer_stop(port->timer);
		port->nr_messages = 0;
		list_splice_tail_init(&port->messages, &dropped);
		wake_up_all(&port->receivers);
		wake_up_all(&port->senders);
		/* Their holders get to know that they are dropped */
		mach_right_drop(&port->no_senders);
		mach_right_drop(&port->destroyed);
	} else if (port->kind == MACH_PORT_SET) {
		list_for_each_entry_safe(member, next, &port->members, in_set)
			member_remove(member);
		wake_up_all(&port->receivers);
	} else if (port->kind == MACH_PORT_SEMAPHORE) {
		mach_semaphore_terminate(port);
	} else if (port->kind == MACH_PORT_THREAD) {
		mach_thread_release(port);
	}
}

/* Rights */

struct mach_right mach_make_send(struct mach_port *port)
{
	send_right_added(port);
	return (struct mach_right){ mach_port_get(port), MACH_MSG_TYPE_MOVE_SEND };
}

/*
 * Whoever waits for the answer to a request would wait forever if the
 * send-once right for it is dropped: a message says so.
 */
static void notify_send_once(struct mach_right *right)
{
	mach_message_queue(notification(right, MACH_NOTIFY_SEND_ONCE, 0));
}

void mach_right_used(struct mach_right *right)
{
	struct mach_right old = *right;

	mach_assert_locked();
	*right = (struct mach_right){};
	if (old.type == MACH_MSG_TYPE_MOVE_SEND)
		send_right_removed(old.port);
	else
		old.port->nr_send_once--;
	mach_port_put(old.port);
}

void mach_right_drop(struct mach_right *right)
{
	struct mach_right old = *right;

	mach_assert_locked();
	*right = (struct mach_right){};
	if (!mach_right_valid(&old))
		return;
	if (old.type == MACH_MSG_TYPE_MOVE_SEND_ONCE && !old.port->dead &&
	    old.port->kind == MACH_PORT_QUEUE) {
		notify_send_once(&old);
		return;
	}
	if (old.type == MACH_MSG_TYPE_MOVE_SEND)
		send_right_removed(old.port);
	if (old.type == MACH_MSG_TYPE_MOVE_RECEIVE && !send_back(old.port))
		port_kill(old.port);
	mach_port_put(old.port);
}

/* Names */

static int entry_cmp(const struct mach_port *port, const struct mach_entry *entry)
{
	return port < entry->port ? -1 : port > entry->port;
}

static int entry_find_cmp(const void *key, const struct rb_node *node)
{
	return entry_cmp(key, rb_entry(node, struct mach_entry, node));
}

static bool entry_less(struct rb_node *a, const struct rb_node *b)
{
	return entry_cmp(rb_entry(a, struct mach_entry, node)->port,
			 rb_entry(b, struct mach_entry, node)) < 0;
}

static bool entry_in_tree(const struct mach_entry *entry)
{
	return entry->type & (MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_RECEIVE);
}

/* The name for send and receive rights on a port */
static struct mach_entry *entry_by_port(struct mach_space *space, struct mach_port *port)
{
	return rb_entry_safe(rb_find(port, &space->by_port, entry_find_cmp),
			     struct mach_entry, node);
}

/* Of a port whose receive right is in the space */
u32 mach_port_name(struct mach_space *space, struct mach_port *port)
{
	struct mach_entry *entry = entry_by_port(space, port);

	return entry ? entry->name : MACH_PORT_NULL;
}

/*
 * A name is not used again soon, so that using a stale one is an error: its
 * index is, but with another generation. Programs can choose names too, which
 * is why the new one can be in use.
 */
static int unused_name(struct mach_space *space, u32 *name)
{
	int index = ida_alloc_range(&space->indexes, 1, MACH_NAME_INDEX_MAX, GFP_KERNEL_ACCOUNT);
	unsigned long generation;
	void *old;

	if (index < 0)
		return KERN_RESOURCE_SHORTAGE;
	generation = xa_to_value(xa_load(&space->generations, index) ?: xa_mk_value(0));
	do {
		generation = (generation + 1) % MACH_NAME_GENERATIONS;
		*name = mach_name(index, generation);
	} while (xa_load(&space->names, *name));
	old = xa_store(&space->generations, index, xa_mk_value(generation), GFP_KERNEL_ACCOUNT);
	if (xa_is_err(old)) {
		ida_free(&space->indexes, index);
		return KERN_RESOURCE_SHORTAGE;
	}
	return KERN_SUCCESS;
}

/*
 * @name is MACH_PORT_NULL to get any name. Takes over the reference on the port,
 * unless it fails.
 */
static int entry_add(struct mach_space *space, u32 name, struct mach_port *port,
		     u32 type, struct mach_entry **ret)
{
	struct mach_entry *entry;
	int err;

	if (space->nr_names >= MACH_SPACE_MAX)
		return KERN_NO_SPACE;
	entry = kzalloc_obj(*entry, GFP_KERNEL_ACCOUNT);
	if (!entry)
		return KERN_RESOURCE_SHORTAGE;
	if (!name) {
		err = unused_name(space, &name);
		if (err) {
			kfree(entry);
			return err;
		}
		entry->has_index = true;
	}
	entry->name = name;
	entry->port = port;
	entry->type = type;
	INIT_LIST_HEAD(&entry->request);
	err = xa_insert(&space->names, name, entry, GFP_KERNEL_ACCOUNT);
	if (err) {
		if (entry->has_index)
			ida_free(&space->indexes, mach_name_index(name));
		kfree(entry);
		return err == -EBUSY ? KERN_NAME_EXISTS : KERN_RESOURCE_SHORTAGE;
	}
	/* A name that the program has chosen keeps others from its index */
	if (!entry->has_index && mach_name_index(name))
		entry->has_index = ida_alloc_range(&space->indexes, mach_name_index(name),
						   mach_name_index(name),
						   GFP_KERNEL_ACCOUNT) >= 0;
	if (entry_in_tree(entry))
		rb_add(&entry->node, &space->by_port, entry_less);
	space->nr_names++;
	*ret = entry;
	return KERN_SUCCESS;
}

static void entry_remove(struct mach_space *space, struct mach_entry *entry)
{
	struct mach_right notify;

	xa_erase(&space->names, entry->name);
	if (entry->has_index)
		ida_free(&space->indexes, mach_name_index(entry->name));
	if (entry_in_tree(entry))
		rb_erase(&entry->node, &space->by_port);
	space->nr_names--;
	notify = entry_cancel_request(entry);
	notify_value(&notify, MACH_NOTIFY_PORT_DELETED, entry->name);
	if (entry->port)
		mach_port_put(entry->port);
	kfree(entry);
}

static void entry_set_dead(struct mach_space *space, struct mach_entry *entry)
{
	if (entry_in_tree(entry))
		rb_erase(&entry->node, &space->by_port);
	mach_port_put(entry->port);
	entry->port = NULL;
	entry->type = MACH_PORT_TYPE_DEAD_NAME;
}

struct mach_entry *mach_entry_find(struct mach_space *space, u32 name)
{
	struct mach_entry *entry = xa_load(&space->names, name);

	mach_assert_locked();
	if (entry && entry->port && entry->port->dead)
		entry_set_dead(space, entry);
	return entry;
}

/* Can a right be made out of the ones of a name? */
bool mach_right_can_take(const struct mach_entry *entry, unsigned int disposition)
{
	switch (disposition) {
	case MACH_MSG_TYPE_MOVE_RECEIVE:
		return entry->type & MACH_PORT_TYPE_RECEIVE && !entry->port->immovable;
	case MACH_MSG_TYPE_MAKE_SEND:
	case MACH_MSG_TYPE_MAKE_SEND_ONCE:
		return entry->type & MACH_PORT_TYPE_RECEIVE;
	case MACH_MSG_TYPE_MOVE_SEND:
	case MACH_MSG_TYPE_COPY_SEND:
		return entry->type & (MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_DEAD_NAME);
	case MACH_MSG_TYPE_MOVE_SEND_ONCE:
		return entry->type & (MACH_PORT_TYPE_SEND_ONCE | MACH_PORT_TYPE_DEAD_NAME);
	}
	return false;
}

static void put_send(struct mach_space *space, struct mach_entry *entry, u32 count)
{
	entry->urefs -= count;
	if (entry->urefs)
		return;
	if (entry->type & MACH_PORT_TYPE_SEND)
		send_right_removed(entry->port);
	if (entry->type & MACH_PORT_TYPE_RECEIVE)
		entry->type &= ~MACH_PORT_TYPE_SEND;
	else
		entry_remove(space, entry);
}

struct mach_right mach_right_take(struct mach_space *space, struct mach_entry *entry,
				  unsigned int disposition)
{
	struct mach_right right = { MACH_DEAD, disposition };

	if (entry->port)
		right.port = mach_port_get(entry->port);

	switch (disposition) {
	case MACH_MSG_TYPE_MOVE_RECEIVE:
		right.port->space = NULL;
		right.port->make_send_count = 0;
		right.port->seqno = 0;
		clear_guard(right.port);
		leave_sets(right.port);
		wake_up_all(&right.port->receivers);
		if (entry->type & MACH_PORT_TYPE_SEND)
			entry->type &= ~MACH_PORT_TYPE_RECEIVE;
		else
			entry_remove(space, entry);
		break;
	case MACH_MSG_TYPE_MAKE_SEND_ONCE:
		right.type = MACH_MSG_TYPE_MOVE_SEND_ONCE;
		right.port->nr_send_once++;
		break;
	case MACH_MSG_TYPE_MAKE_SEND:
		right.port->make_send_count++;
		fallthrough;
	case MACH_MSG_TYPE_COPY_SEND:
		right.type = MACH_MSG_TYPE_MOVE_SEND;
		if (entry->port)
			send_right_added(entry->port);
		break;
	case MACH_MSG_TYPE_MOVE_SEND:
		if (entry->port)
			send_right_added(entry->port);
		fallthrough;
	case MACH_MSG_TYPE_MOVE_SEND_ONCE:
		if (entry->type & MACH_PORT_TYPE_SEND_ONCE)
			entry_remove(space, entry);
		else
			put_send(space, entry, 1);
		break;
	}
	return right;
}

/* Add a right to a name that already stands for its port */
static void entry_merge(struct mach_space *space, struct mach_entry *entry,
			struct mach_right *right)
{
	if (right->type == MACH_MSG_TYPE_MOVE_RECEIVE) {
		entry->type |= MACH_PORT_TYPE_RECEIVE;
		right->port->space = space;
		right->port->transit = NULL;
	} else {
		/* The name counts for one */
		if (entry->type & MACH_PORT_TYPE_SEND && entry->urefs)
			send_right_removed(right->port);
		entry->type |= MACH_PORT_TYPE_SEND;
		/* Counting stops there, as in XNU */
		if (entry->urefs < MACH_PORT_UREFS_MAX - 1)
			entry->urefs++;
	}
}

/* @name is MACH_PORT_NULL to get any name */
static int right_insert(struct mach_space *space, struct mach_right *right, u32 name,
			u32 *ret_name)
{
	struct mach_entry *entry = NULL;
	u32 type;
	int ret;

	mach_assert_locked();
	switch (right->type) {
	case MACH_MSG_TYPE_MOVE_RECEIVE:
		type = MACH_PORT_TYPE_RECEIVE;
		break;
	case MACH_MSG_TYPE_MOVE_SEND:
		type = MACH_PORT_TYPE_SEND;
		break;
	default:
		type = MACH_PORT_TYPE_SEND_ONCE;
		break;
	}

	if (type != MACH_PORT_TYPE_SEND_ONCE)
		entry = entry_by_port(space, right->port);
	if (entry) {
		if (name && name != entry->name)
			return KERN_RIGHT_EXISTS;
		/* The name has a reference already */
		mach_port_put(right->port);
	} else {
		ret = entry_add(space, name, right->port, type, &entry);
		if (ret)
			return ret;
	}
	if (type == MACH_PORT_TYPE_SEND_ONCE)
		entry->urefs = 1;
	else
		entry_merge(space, entry, right);
	*ret_name = entry->name;
	*right = (struct mach_right){};
	return KERN_SUCCESS;
}

int mach_right_insert(struct mach_space *space, struct mach_right *right, u32 *name)
{
	if (!right->port) {
		*name = MACH_PORT_NULL;
		return KERN_SUCCESS;
	}
	if (IS_ERR(right->port) || right->port->dead) {
		mach_right_drop(right);
		*name = MACH_PORT_DEAD;
		return KERN_SUCCESS;
	}
	return right_insert(space, right, MACH_PORT_NULL, name);
}

u32 mach_give_send(struct mach_space *space, struct mach_port *port)
{
	struct mach_right right = mach_make_send(port);
	u32 name;

	if (mach_right_insert(space, &right, &name)) {
		mach_right_drop(&right);
		return MACH_PORT_NULL;
	}
	return name;
}

int mach_right_copy_in(struct mach_space *space, u32 name, unsigned int disposition,
		       struct mach_right *right)
{
	struct mach_entry *entry = mach_entry_find(space, name);

	if (!entry)
		return KERN_INVALID_NAME;
	if (!mach_right_can_take(entry, disposition))
		return KERN_INVALID_RIGHT;
	*right = mach_right_take(space, entry, disposition);
	return KERN_SUCCESS;
}

int mach_right_insert_at(struct mach_space *space, struct mach_right *right, u32 name)
{
	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD)
		return KERN_INVALID_VALUE;
	if (!mach_right_valid(right) || right->port->dead)
		return KERN_INVALID_CAPABILITY;
	/* So that a dead name is seen as such */
	mach_entry_find(space, name);
	return right_insert(space, right, name, &name);
}

/* Operations on names. Null and dead names are never in a space. */

int mach_port_allocate(struct mach_space *space, u32 right, u32 *name)
{
	struct mach_right receive = { .type = MACH_MSG_TYPE_MOVE_RECEIVE };
	struct mach_entry *entry;
	struct mach_port *set;
	int ret;

	switch (right) {
	case MACH_PORT_RIGHT_RECEIVE:
		receive.port = mach_port_alloc(MACH_PORT_QUEUE);
		if (!receive.port)
			return KERN_RESOURCE_SHORTAGE;
		ret = mach_right_insert(space, &receive, name);
		mach_right_drop(&receive);
		return ret;
	case MACH_PORT_RIGHT_DEAD_NAME:
		ret = entry_add(space, MACH_PORT_NULL, NULL, MACH_PORT_TYPE_DEAD_NAME, &entry);
		if (ret)
			return ret;
		entry->urefs = 1;
		*name = entry->name;
		return KERN_SUCCESS;
	case MACH_PORT_RIGHT_PORT_SET:
		set = mach_port_alloc(MACH_PORT_SET);
		if (!set)
			return KERN_RESOURCE_SHORTAGE;
		ret = entry_add(space, MACH_PORT_NULL, set, MACH_PORT_TYPE_PORT_SET, &entry);
		if (ret) {
			mach_port_put(set);
			return ret;
		}
		set->space = space;
		*name = entry->name;
		return KERN_SUCCESS;
	default:
		return KERN_INVALID_VALUE;
	}
}

/* Forget a name, whatever its rights are */
static void entry_destroy(struct mach_space *space, struct mach_entry *entry)
{
	struct mach_right right = {};

	if (entry->type & (MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_PORT_SET))
		right.type = MACH_MSG_TYPE_MOVE_RECEIVE;
	else if (entry->type & MACH_PORT_TYPE_SEND_ONCE)
		right.type = MACH_MSG_TYPE_MOVE_SEND_ONCE;
	if (right.type)
		right.port = mach_port_get(entry->port);
	if (entry->type & MACH_PORT_TYPE_SEND)
		send_right_removed(entry->port);
	entry_remove(space, entry);
	mach_right_drop(&right);
}

int mach_port_destroy(struct mach_space *space, u32 name)
{
	struct mach_entry *entry;

	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD)
		return KERN_SUCCESS;
	entry = mach_entry_find(space, name);
	if (!entry)
		return KERN_INVALID_NAME;
	if (entry->type & MACH_PORT_TYPE_RECEIVE && entry->port->guarded && entry->port->context)
		return KERN_INVALID_RIGHT;
	entry_destroy(space, entry);
	return KERN_SUCCESS;
}

int mach_port_deallocate(struct mach_space *space, u32 name)
{
	struct mach_entry *entry;

	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD)
		return KERN_SUCCESS;
	entry = mach_entry_find(space, name);
	if (!entry)
		return KERN_INVALID_NAME;
	if (entry->type & (MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_DEAD_NAME))
		put_send(space, entry, 1);
	else if (entry->type & MACH_PORT_TYPE_SEND_ONCE)
		entry_destroy(space, entry);
	else
		return KERN_INVALID_RIGHT;
	return KERN_SUCCESS;
}

int mach_port_type(struct mach_space *space, u32 name, u32 *type)
{
	struct mach_entry *entry;

	if (name == MACH_PORT_DEAD) {
		*type = MACH_PORT_TYPE_DEAD_NAME;
		return KERN_SUCCESS;
	}
	entry = mach_entry_find(space, name);
	if (!entry)
		return KERN_INVALID_NAME;
	*type = entry->type;
	/*
	 * Requests to know when the queue has space look the same, although
	 * there are bits for them: like XNU, do not give these bits, as
	 * CoreFoundation takes a port that has them for an invalid one.
	 */
	if (!list_empty(&entry->request))
		*type |= MACH_PORT_TYPE_DNREQUEST;
	return KERN_SUCCESS;
}

int mach_port_get_refs(struct mach_space *space, u32 name, u32 right, u32 *refs)
{
	struct mach_entry *entry;

	if (right >= MACH_PORT_RIGHT_NUMBER)
		return KERN_INVALID_VALUE;
	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD) {
		if (right != MACH_PORT_RIGHT_SEND && right != MACH_PORT_RIGHT_SEND_ONCE)
			return KERN_INVALID_NAME;
		*refs = 1;
		return KERN_SUCCESS;
	}
	entry = mach_entry_find(space, name);
	if (!entry)
		return KERN_INVALID_NAME;
	if (!(entry->type & MACH_PORT_TYPE(right)))
		*refs = 0;
	else if (right == MACH_PORT_RIGHT_RECEIVE || right == MACH_PORT_RIGHT_PORT_SET)
		*refs = 1;
	else
		*refs = entry->urefs;
	return KERN_SUCCESS;
}

int mach_port_mod_refs(struct mach_space *space, u32 name, u32 right, s32 delta)
{
	struct mach_entry *entry;
	struct mach_right receive;
	s64 urefs;

	if (right >= MACH_PORT_RIGHT_NUMBER)
		return KERN_INVALID_VALUE;
	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD) {
		if (right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_SEND_ONCE)
			return KERN_SUCCESS;
		return KERN_INVALID_NAME;
	}
	entry = mach_entry_find(space, name);
	if (!entry)
		return KERN_INVALID_NAME;
	if (!(entry->type & MACH_PORT_TYPE(right)))
		return KERN_INVALID_RIGHT;

	switch (right) {
	case MACH_PORT_RIGHT_RECEIVE:
	case MACH_PORT_RIGHT_PORT_SET:
	case MACH_PORT_RIGHT_SEND_ONCE:
		if (!delta)
			return KERN_SUCCESS;
		if (delta != -1)
			return KERN_INVALID_VALUE;
		if (right != MACH_PORT_RIGHT_RECEIVE) {
			entry_destroy(space, entry);
			return KERN_SUCCESS;
		}
		if (entry->port->guarded)
			return KERN_INVALID_RIGHT;
		/* If there are send rights, the name becomes a dead one */
		receive = mach_right_take(space, entry, MACH_MSG_TYPE_MOVE_RECEIVE);
		mach_right_drop(&receive);
		return KERN_SUCCESS;
	default:
		urefs = (s64)entry->urefs + delta;
		if (urefs < 0)
			return KERN_INVALID_VALUE;
		/* A send right leaves room for the reference of a notification */
		if (urefs > MACH_PORT_UREFS_MAX - (right == MACH_PORT_RIGHT_SEND))
			return KERN_UREFS_OVERFLOW;
		if (urefs)
			entry->urefs = urefs;
		else
			put_send(space, entry, entry->urefs);
		return KERN_SUCCESS;
	}
}

/* For attributes of ports, which belong to the receiver */
struct mach_port *mach_port_find_receive(struct mach_space *space, u32 name, int *err)
{
	struct mach_entry *entry;

	*err = KERN_INVALID_RIGHT;
	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD)
		return NULL;
	entry = mach_entry_find(space, name);
	if (!entry)
		*err = KERN_INVALID_NAME;
	if (!entry || !(entry->type & MACH_PORT_TYPE_RECEIVE))
		return NULL;
	*err = KERN_SUCCESS;
	return entry->port;
}

int mach_port_get_attributes(struct mach_space *space, u32 name, u32 flavor, u32 *info,
			     u32 *count)
{
	struct mach_port *port;
	unsigned int needed;
	int ret;

	switch (flavor) {
	case MACH_PORT_LIMITS_INFO:
		needed = 1;
		break;
	case MACH_PORT_RECEIVE_STATUS:
		needed = MACH_PORT_RECEIVE_STATUS_COUNT;
		break;
	default:
		return KERN_INVALID_ARGUMENT;
	}
	if (*count < needed)
		return KERN_FAILURE;
	port = mach_port_find_receive(space, name, &ret);
	if (!port)
		return ret;
	*count = needed;
	if (flavor == MACH_PORT_LIMITS_INFO) {
		*info = port->limit;
		return KERN_SUCCESS;
	}
	*info++ = list_count_nodes(&port->sets);
	*info++ = port->seqno;
	*info++ = port->make_send_count;
	*info++ = port->limit;
	*info++ = port->nr_messages;
	*info++ = port->nr_send_once;
	*info++ = port->nr_send > 0;
	*info++ = mach_right_valid(&port->destroyed);
	*info++ = mach_right_valid(&port->no_senders);
	*info = (port->guarded ? MACH_PORT_STATUS_FLAG_GUARDED : 0) |
		(port->strict ? MACH_PORT_STATUS_FLAG_STRICT_GUARD : 0) |
		(port->immovable ? MACH_PORT_STATUS_FLAG_GUARD_IMMOVABLE_RECEIVE : 0);
	return KERN_SUCCESS;
}

/*
 * Guards. Someone who does not know the guard cannot destroy the receive right.
 * XNU can also end the process for trying: here it only gets an error.
 */

void mach_port_set_guard(struct mach_port *port, u64 guard, u64 flags)
{
	port->context = guard;
	port->guarded = true;
	port->strict = flags & MPG_STRICT;
	/* It remains so without the guard */
	port->immovable |= !!(flags & MPG_IMMOVABLE_RECEIVE);
}

static struct mach_port *find_guarded(struct mach_space *space, u32 name, int *err)
{
	struct mach_port *port = mach_port_find_receive(space, name, err);

	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD)
		*err = KERN_INVALID_NAME;
	return port;
}

int mach_port_guard(struct mach_space *space, u32 name, u64 guard, u64 flags)
{
	struct mach_port *port;
	int err;

	port = find_guarded(space, name, &err);
	if (!port)
		return err;
	if (port->context)
		return KERN_INVALID_ARGUMENT;
	mach_port_set_guard(port, guard, flags);
	return KERN_SUCCESS;
}

int mach_port_unguard(struct mach_space *space, u32 name, u64 guard)
{
	struct mach_port *port;
	int err;

	port = find_guarded(space, name, &err);
	if (!port)
		return err;
	if (!port->guarded || port->context != guard)
		return KERN_INVALID_ARGUMENT;
	port->context = 0;
	port->guarded = false;
	port->strict = false;
	return KERN_SUCCESS;
}

int mach_port_assert_guard(struct mach_space *space, u32 name, u64 guard)
{
	struct mach_port *port;
	int err;

	port = mach_port_find_receive(space, name, &err);
	if (!port)
		return err;
	if (!port->guarded || !port->strict || port->context != guard)
		return KERN_INVALID_ARGUMENT;
	return KERN_SUCCESS;
}

int mach_port_swap_guard(struct mach_space *space, u32 name, u64 old, u64 guard)
{
	struct mach_port *port;
	int err;

	port = find_guarded(space, name, &err);
	if (!port)
		return err;
	if (!port->guarded || port->strict || port->context != old)
		return KERN_INVALID_ARGUMENT;
	port->context = guard;
	return KERN_SUCCESS;
}

int mach_port_construct(struct mach_space *space, const struct mach_port_options *options,
			u64 context, u32 *name)
{
	static const u32 only_one[] = {
		MPO_SERVICE_PORT | MPO_CONNECTION_PORT | MPO_TG_BLOCK_TRACKING,
		MPO_REPLY_PORT | MPO_ENFORCE_REPLY_PORT_SEMANTICS |
			MPO_PROVISIONAL_REPLY_PORT | MPO_PROVISIONAL_ID_PROT_OPTOUT,
	};
	struct mach_entry *entry;
	struct mach_right send;
	struct mach_port *port;
	int ret;

	if (hweight32(options->flags & only_one[0]) > 1 ||
	    hweight32(options->flags & only_one[1]) > 1)
		return KERN_INVALID_ARGUMENT;
	/* The second is for launchd */
	if (options->flags & (MPO_TG_BLOCK_TRACKING | MPO_SERVICE_PORT))
		return KERN_DENIED;
	if (options->flags & MPO_QLIMIT && options->limit > MACH_PORT_QLIMIT_MAX)
		return KERN_INVALID_VALUE;
	ret = mach_port_allocate(space, MACH_PORT_RIGHT_RECEIVE, name);
	if (ret)
		return ret;
	entry = mach_entry_find(space, *name);
	port = entry->port;
	if (options->flags & MPO_INSERT_SEND_RIGHT) {
		/* The name is there already: this can't fail */
		send = mach_right_take(space, entry, MACH_MSG_TYPE_MAKE_SEND);
		mach_right_insert(space, &send, name);
	}
	if (options->flags & MPO_QLIMIT)
		port->limit = options->limit;
	port->context = context;
	if (options->flags & MPO_CONTEXT_AS_GUARD)
		mach_port_set_guard(port, context,
				    (options->flags & MPO_STRICT ? MPG_STRICT : 0) |
				    (options->flags & MPO_IMMOVABLE_RECEIVE ?
				     MPG_IMMOVABLE_RECEIVE : 0));
	return KERN_SUCCESS;
}

/* Give up send rights and the receive right at once. @srdelta is 0 or less. */
int mach_port_destruct(struct mach_space *space, u32 name, s32 srdelta, u64 guard)
{
	struct mach_entry *entry = mach_entry_find(space, name);
	struct mach_right receive;

	if (!entry)
		return KERN_INVALID_NAME;
	if (!(entry->type & MACH_PORT_TYPE_RECEIVE) ||
	    (srdelta && !(entry->type & MACH_PORT_TYPE_SEND)))
		return KERN_INVALID_RIGHT;
	if (srdelta > 0)
		return KERN_INVALID_VALUE;
	if (entry->port->guarded && entry->port->context != guard)
		return KERN_INVALID_ARGUMENT;
	if ((s64)entry->urefs + srdelta < 0)
		return KERN_INVALID_VALUE;
	if (srdelta)
		put_send(space, entry, -srdelta);
	receive = mach_right_take(space, entry, MACH_MSG_TYPE_MOVE_RECEIVE);
	mach_right_drop(&receive);
	return KERN_SUCCESS;
}

/* For the death of a port, and for space in its queue if @send_possible */
static int request_for_name(struct mach_space *space, u32 name, bool immediate,
			    bool send_possible, struct mach_right *notify,
			    struct mach_right *previous)
{
	struct mach_entry *entry;

	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD)
		return KERN_INVALID_ARGUMENT;
	entry = mach_entry_find(space, name);
	if (!entry)
		return KERN_INVALID_NAME;
	if (!notify->port && list_empty(&entry->request))
		return KERN_SUCCESS;

	if (entry->type & MACH_PORT_TYPE_DEAD_NAME) {
		if (!immediate && !send_possible)
			return KERN_INVALID_ARGUMENT;
		if (entry->urefs >= MACH_PORT_UREFS_MAX)
			return KERN_UREFS_OVERFLOW;
		entry->urefs++;
		notify_value(notify, MACH_NOTIFY_DEAD_NAME, name);
		return KERN_SUCCESS;
	}
	if (entry->type & MACH_PORT_TYPE_PORT_SET)
		return KERN_INVALID_RIGHT;

	if (!list_empty(&entry->request))
		*previous = entry_cancel_request(entry);
	if (!notify->port)
		return KERN_SUCCESS;
	if (send_possible && immediate &&
	    (entry->type & MACH_PORT_TYPE_SEND_ONCE || entry->port->kind != MACH_PORT_QUEUE ||
	     !mach_port_is_full(entry->port))) {
		notify_value(notify, MACH_NOTIFY_SEND_POSSIBLE, name);
		return KERN_SUCCESS;
	}
	swap(entry->notify, *notify);
	entry->send_possible = send_possible;
	entry->armed = send_possible && immediate;
	list_add_tail(&entry->request, &entry->port->requests);
	return KERN_SUCCESS;
}

/*
 * @notify is a send-once right, or null to cancel a request. It is consumed only
 * on success. @previous gets the one of the request that this replaces.
 */
int mach_port_request_notification(struct mach_space *space, u32 name, u32 id, u32 sync,
				   struct mach_right *notify, struct mach_right *previous)
{
	struct mach_port *port;
	int err;

	switch (id) {
	case MACH_NOTIFY_DEAD_NAME:
	case MACH_NOTIFY_SEND_POSSIBLE:
		return request_for_name(space, name, sync, id == MACH_NOTIFY_SEND_POSSIBLE,
					notify, previous);
	case MACH_NOTIFY_PORT_DESTROYED:
		if (sync)
			return KERN_INVALID_VALUE;
		port = mach_port_find_receive(space, name, &err);
		if (!port)
			return err;
		if (port->destroyed.port)
			*previous = port->destroyed;
		port->destroyed = *notify;
		break;
	case MACH_NOTIFY_NO_SENDERS:
		port = mach_port_find_receive(space, name, &err);
		if (!port)
			return err;
		if (port->no_senders.port)
			*previous = port->no_senders;
		port->no_senders = *notify;
		/* Unless there were not yet as many as the caller knows of */
		if (!port->nr_send && sync <= port->make_send_count)
			notify_value(&port->no_senders, id, port->make_send_count);
		break;
	default:
		return KERN_INVALID_VALUE;
	}
	*notify = (struct mach_right){};
	return KERN_SUCCESS;
}

/* Port sets */

/* One message is for one thread, which goes back to sleep if it comes too late */
void mach_wake_receivers(struct mach_port *port)
{
	struct mach_member *member;

	mach_assert_locked();
	wake_up_interruptible(&port->receivers);
	list_for_each_entry(member, &port->sets, in_port)
		wake_up_interruptible(&member->set->receivers);
}

/* The first member with a message */
struct mach_port *mach_set_next(struct mach_port *set)
{
	struct mach_member *member;

	mach_assert_locked();
	list_for_each_entry(member, &set->members, in_set)
		if (!list_empty(&member->port->messages))
			return member->port;
	return NULL;
}

int mach_set_find(struct mach_space *space, u32 name, struct mach_port **set)
{
	struct mach_entry *entry;

	if (name == MACH_PORT_NULL || name == MACH_PORT_DEAD)
		return KERN_INVALID_RIGHT;
	entry = mach_entry_find(space, name);
	if (!entry)
		return KERN_INVALID_NAME;
	if (!(entry->type & MACH_PORT_TYPE_PORT_SET))
		return KERN_INVALID_RIGHT;
	*set = entry->port;
	return KERN_SUCCESS;
}

static struct mach_member *find_member(struct mach_port *port, struct mach_port *set)
{
	struct mach_member *member;

	list_for_each_entry(member, &port->sets, in_port)
		if (member->set == set)
			return member;
	return NULL;
}

/* After a message from @port, the other members get their turn */
void mach_set_rotate(struct mach_port *set, struct mach_port *port)
{
	mach_assert_locked();
	list_move_tail(&find_member(port, set)->in_set, &set->members);
}

static int set_add(struct mach_port *port, struct mach_port *set)
{
	struct mach_member *member;

	if (find_member(port, set))
		return KERN_ALREADY_IN_SET;
	member = kzalloc_obj(*member, GFP_KERNEL_ACCOUNT);
	if (!member)
		return KERN_RESOURCE_SHORTAGE;
	member->port = port;
	member->set = set;
	list_add_tail(&member->in_port, &port->sets);
	list_add_tail(&member->in_set, &set->members);
	if (!list_empty(&port->messages))
		wake_up_interruptible(&set->receivers);
	return KERN_SUCCESS;
}

int mach_set_insert(struct mach_space *space, u32 name, u32 set_name)
{
	struct mach_port *port, *set;
	int err;

	port = mach_port_find_receive(space, name, &err);
	if (!port)
		return err;
	return mach_set_find(space, set_name, &set) ?: set_add(port, set);
}

int mach_set_extract(struct mach_space *space, u32 name, u32 set_name)
{
	struct mach_member *member;
	struct mach_port *port, *set;
	int err;

	port = mach_port_find_receive(space, name, &err);
	if (!port)
		return err;
	err = mach_set_find(space, set_name, &set);
	if (err)
		return err;
	member = find_member(port, set);
	if (!member)
		return KERN_NOT_IN_SET;
	member_remove(member);
	return KERN_SUCCESS;
}

/* Out of all sets, then into one unless @set_name is null */
int mach_set_move(struct mach_space *space, u32 name, u32 set_name)
{
	struct mach_port *port, *set = NULL;
	int err;

	port = mach_port_find_receive(space, name, &err);
	if (!port)
		return err;
	if (set_name != MACH_PORT_NULL) {
		err = mach_set_find(space, set_name, &set);
		if (err)
			return err;
	}
	leave_sets(port);
	return set ? set_add(port, set) : KERN_SUCCESS;
}

/* The caller frees the array, which is NULL if it is empty */
int mach_set_members(struct mach_space *space, u32 set_name, u32 **names, u32 *count)
{
	struct mach_member *member;
	struct mach_port *set;
	int err;

	*names = NULL;
	*count = 0;
	err = mach_set_find(space, set_name, &set);
	if (err)
		return err;
	*count = list_count_nodes(&set->members);
	if (!*count)
		return KERN_SUCCESS;
	*names = kvmalloc_array(*count, sizeof(u32), GFP_KERNEL_ACCOUNT);
	if (!*names)
		return KERN_RESOURCE_SHORTAGE;
	*count = 0;
	list_for_each_entry(member, &set->members, in_set)
		(*names)[(*count)++] = mach_port_name(space, member->port);
	return KERN_SUCCESS;
}

/* Kernel objects of a process */

struct mach_port *mach_object_create(struct mach_space *space, enum mach_port_kind kind)
{
	struct mach_port *port;

	mach_assert_locked();
	if (space->nr_objects >= MACH_SPACE_MAX)
		return NULL;
	port = mach_port_alloc(kind);
	if (!port)
		return NULL;
	port->space = space;
	list_add_tail(&port->object, &space->objects);
	space->nr_objects++;
	return port;
}

void mach_object_destroy(struct mach_port *port)
{
	mach_assert_locked();
	list_del_init(&port->object);
	port->space->nr_objects--;
	port_kill(port);
	mach_port_put(port);
}

/* The port of the current thread. Those of threads that have exited go away. */
struct mach_port *mach_thread_port(struct mach_space *space, struct pid *pid)
{
	struct mach_port *port, *next;

	list_for_each_entry(port, &space->objects, object)
		if (port->kind == MACH_PORT_THREAD && port->thread == pid)
			return port;

	list_for_each_entry_safe(port, next, &space->objects, object)
		if (port->kind == MACH_PORT_THREAD && !pid_has_task(port->thread, PIDTYPE_PID))
			mach_object_destroy(port);

	port = mach_object_create(space, MACH_PORT_THREAD);
	if (port)
		port->thread = get_pid(pid);
	return port;
}

/*
 * Audit sessions. All who ask for the port of a session get the same one, for as
 * long as someone has a right on it. The list has a reference.
 */
static LIST_HEAD(sessions);

static void put_unused_sessions(void)
{
	struct mach_port *port, *next;

	list_for_each_entry_safe(port, next, &sessions, object) {
		/* Others only get a reference from another one, or from here */
		if (refcount_read(&port->refs) > 1)
			continue;
		list_del(&port->object);
		mach_port_put(port);
	}
}

struct mach_port *mach_session_port(s32 session)
{
	struct mach_port *port;

	mach_assert_locked();
	list_for_each_entry(port, &sessions, object)
		if (port->session == session)
			return port;
	put_unused_sessions();
	port = mach_port_alloc(MACH_PORT_SESSION);
	if (!port)
		return NULL;
	port->session = session;
	list_add(&port->object, &sessions);
	return port;
}

/* Spaces */

struct mach_space *mach_space_find(struct signal_struct *key)
{
	struct mach_space *space;

	mach_assert_locked();
	hash_for_each_possible(spaces, space, hash, (unsigned long)key)
		if (space->key == key)
			return space;
	return NULL;
}

struct mach_space *mach_space_create(struct signal_struct *key)
{
	struct mach_space *space = kzalloc_obj(*space, GFP_KERNEL_ACCOUNT);

	mach_assert_locked();
	if (!space)
		return NULL;
	space->key = key;
	xa_init_flags(&space->names, XA_FLAGS_ACCOUNT);
	xa_init_flags(&space->generations, XA_FLAGS_ACCOUNT);
	ida_init(&space->indexes);
	space->by_port = RB_ROOT;
	INIT_LIST_HEAD(&space->objects);
	space->task = mach_object_create(space, MACH_PORT_TASK);
	if (!space->task) {
		kfree(space);
		return NULL;
	}
	hash_add(spaces, &space->hash, (unsigned long)key);
	return space;
}

/* Made at the first trap of a process */
struct mach_space *mach_space_current(void)
{
	return mach_space_find(current->signal) ?: mach_space_create(current->signal);
}

/*
 * For a new program in the same process: names go away. The process and its
 * only thread are still there, so the rights others have on them still work.
 */
void mach_space_clean(struct mach_space *space)
{
	struct mach_port *port, *next;
	struct mach_entry *entry;
	unsigned long name;

	mach_assert_locked();
	xa_for_each(&space->names, name, entry) {
		entry_destroy(space, entry);
		cond_resched();
	}
	list_for_each_entry_safe(port, next, &space->objects, object) {
		if (port == space->task || port == space->task_name ||
		    (port->kind == MACH_PORT_THREAD && port->thread == task_pid(current))) {
			if (port->kind == MACH_PORT_THREAD)
				mach_thread_release(port);
			continue;
		}
		mach_object_destroy(port);
		cond_resched();
	}
}

void mach_space_free(struct mach_space *space)
{
	struct mach_port *port, *next;
	unsigned int i;

	mach_assert_locked();
	hash_del(&space->hash);
	mach_space_clean(space);
	list_for_each_entry_safe(port, next, &space->objects, object)
		mach_object_destroy(port);
	mach_right_drop(&space->bootstrap);
	for (i = 0; i < NR_TASK_SPECIAL_PORTS; i++)
		mach_right_drop(&space->special[i]);
	for (i = 0; i < ARRAY_SIZE(space->calendar); i++)
		mach_right_drop(&space->calendar[i]);
	for (i = 0; i < TASK_PORT_REGISTER_MAX; i++)
		mach_right_drop(&space->registered[i]);
	xa_destroy(&space->names);
	xa_destroy(&space->generations);
	ida_destroy(&space->indexes);
	kfree(space);
}

int __init mach_port_init(void)
{
	unsigned int i;

	mach_host_port = mach_port_alloc(MACH_PORT_HOST);
	mach_io_master_port = mach_port_alloc(MACH_PORT_IO_MASTER);
	mach_io_power_port = mach_port_alloc(MACH_PORT_IO_POWER);
	mach_io_root_port = mach_port_alloc(MACH_PORT_IO_ROOT);
	mach_voucher_port = mach_port_alloc(MACH_PORT_VOUCHER);
	if (!mach_host_port || !mach_io_master_port || !mach_io_power_port ||
	    !mach_io_root_port || !mach_voucher_port) {
		mach_port_exit();
		return -ENOMEM;
	}
	for (i = 0; i < ARRAY_SIZE(mach_clock_ports); i++) {
		mach_clock_ports[i] = mach_port_alloc(MACH_PORT_CLOCK);
		if (!mach_clock_ports[i]) {
			mach_port_exit();
			return -ENOMEM;
		}
		mach_clock_ports[i]->clock = i;
	}
	return 0;
}

void mach_port_exit(void)
{
	struct hlist_node *next;
	struct mach_space *space;
	unsigned int i;

	/* Processes can still be there: they lose their rights */
	mach_lock();
	hash_for_each_safe(spaces, i, next, space, hash)
		mach_space_free(space);
	mach_unlock();
	/* The messages are gone too: nobody has a right any more */
	mach_lock();
	put_unused_sessions();
	mach_unlock();
	WARN_ON(!list_empty(&sessions));

	for (i = 0; i < ARRAY_SIZE(mach_clock_ports); i++)
		if (mach_clock_ports[i])
			mach_port_put(mach_clock_ports[i]);
	if (mach_voucher_port)
		mach_port_put(mach_voucher_port);
	if (mach_io_root_port)
		mach_port_put(mach_io_root_port);
	if (mach_io_power_port)
		mach_port_put(mach_io_power_port);
	if (mach_io_master_port)
		mach_port_put(mach_io_master_port);
	if (mach_host_port)
		mach_port_put(mach_host_port);
}
