// SPDX-License-Identifier: GPL-2.0
/* Semaphores: counters whose units are handed to waiters in order of arrival. */
#include <linux/hrtimer.h>
#include <linux/sched/signal.h>

#include "internal.h"

#define WAITING		(-1)

struct waiter {
	struct list_head	node;
	struct task_struct	*task;
	int			result;
};

void mach_semaphore_init(struct mach_port *port, int count)
{
	spin_lock_init(&port->sem.lock);
	INIT_LIST_HEAD(&port->sem.waiters);
	port->sem.count = count;
}

/*
 * The waiter does not go away: it takes the lock to look at the result, and
 * the caller holds it.
 */
static void finish_waiter(struct waiter *waiter, int result)
{
	list_del(&waiter->node);
	waiter->result = result;
	wake_up_process(waiter->task);
}

void mach_semaphore_terminate(struct mach_port *port)
{
	struct waiter *waiter, *next;

	guard(spinlock)(&port->sem.lock);
	port->sem.terminated = true;
	list_for_each_entry_safe(waiter, next, &port->sem.waiters, node)
		finish_waiter(waiter, KERN_TERMINATED);
}

static int post(struct mach_port *port, bool all)
{
	struct waiter *waiter, *next;

	guard(spinlock)(&port->sem.lock);
	if (port->sem.terminated)
		return KERN_TERMINATED;
	/* Signalling all waiters does nothing if there are none */
	if (!all && list_empty(&port->sem.waiters)) {
		if (port->sem.count < INT_MAX)
			port->sem.count++;
		return KERN_SUCCESS;
	}
	list_for_each_entry_safe(waiter, next, &port->sem.waiters, node) {
		finish_waiter(waiter, KERN_SUCCESS);
		if (!all)
			break;
	}
	return KERN_SUCCESS;
}

/* Returns a reference on the port */
static int find_semaphore(struct mach_space *space, u32 name, struct mach_port **ret)
{
	struct mach_entry *entry;
	int err = KERN_SUCCESS;

	mach_lock();
	entry = mach_entry_find(space, name);
	if (!entry)
		err = KERN_INVALID_NAME;
	else if (!(entry->type & MACH_PORT_TYPE_SEND))
		err = KERN_INVALID_RIGHT;
	else if (entry->port->kind != MACH_PORT_SEMAPHORE)
		err = KERN_INVALID_ARGUMENT;
	else
		*ret = mach_port_get(entry->port);
	mach_unlock();
	return err;
}

int mach_semaphore_signal(struct mach_space *space, u32 name, bool all)
{
	struct mach_port *port;
	int err;

	err = find_semaphore(space, name, &port);
	if (err)
		return err;
	err = post(port, all);
	mach_port_put(port);
	return err;
}

static void start_wait(struct mach_port *port, struct waiter *waiter)
{
	guard(spinlock)(&port->sem.lock);
	waiter->task = current;
	if (port->sem.terminated) {
		waiter->result = KERN_TERMINATED;
	} else if (port->sem.count > 0) {
		port->sem.count--;
		waiter->result = KERN_SUCCESS;
	} else {
		waiter->result = WAITING;
		list_add_tail(&waiter->node, &port->sem.waiters);
	}
}

static int finish_wait_on(struct mach_port *port, struct waiter *waiter, ktime_t *deadline)
{
	bool expired = false;

	for (;;) {
		set_current_state(MACH_WAIT_STATE);
		scoped_guard(spinlock, &port->sem.lock) {
			if (waiter->result == WAITING && (expired || signal_pending(current))) {
				list_del(&waiter->node);
				waiter->result = expired ? KERN_OPERATION_TIMED_OUT : KERN_ABORTED;
			}
			if (waiter->result != WAITING) {
				__set_current_state(TASK_RUNNING);
				return waiter->result;
			}
		}
		expired = !schedule_hrtimeout_range(deadline, 0, HRTIMER_MODE_ABS);
	}
}

/* Give up. A unit that came in the meantime goes to somebody else. */
static void cancel_wait(struct mach_port *port, struct waiter *waiter)
{
	bool granted;

	scoped_guard(spinlock, &port->sem.lock) {
		granted = waiter->result == KERN_SUCCESS;
		if (waiter->result == WAITING)
			list_del(&waiter->node);
	}
	if (granted)
		post(port, false);
}

int mach_semaphore_wait(struct mach_space *space, u32 name, const u32 *signal,
			const ktime_t *timeout)
{
	struct mach_port *port, *signal_port;
	struct waiter waiter;
	ktime_t deadline;
	int err;

	if (timeout)
		deadline = ktime_add_safe(ktime_get(), *timeout);
	err = find_semaphore(space, name, &port);
	if (err)
		return err;
	if (signal) {
		err = find_semaphore(space, *signal, &signal_port);
		if (err)
			goto put;
	}

	/* Wait first, so that whoever gets the signal can signal back at once */
	start_wait(port, &waiter);
	if (signal) {
		err = post(signal_port, false);
		mach_port_put(signal_port);
		if (err) {
			cancel_wait(port, &waiter);
			goto put;
		}
	}
	err = finish_wait_on(port, &waiter, timeout ? &deadline : NULL);
put:
	mach_port_put(port);
	return err;
}
