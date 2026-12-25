// SPDX-License-Identifier: GPL-2.0
/*
 * Timers that send an empty message to a port when they expire, for programs
 * that wait for everything in mach_msg().
 */
#include <linux/hrtimer.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "internal.h"

/* Three 64-bit fields, unused */
#define EXPIRE_BODY_SIZE	24

/* Lives as long as its port. The pending work owns a reference on the port. */
struct mach_timer {
	struct mach_port	*port;
	struct hrtimer		hrtimer;
	struct work_struct	work;
	bool			armed;
	u64			deadline;	/* mach_absolute_time() */
};

static struct workqueue_struct *workqueue;

int __init mach_timer_init(void)
{
	workqueue = alloc_workqueue("mach_timer", WQ_HIGHPRI | WQ_PERCPU, 0);
	return workqueue ? 0 : -ENOMEM;
}

/* After all ports are gone */
void mach_timer_exit(void)
{
	destroy_workqueue(workqueue);
}

static ktime_t to_ktime(u64 deadline)
{
	return min_t(u64, deadline, KTIME_MAX);
}

static void expire_work(struct work_struct *work)
{
	struct mach_timer *timer = container_of(work, struct mach_timer, work);
	struct mach_port *port = timer->port;
	struct mach_message *msg;

	mach_lock();
	/*
	 * It can have been set again since. Like XNU, which has memory for one
	 * message, do not send another as long as one waits.
	 */
	if (!port->dead && timer->armed && ktime_get() >= to_ktime(timer->deadline)) {
		timer->armed = false;
		if (list_empty(&port->messages)) {
			msg = mach_message_alloc(EXPIRE_BODY_SIZE, GFP_KERNEL | __GFP_NOFAIL);
			msg->dest = mach_make_send(port);
			mach_message_queue(msg);
		}
	}
	mach_unlock();
	mach_port_put(port);
}

static enum hrtimer_restart expire(struct hrtimer *hrtimer)
{
	struct mach_timer *timer = container_of(hrtimer, struct mach_timer, hrtimer);

	/* The port is there: its end waits for this function */
	mach_port_get(timer->port);
	if (!queue_work(workqueue, &timer->work))
		mach_port_put(timer->port);
	return HRTIMER_NORESTART;
}

/* The receive right is gone. The work can be waiting for the lock. */
void mach_timer_stop(struct mach_timer *timer)
{
	mach_assert_locked();
	timer->armed = false;
	hrtimer_cancel(&timer->hrtimer);
	if (cancel_work(&timer->work))
		mach_port_put(timer->port);
}

u32 mach_timer_create(struct mach_space *space)
{
	struct mach_timer *timer = kzalloc_obj(*timer, GFP_KERNEL_ACCOUNT);
	u32 name;
	int err;

	if (!timer)
		return MACH_PORT_NULL;
	hrtimer_setup(&timer->hrtimer, expire, CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
	INIT_WORK(&timer->work, expire_work);

	mach_lock();
	err = mach_port_allocate(space, MACH_PORT_RIGHT_RECEIVE, &name);
	if (!err) {
		timer->port = mach_port_find_receive(space, name, &err);
		timer->port->timer = timer;
		/* The timer sends to it as long as it is there */
		timer->port->nr_send++;
	}
	mach_unlock();
	if (err) {
		kfree(timer);
		return MACH_PORT_NULL;
	}
	return name;
}

/* With the lock held */
static struct mach_timer *find_timer(struct mach_space *space, u32 name, int *err)
{
	struct mach_port *port = mach_port_find_receive(space, name, err);

	if (!port)
		return NULL;
	if (!port->timer)
		*err = KERN_INVALID_ARGUMENT;
	return port->timer;
}

int mach_timer_destroy(struct mach_space *space, u32 name)
{
	int err;

	mach_lock();
	if (find_timer(space, name, &err))
		err = mach_port_destroy(space, name);
	mach_unlock();
	return err;
}

int mach_timer_arm(struct mach_space *space, u32 name, u64 deadline)
{
	struct mach_timer *timer;
	int err;

	mach_lock();
	timer = find_timer(space, name, &err);
	if (timer) {
		timer->armed = true;
		timer->deadline = deadline;
		hrtimer_start(&timer->hrtimer, to_ktime(deadline), HRTIMER_MODE_ABS);
	}
	mach_unlock();
	return err;
}

/* Gives when it would have expired, or 0 */
int mach_timer_cancel(struct mach_space *space, u32 name, u64 __user *result)
{
	struct mach_timer *timer;
	u64 deadline = 0;
	int err;

	mach_lock();
	timer = find_timer(space, name, &err);
	if (timer && timer->armed) {
		deadline = timer->deadline;
		timer->armed = false;
		hrtimer_cancel(&timer->hrtimer);
	}
	mach_unlock();
	if (!err && result && copy_to_user(result, &deadline, sizeof(deadline)))
		return KERN_FAILURE;
	return err;
}

/* Returns whether the time has come, or a signal interrupts */
int mach_wait_until(u64 deadline)
{
	ktime_t expires = to_ktime(deadline);

	for (;;) {
		set_current_state(MACH_WAIT_STATE);
		if (ktime_get() >= expires || signal_pending(current))
			break;
		schedule_hrtimeout_range(&expires, 0, HRTIMER_MODE_ABS);
	}
	__set_current_state(TASK_RUNNING);
	return ktime_get() >= expires ? KERN_SUCCESS : KERN_ABORTED;
}
