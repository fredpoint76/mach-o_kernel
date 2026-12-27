// SPDX-License-Identifier: GPL-2.0
/*
 * The event queues of the thread pool, which dispatch queues need since OS X 10.10.
 *
 * They have no descriptor. When one of their knotes has an event, they ask the
 * pool for a thread, see threads.c. It starts with the events, and stays bound to
 * the queue until it returns without finding others. There are two kinds:
 *
 *  - The process has one queue with a bucket for each priority, and one more for
 *    what a single thread manages. Each bucket can have a thread.
 *  - A workloop goes with a serial queue of the program, whose address is its
 *    identifier. It has at most one thread. EVFILT_WORKLOOP asks for it, and lets
 *    other threads wait for their turn in the serial queue. The one whose turn it
 *    is becomes the owner: the workloop does not need a thread as long as there
 *    is one. A workloop exists as long as it has a knote or a thread.
 *
 * The state of the serial queue is an integer in the memory of the program. A
 * change can depend on it: it fails with ESTALE if it does not have the expected
 * value, as the program has moved on.
 *
 * Differences with XNU:
 *  - Owners do not inherit the priority of those that wait for them.
 *  - A thread that is busy is not told that more events have come.
 *
 * Locks: those of kqueue.c, with the one of the pool as the innermost.
 */
#include <linux/darwin.h>
#include <linux/file.h>
#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "kqueue.h"

/* kevent64(), kevent_qos() and kevent_id() */
#define FLAG_IMMEDIATE		0x000001
#define FLAG_ERROR_EVENTS	0x000002	/* only tell the result of the changes */
#define FLAG_WORKQ		0x000020
#define FLAG_WORKLOOP		0x000400
#define FLAG_MUST_EXIST		0x020000
#define FLAG_MUST_NOT_EXIST	0x040000

/* EVFILT_WORKLOOP: what it is about, and then what to do as well */
#define WL_THREAD_REQUEST	0x00000001
#define WL_SYNC_WAIT		0x00000004
#define WL_SYNC_WAKE		0x00000008
#define WL_SYNC_IPC		0x80000000
#define WL_COMMANDS		0x8000000f
#define WL_UPDATE_QOS		0x00000010
#define WL_END_OWNERSHIP	0x00000020
#define WL_DISCOVER_OWNER	0x00000080
#define WL_IGNORE_ESTALE	0x00000100
#define WL_UPDATES		0x000001f0

/* Its ext[] */
#define WL_EXT_ADDR		1
#define WL_EXT_MASK		2
#define WL_EXT_VALUE		3

/*
 * Threads
 */

/* Something may have happened. Called with kq->lock held, in any context. */
void kqueue_request_thread(struct kqueue_bucket *bucket)
{
	struct kqueue *kq = bucket->kq;
	unsigned int queue = bucket - kq->bucket;
	bool overcommit = false;
	struct knote *kn;

	lockdep_assert_held(&kq->lock);
	if (list_empty(&bucket->ready) || kq->owner)
		return;

	if (kq->kind == KQUEUE_WORKLOOP) {
		queue = WORKQ_QUEUES - 1;
		list_for_each_entry(kn, &bucket->ready, ready) {
			int priority = darwin_priority_queue(kn->want.qos);

			if (priority >= 0)
				queue = min(queue, priority);
		}
		overcommit = kq->overcommit;
	} else if (queue == WORKQ_QUEUES) {
		queue = 0;
		overcommit = true;
	}
	darwin_workq_request(kq->process, &bucket->request, queue, overcommit);
}

/*
 * The thread bound to a bucket leaves it, and has to be the current one. Unless
 * @force is set, this fails if there is more for it to do.
 */
static bool bucket_unbind(struct kqueue_bucket *bucket, bool force)
{
	struct kqueue *kq = bucket->kq;

	guard(spinlock_irq)(&kq->lock);
	if (!force && !kq->owner && !list_empty(&bucket->ready))
		return false;
	darwin_workq_unbind(kq->process, &bucket->request);
	kqueue_request_thread(bucket);
	return true;
}

/*
 * Queues
 */

static void kqueue_free_pool(struct kqueue *kq)
{
	list_del(&kq->link);
	put_pid(kq->owner);
	kfree(kq);
}

/* Called with process->lock held */
void workloop_free_unused(struct kqueue *kq)
{
	struct darwin_thread_request *request = &kq->bucket[0].request;

	lockdep_assert_held(&kq->process->lock);
	/* Without a knote nothing can ask for a thread, and no one else can have it */
	if (kq->users || kq->nr_knotes || request->thread || !list_empty(&request->link))
		return;
	kqueue_free_pool(kq);
}

/* The program is gone, and all of its threads */
void kqueue_release_pool(struct kqueue *kq)
{
	for (int i = 0; i < kq->nr_buckets; i++)
		darwin_workq_withdraw(kq->process, &kq->bucket[i].request);
	put_pid(kq->owner);
	kfree(kq);
}

static void kqueue_get(struct kqueue *kq)
{
	guard(mutex)(&kq->process->lock);
	kq->users++;
}

static void kqueue_put(struct kqueue *kq)
{
	guard(mutex)(&kq->process->lock);
	kq->users--;
	if (kq->kind == KQUEUE_WORKLOOP)
		workloop_free_unused(kq);
}

/* The queue with this identifier, which is 0 for the one of the process */
static struct kqueue *kqueue_find(struct darwin_process *process, u64 id, u32 flags)
{
	struct kqueue *kq;

	guard(mutex)(&process->lock);
	list_for_each_entry(kq, &process->kqueues, link) {
		if (kq->kind == KQUEUE_FILE || kq->id != id)
			continue;
		if (flags & FLAG_MUST_NOT_EXIST)
			return ERR_PTR(-EEXIST);
		kq->users++;
		return kq;
	}
	if (flags & FLAG_MUST_EXIST)
		return ERR_PTR(-ENOENT);

	if (id)
		kq = kqueue_alloc(process, KQUEUE_WORKLOOP, 1);
	else
		kq = kqueue_alloc(process, KQUEUE_POOL, WORKQ_QUEUES + 1);
	if (!kq)
		return ERR_PTR(-ENOMEM);
	kq->id = id;
	for (int i = 0; i < kq->nr_buckets; i++)
		kq->bucket[i].request.upcall = DARWIN_UPCALL_KEVENT;
	if (id)
		kq->bucket[0].request.upcall |= DARWIN_UPCALL_WORKLOOP;
	else
		kq->bucket[WORKQ_QUEUES].request.upcall |= DARWIN_UPCALL_MANAGER;
	kq->users = 1;
	list_add(&kq->link, &process->kqueues);
	return kq;
}

/*
 * EVFILT_WORKLOOP
 */

/* A new owner, or NULL. Takes over the reference. */
static void set_owner(struct kqueue *kq, struct pid *owner)
{
	struct kqueue_bucket *bucket = &kq->bucket[0];
	struct pid *old;

	scoped_guard(spinlock_irq, &kq->lock) {
		old = kq->owner;
		/* This one already has the workloop for itself */
		if (owner && darwin_workq_serves(kq->process, &bucket->request, owner)) {
			kq->owner = NULL;
			break;
		}
		kq->owner = owner;
		if (!owner)
			kqueue_request_thread(bucket);
		else
			darwin_workq_withdraw(kq->process, &bucket->request);
		owner = NULL;
	}
	put_pid(owner);
	put_pid(old);
}

/* Compare the state of the serial queue with what the program expects */
static int check_state(struct darwin_kevent *change)
{
	u64 expected = change->ext[WL_EXT_VALUE], value;

	if (!change->ext[WL_EXT_ADDR])
		return 0;
	if (get_user(value, (u64 __user *)u64_to_user_ptr(change->ext[WL_EXT_ADDR])))
		return -EFAULT;
	change->ext[WL_EXT_VALUE] = value;
	return (value ^ expected) & change->ext[WL_EXT_MASK] ? -ESTALE : 0;
}

/* Look at the state, and find out whose turn it is */
static int update_owner(struct kqueue *kq, struct darwin_kevent *change)
{
	int ret = check_state(change);
	struct pid *owner, *new;

	if (ret && ret != -ESTALE)
		return ret;

	owner = get_pid(kq->owner);
	if (!ret && change->ext[WL_EXT_ADDR] && (change->fflags & WL_DISCOVER_OWNER)) {
		/* The program has flags in the two bits that are set in each name */
		u32 port = change->ext[WL_EXT_VALUE] & ~3;

		if (port) {
			new = darwin_own_thread_pid(port | 3);
			put_pid(owner);
			if (!new)
				return -EOWNERDEAD;
			owner = new;
		}
	}
	if ((change->fflags & WL_END_OWNERSHIP) && owner == task_pid(current)) {
		put_pid(owner);
		owner = NULL;
	}
	set_owner(kq, owner);
	return ret;
}

static void wake_waiter(struct knote *kn)
{
	struct workloop_wait *wait = kn->loop.wait;

	if (!wait)
		return;
	kn->loop.wait = NULL;
	WRITE_ONCE(wait->woken, true);
	/* It cannot go before it gets kq->mutex */
	wake_up_process(wait->task);
}

/* The change that comes last lets the current thread wait. See workloop_wait(). */
static int prepare_wait(struct knote *kn, struct workloop_wait *wait)
{
	if (kn->loop.thread && kn->loop.thread != current)
		return -EXDEV;
	kn->loop.thread = current;
	if (!wait)
		return -EOPNOTSUPP;
	wait->task = current;
	wait->woken = false;
	wait->kn = kn;
	kn->loop.wait = wait;
	return 0;
}

int workloop_wait(struct workloop_wait *wait, struct kqueue *kq)
{
	for (;;) {
		set_current_state(TASK_INTERRUPTIBLE | TASK_FREEZABLE);
		if (READ_ONCE(wait->woken) || signal_pending(current))
			break;
		schedule();
	}
	__set_current_state(TASK_RUNNING);

	guard(mutex)(&kq->mutex);
	/* The knote may be gone */
	if (wait->woken)
		return 0;
	wait->kn->loop.wait = NULL;
	return -EINTR;
}

static int workloop_attach(struct knote *kn)
{
	return 0;
}

static void workloop_detach(struct knote *kn)
{
	wake_waiter(kn);
	if (kn->kq->thread_request == kn)
		kn->kq->thread_request = NULL;
}

static int workloop_event(struct knote *kn, struct darwin_kevent *ev, int __user *scratch)
{
	if (!kn->loop.triggered)
		return 0;
	if (READ_ONCE(kn->kq->owner)) {
		/* For later */
		knote_activate(kn);
		return 0;
	}
	ev->fflags = kn->want.fflags;
	return 1;
}

static void workloop_done(struct knote *kn)
{
	kn->loop.triggered = false;
}

static const struct filter workloop_filter = {
	.attach	= workloop_attach,
	.detach	= workloop_detach,
	.event	= workloop_event,
	.done	= workloop_done,
};

/* Whether a new knote makes sense */
static int check_attach(struct kqueue *kq, const struct darwin_kevent *change)
{
	switch (change->fflags & WL_COMMANDS) {
	case WL_THREAD_REQUEST:
		if (change->ident != kq->id)
			return -EINVAL;
		if (darwin_priority_queue(change->qos) < 0)
			return -ERANGE;
		return kq->thread_request ? -EALREADY : 0;
	case WL_SYNC_WAIT:
	case WL_SYNC_WAKE:
		if (change->ident == kq->id || (change->fflags & WL_END_OWNERSHIP))
			return -EINVAL;
		break;
	case WL_SYNC_IPC:
		if (change->fflags & (WL_UPDATE_QOS | WL_DISCOVER_OWNER))
			return -EINVAL;
		break;
	default:
		return -EINVAL;
	}
	return change->flags & DARWIN_EV_DISABLE ? 0 : -EINVAL;
}

/* Whether a change makes sense for a knote that exists */
static int check_touch(struct knote *kn, const struct darwin_kevent *change)
{
	u32 command = change->fflags & WL_COMMANDS, former = kn->want.fflags & WL_COMMANDS;
	bool delete = change->flags & DARWIN_EV_DELETE;

	if ((change->fflags & WL_DISCOVER_OWNER) && delete)
		return -EINVAL;
	if (change->fflags & WL_UPDATE_QOS) {
		if (delete || former != WL_THREAD_REQUEST)
			return -EINVAL;
		if (darwin_priority_queue(change->qos) < 0)
			return -ERANGE;
	}

	switch (command) {
	case WL_THREAD_REQUEST:
		return former == command ? 0 : -EINVAL;
	case WL_SYNC_WAIT:
		if (change->fflags & WL_END_OWNERSHIP)
			return -EINVAL;
		fallthrough;
	case WL_SYNC_WAKE:
		if (!(former & (WL_SYNC_WAIT | WL_SYNC_WAKE)))
			return -EINVAL;
		break;
	case WL_SYNC_IPC:
		if (former != command)
			return -EINVAL;
		break;
	default:
		return -EINVAL;
	}
	return !delete && (change->flags & DARWIN_EV_ENABLE) &&
	       !(change->flags & DARWIN_EV_DISABLE) ? -EINVAL : 0;
}

static int workloop_add(struct kqueue *kq, struct darwin_kevent *change,
			struct workloop_wait *wait)
{
	u32 command = change->fflags & WL_COMMANDS;
	struct knote *kn;
	int ret;

	ret = check_attach(kq, change);
	if (ret)
		return ret;
	kn = knote_alloc(kq, &workloop_filter, change);
	if (!kn)
		return -ENOMEM;
	/* The last one is for a priority to go through a port */
	ret = command == WL_SYNC_IPC ? check_state(change) : update_owner(kq, change);
	if (ret) {
		kfree(kn);
		return ret;
	}
	memcpy(kn->want.ext, change->ext, sizeof(kn->want.ext));
	knote_insert(kn);

	if (command == WL_SYNC_WAIT)
		return prepare_wait(kn, wait);
	if (command == WL_THREAD_REQUEST) {
		scoped_guard(spinlock_irq, &kq->lock)
			kq->overcommit |= darwin_priority_overcommit(change->qos);
		kq->thread_request = kn;
		kn->want.flags |= DARWIN_EV_CLEAR;
		kn->loop.triggered = true;
		knote_activate(kn);
	}
	return 0;
}

/* Called with kq->mutex held */
int workloop_change(struct kqueue *kq, struct darwin_kevent *change, struct workloop_wait *wait)
{
	struct knote *kn = knote_find(kq, change);
	u32 command = change->fflags & WL_COMMANDS;
	bool delete = change->flags & DARWIN_EV_DELETE;
	int ret;

	if (kq->kind != KQUEUE_WORKLOOP)
		return change->flags & DARWIN_EV_ADD ? -EOPNOTSUPP : -ENOENT;
	if (!delete && !(change->flags & DARWIN_EV_DISABLE) &&
	    darwin_priority_queue(kn ? kn->want.qos : change->qos) < 0)
		return -ERANGE;

	if (!kn) {
		if (!(change->flags & DARWIN_EV_ADD))
			return -ENOENT;
		/* Both flags mean that it does not matter */
		if (delete)
			return 0;
		ret = workloop_add(kq, change, wait);
		goto out;
	}

	ret = check_touch(kn, change);
	if (ret)
		return ret;
	ret = command == WL_SYNC_IPC ? check_state(change) : update_owner(kq, change);
	if (ret)
		goto out;
	if (delete) {
		knote_drop(kn);
		return 0;
	}

	kn->want.fflags = (kn->want.fflags & ~WL_UPDATES) | change->fflags;
	memcpy(kn->want.ext, change->ext, sizeof(kn->want.ext));
	if (change->flags & DARWIN_EV_DISABLE)
		knote_set_disabled(kn, true);
	else if (change->flags & DARWIN_EV_ENABLE)
		knote_set_disabled(kn, false);

	if (change->fflags & WL_SYNC_WAKE)
		wake_waiter(kn);
	/* It may be its turn already */
	if (command == WL_SYNC_WAIT && !(kn->want.fflags & WL_SYNC_WAKE))
		return prepare_wait(kn, wait);
	if (command == WL_THREAD_REQUEST) {
		if (change->fflags & WL_UPDATE_QOS)
			knote_set_priority(kn, change->qos);
		kn->loop.triggered = true;
		knote_activate(kn);
	}
	return 0;
out:
	return ret == -ESTALE && (change->fflags & WL_IGNORE_ESTALE) ? 0 : ret;
}

/*
 * System calls
 */

/* The queue of a thread that the pool gives something to do, or that comes back */
int darwin_kqueue_deliver(struct darwin_process *process, struct darwin_thread_request *request,
			  u64 changes, int nr_changes, u64 events)
{
	struct kqueue_bucket *bucket = container_of(request, struct kqueue_bucket, request);
	struct kqueue *kq = bucket->kq;
	int ret = 0;

	kqueue_get(kq);
	if (nr_changes)
		ret = kqueue_change_all(kq, changes, nr_changes, events, DARWIN_KEVENT_LIST,
					KEVENT_QOS, NULL);
	while (!ret) {
		if (!READ_ONCE(kq->owner))
			ret = kqueue_scan(kq, bucket, events, DARWIN_KEVENT_LIST, KEVENT_QOS);
		if (ret || bucket_unbind(bucket, false))
			break;
	}
	/* Libc looks for the identifier there */
	if (ret > 0 && kq->kind == KQUEUE_WORKLOOP &&
	    put_user(kq->id, (u64 __user *)u64_to_user_ptr(events) - 1))
		ret = -EFAULT;
	kqueue_put(kq);
	return ret;
}

/* The current thread, which is bound to a bucket, no longer is */
void darwin_kqueue_unbind(struct darwin_process *process, struct darwin_thread_request *request)
{
	struct kqueue_bucket *bucket = container_of(request, struct kqueue_bucket, request);
	struct kqueue *kq = bucket->kq;

	kqueue_get(kq);
	bucket_unbind(bucket, true);
	kqueue_put(kq);
}

static s64 kevent_call(struct kqueue *kq, struct kqueue_bucket *bucket, struct darwin_call *call,
		       u32 flags)
{
	int nr_events = call->args[4], ret;
	struct workloop_wait wait = {};
	bool may_wait = kq->kind == KQUEUE_WORKLOOP && (flags & FLAG_ERROR_EVENTS);

	if (nr_events < 0)
		return -EINVAL;
	ret = kqueue_change_all(kq, call->args[1], call->args[2], call->args[3], nr_events,
				KEVENT_QOS, may_wait ? &wait : NULL);
	if (ret || !nr_events || (flags & FLAG_ERROR_EVENTS))
		return ret;
	return kqueue_wait(kq, bucket, call->args[3], nr_events, KEVENT_QOS,
			   flags & FLAG_IMMEDIATE ? 0 : KTIME_MAX);
}

s64 darwin_kevent64(struct darwin_call *call)
{
	int nr_events = call->args[4], ret;
	u32 flags = call->args[5];
	CLASS(fd, f)(call->args[0]);
	struct kqueue *kq = kqueue_from_file(fd_file(f));
	ktime_t end = KTIME_MAX;

	if (!kq)
		return -EBADF;
	if (nr_events < 0 || (flags & ~(FLAG_IMMEDIATE | FLAG_ERROR_EVENTS)))
		return -EINVAL;
	if (flags & FLAG_IMMEDIATE) {
		end = 0;
	} else if (call->args[6]) {
		ret = kqueue_get_timeout(call->args[6], false, &end);
		if (ret)
			return ret;
	}

	ret = kqueue_change_all(kq, call->args[1], call->args[2], call->args[3], nr_events,
				KEVENT_64_EXT, NULL);
	if (ret || !nr_events || (flags & FLAG_ERROR_EVENTS))
		return ret;
	return kqueue_wait(kq, &kq->bucket[0], call->args[3], nr_events, KEVENT_64_EXT, end);
}

/* The state of the current process, if its pool can have threads for events */
static struct darwin_process *events_process(void)
{
	struct darwin_process *process = smp_load_acquire(&current->signal->darwin);
	int ret = process ? darwin_workq_use_events(process) : -EINVAL;

	return ret ? ERR_PTR(ret) : process;
}

/* Only the threads of the pool get the events of its queues */
static bool wants_events(struct darwin_call *call, u32 flags)
{
	return (int)call->args[4] > 0 && !(flags & FLAG_ERROR_EVENTS);
}

/* The last but two arguments are for messages, which come without their data here */
s64 darwin_kevent_qos(struct darwin_call *call)
{
	u32 flags = call->args[7];
	struct darwin_process *process;
	struct kqueue *kq;
	s64 ret;

	if (flags & (FLAG_WORKLOOP | FLAG_MUST_EXIST | FLAG_MUST_NOT_EXIST))
		return -EINVAL;
	if (!(flags & FLAG_WORKQ)) {
		CLASS(fd, f)(call->args[0]);

		kq = kqueue_from_file(fd_file(f));
		return kq ? kevent_call(kq, &kq->bucket[0], call, flags) : -EBADF;
	}

	if (wants_events(call, flags))
		return -EINVAL;
	process = events_process();
	if (IS_ERR(process))
		return PTR_ERR(process);
	kq = kqueue_find(process, 0, 0);
	if (IS_ERR(kq))
		return PTR_ERR(kq);
	ret = kevent_call(kq, NULL, call, flags);
	kqueue_put(kq);
	return ret;
}

s64 darwin_kevent_id(struct darwin_call *call)
{
	u64 id = call->args[0];
	u32 flags = call->args[7];
	struct darwin_thread_request *request;
	struct darwin_process *process;
	struct kqueue *kq;
	bool bound;
	s64 ret;

	if ((flags & (FLAG_WORKQ | FLAG_WORKLOOP)) != FLAG_WORKLOOP || !id || id == U64_MAX)
		return -EINVAL;
	process = events_process();
	if (IS_ERR(process))
		return PTR_ERR(process);

	/* It cannot go away as long as this thread is bound to it */
	request = darwin_workq_bound(process);
	bound = request && container_of(request, struct kqueue_bucket, request)->kq->id == id;
	if (!bound && wants_events(call, flags))
		return -EXDEV;
	kq = kqueue_find(process, id, flags);
	if (IS_ERR(kq))
		return PTR_ERR(kq);
	ret = kevent_call(kq, &kq->bucket[0], call, flags);
	kqueue_put(kq);
	return ret;
}
