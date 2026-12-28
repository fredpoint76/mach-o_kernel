// SPDX-License-Identifier: GPL-2.0
/*
 * Mutexes, condition variables and read-write locks of Libc, since Mac OS X 10.7.
 *
 * User space does everything that does not have to sleep, with counters next to
 * the lock: the threads that have asked for it (L), and the ones that are done
 * (U for a mutex, S for a condition). Each thread that asks gets a ticket, the
 * value of L. Counters go up by SEQ_INC, as their low byte holds flags.
 *
 * The two sides do not run in the same order as in user space. When a thread is
 * to be woken but has not arrived yet, a pass is left for its ticket.
 *
 * Differences with XNU:
 *  - A signal that finds no thread to wake is a pass for all the threads on their
 *    way, instead of one of them. POSIX allows such spurious wakeups.
 *  - pthread_cond_signal_thread_np() wakes all the threads, for the same reason.
 *  - Locks shared between processes only work inside of each one.
 */
#include <linux/darwin.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/sched/signal.h>
#include <linux/sched/wake_q.h>
#include <linux/slab.h>

#include "internal.h"

#define SEQ_INC			0x100
#define SEQ_MASK		0xffffff00

/* Low byte of a mutex counter */
#define MUTEX_KERNEL		0x01	/* unlocking needs the kernel */
#define MUTEX_LOCKED		0x02
#define MUTEX_PASS		0x04	/* the kernel holds a pass */

/* Low byte of the S counter of a condition */
#define COND_CLEARED		0x01	/* the kernel has forgotten the condition */
#define COND_ONLY_PASS		0x02	/* no thread waits, but there is a pass */

/* The same, added to an error number */
#define COND_ERR_CLEARED	0x100
#define COND_ERR_ONLY_PASS	0x200

/* Low byte of the L counter of a read-write lock */
#define RW_KERNEL		0x01	/* locking needs the kernel */
#define RW_WRITING		0x02
#define RW_WRITERS		0x04	/* some wait */
#define RW_OVERLAP		0x40	/* granted apart from the others */
#define RW_RESTARTED		0x80	/* free, then used again */

/* Low byte of its S counter */
#define RW_SAVED		0x1c	/* flags of L that the unlock has cleared */

/* Options of the lock */
#define PSYNCH_FIRST_FIT	0x80	/* the lock goes to anyone, not in order */
#define PSYNCH_MUTEX		0x2000	/* for psynch_cvclrprepost() */

enum psynch_type {
	PSYNCH_TYPE_MUTEX,
	PSYNCH_TYPE_COND,
	PSYNCH_TYPE_RW,
};

/* Exists as long as there is something to remember */
struct psynch {
	struct hlist_node	hash;
	u64			addr;
	enum psynch_type	type;
	struct list_head	waiters;	/* by ticket, unless first fit */
	bool			has_pass;
	u32			passes;		/* how many, for a first fit mutex */
	u32			pass;		/* ticket; for a condition, the last one */
	bool			counting;	/* the counters below are valid */
	u32			asked;		/* L of a condition */
	u32			done;		/* S, as it will be in the end */
	/* Read-write locks */
	bool			reading;	/* and no writer waits */
	bool			restarted;	/* RW_RESTARTED has been handled */
	u32			missing;	/* threads, for the pass */
	u32			pass_done;	/* S for the pass */
};

struct psynch_waiter {
	struct list_head	link;
	struct task_struct	*task;
	u32			ticket;
	u32			ret;
	bool			writer;
	bool			woken;		/* the last thing the waker writes */
};

/* Tickets wrap around */
static bool seq_before(u32 a, u32 b)
{
	return (s32)((a & SEQ_MASK) - (b & SEQ_MASK)) < 0;
}

/*
 * Find or create the object at an address. Returns with the lock held, or an
 * error without it.
 */
static struct psynch *psynch_lock(struct darwin_process *process, u64 addr,
				  enum psynch_type type)
	__acquires(&process->psynch_lock)
{
	struct psynch *new = NULL, *obj;

	for (;;) {
		spin_lock(&process->psynch_lock);
		hash_for_each_possible(process->psynchs, obj, hash, addr) {
			if (obj->addr != addr)
				continue;
			if (obj->type != type) {
				/* The memory has a new use */
				if (!list_empty(&obj->waiters)) {
					spin_unlock(&process->psynch_lock);
					kfree(new);
					return ERR_PTR(-EBUSY);
				}
				obj->type = type;
				obj->has_pass = false;
				obj->counting = false;
				obj->reading = false;
				obj->restarted = false;
			}
			kfree(new);
			return obj;
		}
		if (new) {
			hash_add(process->psynchs, &new->hash, addr);
			return new;
		}
		spin_unlock(&process->psynch_lock);

		new = kzalloc_obj(*new, GFP_KERNEL_ACCOUNT);
		if (!new)
			return ERR_PTR(-ENOMEM);
		new->addr = addr;
		new->type = type;
		INIT_LIST_HEAD(&new->waiters);
	}
}

static void psynch_unlock(struct darwin_process *process, struct psynch *obj)
	__releases(&process->psynch_lock)
{
	bool unused = !obj->has_pass && !obj->reading && list_empty(&obj->waiters);

	if (unused)
		hash_del(&obj->hash);
	spin_unlock(&process->psynch_lock);
	if (unused)
		kfree(obj);
}

void darwin_psynch_init(struct darwin_process *process)
{
	spin_lock_init(&process->psynch_lock);
	hash_init(process->psynchs);
}

/* No other thread is left, so no waiter either */
void darwin_psynch_release(struct darwin_process *process)
{
	struct hlist_node *next;
	struct psynch *obj;
	int bucket;

	hash_for_each_safe(process->psynchs, bucket, next, obj, hash) {
		hash_del(&obj->hash);
		kfree(obj);
	}
}

static void psynch_wake(struct psynch_waiter *waiter, u32 ret, struct wake_q_head *wake)
{
	list_del(&waiter->link);
	waiter->ret = ret;
	/* Holds the task: the waiter is gone once it sees that it is woken */
	wake_q_add(wake, waiter->task);
	smp_store_release(&waiter->woken, true);
}

static void psynch_enqueue(struct psynch *obj, struct psynch_waiter *waiter, bool in_order)
{
	struct list_head *pos = &obj->waiters;
	struct psynch_waiter *other;

	waiter->task = current;
	waiter->woken = false;
	if (in_order) {
		/* Most of the time at the end */
		list_for_each_entry_reverse(other, &obj->waiters, link) {
			if (!seq_before(waiter->ticket, other->ticket))
				break;
			pos = &other->link;
		}
	}
	list_add_tail(&waiter->link, pos);
}

/*
 * Once in the queue, sleep until woken, a signal, or the time @timeout if there
 * is one. The lock is released. Returns 0 with waiter->ret set, or with an error
 * the lock is held again.
 */
static int psynch_wait(struct darwin_process *process, struct psynch_waiter *waiter,
		       ktime_t *timeout)
	__releases(&process->psynch_lock)
{
	int ret = 0;

	spin_unlock(&process->psynch_lock);
	for (;;) {
		set_current_state(TASK_INTERRUPTIBLE | TASK_FREEZABLE);
		if (smp_load_acquire(&waiter->woken) || ret)
			break;
		if (signal_pending(current))
			ret = -EINTR;
		else if (!schedule_hrtimeout(timeout, HRTIMER_MODE_ABS))
			ret = -ETIMEDOUT;
	}
	__set_current_state(TASK_RUNNING);
	if (smp_load_acquire(&waiter->woken))
		return 0;

	spin_lock(&process->psynch_lock);
	if (waiter->woken) {
		spin_unlock(&process->psynch_lock);
		return 0;
	}
	/* The object cannot have changed as long as it has this waiter */
	list_del(&waiter->link);
	return ret;
}

/*
 * Mutexes
 */

/*
 * A mutex goes to the ticket that follows @ugen, or to anyone if it is a first
 * fit one. Returns what the unlocking thread has to know.
 *
 * With the first fit mutexes of Mac OS X 10.7, any unlock can come here, so there is
 * one pass at most and user space removes the one that is left over. Those of macOS
 * 11, which are the default there, count the threads on their way: a lost pass would
 * leave one asleep for good.
 */
static s64 mutex_drop(struct darwin_process *process, u64 addr, u32 mgen, u32 ugen,
		      u32 flags)
{
	u32 next = (ugen & SEQ_MASK) + SEQ_INC, ret = 0;
	bool first_fit = flags & PSYNCH_FIRST_FIT;
	struct psynch_waiter *waiter;
	struct psynch *obj;
	DEFINE_WAKE_Q(wake);

	obj = psynch_lock(process, addr, PSYNCH_TYPE_MUTEX);
	if (IS_ERR(obj))
		return PTR_ERR(obj);

	list_for_each_entry(waiter, &obj->waiters, link) {
		if (first_fit || (waiter->ticket & SEQ_MASK) == next) {
			psynch_wake(waiter, (waiter->ticket & SEQ_MASK) |
					    MUTEX_KERNEL | MUTEX_LOCKED, &wake);
			goto out;
		}
	}
	if (first_fit && DARWIN_MACOS11) {
		/* User space only gets here when a thread is on its way: each has its own */
		obj->passes = obj->has_pass ? obj->passes + 1 : 1;
		obj->pass = mgen & SEQ_MASK;
	} else if (first_fit) {
		obj->passes = 1;
		if (!obj->has_pass || seq_before(obj->pass, mgen))
			obj->pass = mgen & SEQ_MASK;
		ret = mgen | MUTEX_PASS;
	} else {
		obj->passes = 1;
		obj->pass = next;
	}
	obj->has_pass = true;
out:
	psynch_unlock(process, obj);
	wake_up_q(&wake);
	return ret;
}

s64 darwin_psynch_mutexwait(struct darwin_call *call)
{
	struct darwin_process *process = darwin_process_get();
	struct psynch_waiter waiter = { .ticket = call->args[1] };
	bool first_fit = call->args[4] & PSYNCH_FIRST_FIT;
	struct psynch *obj;
	s64 ret;

	if (!process)
		return -ENOMEM;
	obj = psynch_lock(process, call->args[0], PSYNCH_TYPE_MUTEX);
	if (IS_ERR(obj)) {
		ret = PTR_ERR(obj);
		goto out;
	}

	if (obj->has_pass &&
	    (first_fit || (waiter.ticket & SEQ_MASK) == obj->pass)) {
		obj->has_pass = --obj->passes;
		waiter.ret = (waiter.ticket & SEQ_MASK) | MUTEX_KERNEL | MUTEX_LOCKED;
		psynch_unlock(process, obj);
		ret = 0;
	} else {
		psynch_enqueue(obj, &waiter, !first_fit);
		ret = psynch_wait(process, &waiter, NULL);
		if (ret) {
			psynch_unlock(process, obj);
			/* With the same ticket. The pass may be there by then. */
			ret = -ERESTARTNOINTR;
		}
	}
	if (!ret)
		ret = waiter.ret;
out:
	darwin_process_put(process);
	return ret;
}

s64 darwin_psynch_mutexdrop(struct darwin_call *call)
{
	struct darwin_process *process = darwin_process_get();
	s64 ret;

	if (!process)
		return -ENOMEM;
	ret = mutex_drop(process, call->args[0], call->args[1], call->args[2],
			 call->args[4]);
	darwin_process_put(process);
	return ret;
}

/*
 * Condition variables
 *
 * The kernel and user space both count the threads that are done. A thread that
 * a signal wakes does not touch the condition again: the one that has sent the
 * signal counts it, from the result of the call. A thread that returns by itself,
 * from a pass or with an error, counts itself.
 */

static void cond_update(struct psynch *obj, u32 asked, u32 done)
{
	if (!obj->counting) {
		obj->counting = true;
		obj->asked = asked & SEQ_MASK;
		obj->done = done & SEQ_MASK;
		return;
	}
	if (seq_before(obj->asked, asked))
		obj->asked = asked & SEQ_MASK;
	/*
	 * User space only counts what the kernel has told it, so it is late or
	 * right. If it is ahead, it was late when the count here has started.
	 */
	if (seq_before(obj->done, done))
		obj->done = done & SEQ_MASK;
}

/* Threads that should not be there return as if they had found a pass */
static void cond_wake_stray(struct psynch *obj, const u32 *upto, struct wake_q_head *wake)
{
	struct psynch_waiter *waiter, *next;

	list_for_each_entry_safe(waiter, next, &obj->waiters, link) {
		if (upto && seq_before(*upto, waiter->ticket))
			break;
		psynch_wake(waiter, SEQ_INC | COND_CLEARED, wake);
	}
}

/* Returns the flags that tell user space about the state of the condition */
static u32 cond_finish(struct psynch *obj, struct wake_q_head *wake)
{
	if (obj->asked == obj->done) {
		cond_wake_stray(obj, NULL, wake);
		obj->has_pass = false;
		obj->counting = false;
		return COND_CLEARED;
	}
	return obj->has_pass && list_empty(&obj->waiters) ? COND_ONLY_PASS : 0;
}

/* Wake everyone up to a ticket, arrived or not. Returns how many have arrived. */
static u32 cond_wake_all(struct psynch *obj, u32 upto, struct wake_q_head *wake)
{
	struct psynch_waiter *waiter, *next;
	u32 count = 0;

	list_for_each_entry_safe(waiter, next, &obj->waiters, link) {
		if (seq_before(upto, waiter->ticket))
			break;
		psynch_wake(waiter, 0, wake);
		count += SEQ_INC;
	}
	obj->done += count;
	if (obj->asked != obj->done &&
	    (!obj->has_pass || seq_before(obj->pass, upto))) {
		obj->has_pass = true;
		obj->pass = upto & SEQ_MASK;
	}
	return count;
}

static s64 cond_signal(struct darwin_call *call, u32 used, bool all)
{
	u32 asked = lower_32_bits(call->args[1]), done = upper_32_bits(call->args[1]);
	struct psynch_waiter *waiter, *found = NULL;
	struct darwin_process *process;
	struct psynch *obj;
	DEFINE_WAKE_Q(wake);
	/* The oldest ticket without a signal */
	u32 first = (used & SEQ_MASK) + SEQ_INC;
	s64 ret = 0;

	if (seq_before(asked, done))
		return -EINVAL;
	process = darwin_process_get();
	if (!process)
		return -ENOMEM;
	obj = psynch_lock(process, call->args[0], PSYNCH_TYPE_COND);
	if (IS_ERR(obj)) {
		ret = PTR_ERR(obj);
		goto out;
	}
	cond_update(obj, asked, done);

	if (obj->asked != obj->done) {
		list_for_each_entry(waiter, &obj->waiters, link) {
			if (all || seq_before(asked, waiter->ticket))
				break;
			if (!seq_before(waiter->ticket, first)) {
				found = waiter;
				break;
			}
		}
		/*
		 * With only older ones, the signal may be for a thread on its
		 * way: do not take the risk of leaving it asleep.
		 */
		if (found) {
			psynch_wake(found, 0, &wake);
			ret = SEQ_INC;
			obj->done += SEQ_INC;
		} else {
			ret = cond_wake_all(obj, asked, &wake);
		}
	}
	ret |= cond_finish(obj, &wake);
	psynch_unlock(process, obj);
	wake_up_q(&wake);
out:
	darwin_process_put(process);
	return ret;
}

s64 darwin_psynch_cvbroad(struct darwin_call *call)
{
	u32 used = upper_32_bits(call->args[2]);

	if (!seq_before(used, lower_32_bits(call->args[1])))
		return -EINVAL;
	return cond_signal(call, used, true);
}

s64 darwin_psynch_cvsignal(struct darwin_call *call)
{
	bool one_thread = call->args[3];

	if (!one_thread && !seq_before(call->args[2], lower_32_bits(call->args[1])))
		return -EINVAL;
	return cond_signal(call, call->args[2], one_thread);
}

s64 darwin_psynch_cvwait(struct darwin_call *call)
{
	u32 asked = lower_32_bits(call->args[1]), done = upper_32_bits(call->args[1]);
	struct psynch_waiter waiter = { .ticket = asked };
	u64 mutex = call->args[3], sec = call->args[6];
	u32 nsec = call->args[7] & 0x3fffffff;
	struct darwin_process *process;
	struct psynch *obj;
	DEFINE_WAKE_Q(wake);
	ktime_t timeout;
	u32 flags;
	s64 ret;

	if (!seq_before(done, asked) || nsec >= NSEC_PER_SEC)
		return -EINVAL;
	process = darwin_process_get();
	if (!process)
		return -ENOMEM;

	if (mutex) {
		ret = mutex_drop(process, mutex, lower_32_bits(call->args[4]),
				 upper_32_bits(call->args[4]), call->args[5]);
		if (ret < 0)
			goto out;
	}

	obj = psynch_lock(process, call->args[0], PSYNCH_TYPE_COND);
	if (IS_ERR(obj)) {
		ret = PTR_ERR(obj);
		goto out;
	}
	cond_update(obj, asked, done);

	if (obj->has_pass && !seq_before(obj->pass, asked)) {
		obj->done += SEQ_INC;
		ret = SEQ_INC | cond_finish(obj, &wake);
		psynch_unlock(process, obj);
		wake_up_q(&wake);
		goto out;
	}

	timeout = ktime_add_safe(ktime_get(), ktime_set(min_t(u64, sec, KTIME_SEC_MAX), nsec));
	psynch_enqueue(obj, &waiter, true);
	ret = psynch_wait(process, &waiter, sec || nsec ? &timeout : NULL);
	if (!ret) {
		ret = waiter.ret;
		goto out;
	}

	/* Libc handles an interruption, as this counts: do not restart */
	obj->done += SEQ_INC;
	flags = cond_finish(obj, &wake);
	if (flags & COND_CLEARED)
		call->error_flags = COND_ERR_CLEARED;
	else if (flags & COND_ONLY_PASS)
		call->error_flags = COND_ERR_ONLY_PASS;
	psynch_unlock(process, obj);
	wake_up_q(&wake);
out:
	darwin_process_put(process);
	return ret;
}

/* User space has seen the end of the use of a lock: forget the pass */
s64 darwin_psynch_cvclrprepost(struct darwin_call *call)
{
	struct darwin_process *process = darwin_process_get();
	bool is_mutex = call->args[6] & PSYNCH_MUTEX;
	u32 upto = is_mutex ? call->args[1] : call->args[5];
	struct psynch *obj;
	DEFINE_WAKE_Q(wake);
	s64 ret = 0;

	if (!process)
		return -ENOMEM;
	obj = psynch_lock(process, call->args[0],
			  is_mutex ? PSYNCH_TYPE_MUTEX : PSYNCH_TYPE_COND);
	if (IS_ERR(obj)) {
		ret = PTR_ERR(obj);
		goto out;
	}
	if (!is_mutex)
		cond_wake_stray(obj, &upto, &wake);
	if ((!is_mutex || (call->args[6] & PSYNCH_FIRST_FIT)) &&
	    obj->has_pass && !seq_before(upto, obj->pass))
		obj->has_pass = false;
	psynch_unlock(process, obj);
	wake_up_q(&wake);
out:
	darwin_process_put(process);
	return ret;
}

/*
 * Read-write locks
 *
 * S counts the threads that have got the lock, and one more once a thread has had
 * to wait. The last thread that unlocks calls the kernel, which wakes the next
 * writer, or all the readers before it. The first of them that returns updates S
 * and the flags for all.
 */

/* A lock that has been free has no past */
static void rw_check_restart(struct psynch *obj, u32 asked)
{
	if (!(asked & RW_RESTARTED) || obj->restarted)
		return;
	obj->has_pass = false;
	obj->reading = false;
	obj->restarted = true;
}

/* All the threads that had asked for the lock at the time of the unlock are there */
static void rw_grant(struct psynch *obj, struct wake_q_head *wake)
{
	struct psynch_waiter *waiter, *next;
	u32 readers = 0, ret = 0;
	bool writers = false;

	obj->has_pass = false;
	obj->reading = false;
	obj->restarted = false;
	if (list_empty(&obj->waiters))
		return;

	waiter = list_first_entry(&obj->waiters, struct psynch_waiter, link);
	if (waiter->writer) {
		next = waiter;
		list_for_each_entry_continue(next, &obj->waiters, link)
			writers |= next->writer;
		ret = SEQ_INC | RW_KERNEL | RW_WRITING | (writers ? RW_WRITERS : 0);
		psynch_wake(waiter, ret, wake);
		return;
	}

	list_for_each_entry(waiter, &obj->waiters, link) {
		if (waiter->writer) {
			writers = true;
			break;
		}
		readers++;
	}
	ret = readers * SEQ_INC + (writers ? RW_KERNEL | RW_WRITERS : 0);
	list_for_each_entry_safe(waiter, next, &obj->waiters, link) {
		if (waiter->writer)
			break;
		psynch_wake(waiter, ret, wake);
	}
	obj->reading = !writers;
}

static s64 rw_wait(struct darwin_call *call, bool writer)
{
	struct darwin_process *process = darwin_process_get();
	struct psynch_waiter waiter = { .ticket = call->args[1], .writer = writer };
	u32 done = call->args[3];
	struct psynch *obj;
	DEFINE_WAKE_Q(wake);
	s64 ret;

	if (!process)
		return -ENOMEM;
	obj = psynch_lock(process, call->args[0], PSYNCH_TYPE_RW);
	if (IS_ERR(obj)) {
		ret = PTR_ERR(obj);
		goto out;
	}
	rw_check_restart(obj, waiter.ticket);

	/*
	 * A reader that has seen the lock before the last readers got it. As no
	 * writer waits, they will not call the kernel when they unlock.
	 */
	if (!writer && obj->reading && !(waiter.ticket & RW_WRITERS) && !(done & RW_SAVED)) {
		psynch_unlock(process, obj);
		ret = SEQ_INC | RW_OVERLAP;
		goto out;
	}

	psynch_enqueue(obj, &waiter, true);
	if (obj->has_pass && !seq_before(obj->pass, waiter.ticket) && !--obj->missing)
		rw_grant(obj, &wake);
	if (waiter.woken) {
		psynch_unlock(process, obj);
		wake_up_q(&wake);
		ret = waiter.ret;
		goto out;
	}
	if (!wake_q_empty(&wake)) {
		/* The object stays, as this thread is in its queue */
		spin_unlock(&process->psynch_lock);
		wake_up_q(&wake);
		spin_lock(&process->psynch_lock);
	}

	ret = psynch_wait(process, &waiter, NULL);
	if (ret) {
		/* It comes back with the same ticket: a pass has to wait for it */
		if (obj->has_pass && !seq_before(obj->pass, waiter.ticket))
			obj->missing++;
		psynch_unlock(process, obj);
		ret = -ERESTARTNOINTR;
	} else {
		ret = waiter.ret;
	}
out:
	darwin_process_put(process);
	return ret;
}

s64 darwin_psynch_rw_rdlock(struct darwin_call *call)
{
	return rw_wait(call, false);
}

s64 darwin_psynch_rw_wrlock(struct darwin_call *call)
{
	return rw_wait(call, true);
}

s64 darwin_psynch_rw_unlock(struct darwin_call *call)
{
	u32 asked = call->args[1], used = call->args[2], done = call->args[3];
	u32 expected = ((asked & SEQ_MASK) - (used & SEQ_MASK)) / SEQ_INC;
	struct darwin_process *process = darwin_process_get();
	struct psynch_waiter *waiter;
	struct psynch *obj;
	DEFINE_WAKE_Q(wake);
	u32 count = 0;
	s64 ret = 0;

	if (!process)
		return -ENOMEM;
	obj = psynch_lock(process, call->args[0], PSYNCH_TYPE_RW);
	if (IS_ERR(obj)) {
		ret = PTR_ERR(obj);
		goto out;
	}
	rw_check_restart(obj, asked);

	list_for_each_entry(waiter, &obj->waiters, link) {
		if (seq_before(asked, waiter->ticket))
			break;
		count++;
	}
	if (count >= expected) {
		rw_grant(obj, &wake);
	} else if (!obj->has_pass || !seq_before(done, obj->pass_done)) {
		/*
		 * Wait for the others. One may never come, if it is a reader
		 * that got the lock in the meantime: it will unlock with a
		 * higher S.
		 */
		obj->has_pass = true;
		obj->pass = asked & SEQ_MASK;
		obj->pass_done = done & SEQ_MASK;
		obj->missing = expected - count;
	}
	psynch_unlock(process, obj);
	wake_up_q(&wake);
out:
	darwin_process_put(process);
	return ret;
}
