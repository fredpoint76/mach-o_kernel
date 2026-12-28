// SPDX-License-Identifier: GPL-2.0
/*
 * Locks and waits on a value in memory, since macOS 10.12: ulock_wait() sleeps as
 * long as an address holds the value that the caller has seen, until ulock_wake().
 *
 * This is close to futex(), whose keys tell addresses apart, but not the same:
 *  - The one that waits is told how many others still do, which decides whether it
 *    has to call the kernel when it unlocks.
 *  - The one that wakes is told when nobody waits, and can choose a thread.
 *  - The value can have 64 bits.
 *
 * An unfair lock holds the port of its owner. XNU lends it the priority of those
 * who wait, and does not wake anybody for a thread that is not the owner: it knows
 * that the owner will do it. Here the owner is ignored, so there can be a spurious
 * wakeup, after which a thread looks at the lock again.
 */
#include <linux/hash.h>
#include <linux/hrtimer.h>
#include <linux/init.h>
#include <linux/jhash.h>
#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/sched/wake_q.h>
#include <linux/uaccess.h>

#include "../futex/futex.h"
#include "internal.h"

/* Low byte of the operation */
#define UL_COMPARE_AND_WAIT		1
#define UL_UNFAIR_LOCK			2
#define UL_COMPARE_AND_WAIT_SHARED	3
#define UL_COMPARE_AND_WAIT64		5
#define UL_COMPARE_AND_WAIT64_SHARED	6

/* The rest of it */
#define ULF_OPERATION			0x000000ff
#define ULF_WAKE_ALL			0x00000100
#define ULF_WAKE_THREAD			0x00000200
#define ULF_WAKE_ALLOW_NON_OWNER	0x00000400
#define ULF_WAIT_WORKQ_DATA_CONTENTION	0x00010000
#define ULF_WAIT_CANCEL_POINT		0x00020000
#define ULF_WAIT_ADAPTIVE_SPIN		0x00040000
#define ULF_NO_ERRNO			0x01000000
#define ULF_DEADLINE			0x02000000	/* a time, not how long */

#define ULF_WAIT_FLAGS	(ULF_OPERATION | ULF_WAIT_WORKQ_DATA_CONTENTION | \
			 ULF_WAIT_CANCEL_POINT | ULF_WAIT_ADAPTIVE_SPIN | ULF_NO_ERRNO | \
			 ULF_DEADLINE)
#define ULF_WAKE_FLAGS	(ULF_OPERATION | ULF_WAKE_ALL | ULF_WAKE_THREAD | \
			 ULF_WAKE_ALLOW_NON_OWNER | ULF_NO_ERRNO)

#define ULOCK_HASH_BITS	8

static struct ulock_bucket {
	spinlock_t		lock;
	struct list_head	waiters;	/* the first one has waited longest */
} ____cacheline_aligned_in_smp buckets[1 << ULOCK_HASH_BITS];

struct ulock_waiter {
	struct list_head	link;
	union futex_key		key;
	struct task_struct	*task;
	u8			operation;
	bool			woken;	/* the last thing the waker writes */
};

static bool is_wide(u8 operation)
{
	return operation == UL_COMPARE_AND_WAIT64 || operation == UL_COMPARE_AND_WAIT64_SHARED;
}

static int get_key(u8 operation, u64 uaddr, union futex_key *key)
{
	unsigned int flags = is_wide(operation) ? FLAGS_SIZE_64 : FLAGS_SIZE_32;

	switch (operation) {
	case UL_COMPARE_AND_WAIT_SHARED:
	case UL_COMPARE_AND_WAIT64_SHARED:
		flags |= FLAGS_SHARED;
		break;
	case UL_COMPARE_AND_WAIT:
	case UL_COMPARE_AND_WAIT64:
	case UL_UNFAIR_LOCK:
		break;
	default:
		return -EINVAL;
	}
	if (!uaddr)
		return -EINVAL;
	*key = FUTEX_KEY_INIT;
	return get_futex_key(u64_to_user_ptr(uaddr), flags, key, FUTEX_READ);
}

static bool same_key(const union futex_key *a, const union futex_key *b)
{
	return a->both.word == b->both.word && a->both.ptr == b->both.ptr &&
	       a->both.offset == b->both.offset;
}

static struct ulock_bucket *get_bucket(const union futex_key *key)
{
	u32 hash = jhash2((const u32 *)key, offsetof(typeof(*key), both.offset) / sizeof(u32),
			  key->both.offset);

	return &buckets[hash_32(hash, ULOCK_HASH_BITS)];
}

/* With the lock of the bucket held. Returns -EFAULT if the page is not there. */
static int read_value(u64 uaddr, bool wide, u64 *value)
{
	u32 value32;
	int ret;

	guard(pagefault)();
	if (wide)
		return __get_user(*value, (u64 __user *)u64_to_user_ptr(uaddr));
	ret = __get_user(value32, (u32 __user *)u64_to_user_ptr(uaddr));
	*value = value32;
	return ret;
}

static int count_waiters(struct ulock_bucket *bucket, const union futex_key *key)
{
	struct ulock_waiter *waiter;
	int count = 0;

	list_for_each_entry(waiter, &bucket->waiters, link)
		count += same_key(&waiter->key, key);
	return count;
}

/* Returns how many others still wait, or an error. A @timeout of 0 is none. */
static int ulock_wait(u32 operation, u64 uaddr, u64 expected, u64 timeout)
{
	struct ulock_waiter waiter = { .task = current, .operation = operation }, *other;
	bool wide = is_wide(waiter.operation);
	struct ulock_bucket *bucket;
	ktime_t end;
	u64 value;
	int ret;

	if (operation & ~ULF_WAIT_FLAGS)
		return -EINVAL;
	ret = get_key(waiter.operation, uaddr, &waiter.key);
	if (ret)
		return ret;
	bucket = get_bucket(&waiter.key);
	end = min(timeout, KTIME_MAX);
	/* mach_absolute_time() is this clock */
	if (!(operation & ULF_DEADLINE))
		end = ktime_add_safe(ktime_get(), end);

	for (;;) {
		spin_lock(&bucket->lock);
		if (!read_value(uaddr, wide, &value))
			break;
		spin_unlock(&bucket->lock);
		/* Get the page. It has access_ok() from the key. */
		if (wide ? __get_user(value, (u64 __user *)u64_to_user_ptr(uaddr)) :
			   __get_user(value, (u32 __user *)u64_to_user_ptr(uaddr)))
			return -EFAULT;
	}

	list_for_each_entry(other, &bucket->waiters, link) {
		if (same_key(&other->key, &waiter.key) && other->operation != waiter.operation) {
			ret = -EDOM;
			goto out;
		}
	}
	if (value != expected)
		goto out;

	list_add_tail(&waiter.link, &bucket->waiters);
	spin_unlock(&bucket->lock);

	for (;;) {
		set_current_state(TASK_INTERRUPTIBLE | TASK_FREEZABLE);
		if (smp_load_acquire(&waiter.woken) || ret)
			break;
		if (signal_pending(current))
			ret = -EINTR;
		else if (!schedule_hrtimeout(timeout ? &end : NULL, HRTIMER_MODE_ABS))
			ret = -ETIMEDOUT;
	}
	__set_current_state(TASK_RUNNING);

	spin_lock(&bucket->lock);
	if (waiter.woken)
		ret = 0;
	else
		list_del(&waiter.link);
out:
	ret = ret ?: count_waiters(bucket, &waiter.key);
	spin_unlock(&bucket->lock);
	return ret;
}

static int ulock_wake(u32 flags, u64 uaddr, u32 port)
{
	struct ulock_waiter *waiter, *next;
	struct pid *thread = NULL;
	struct ulock_bucket *bucket;
	union futex_key key;
	u8 operation = flags;
	DEFINE_WAKE_Q(wake);
	int ret;

	if (flags & ~ULF_WAKE_FLAGS)
		return -EINVAL;
	if ((flags & ULF_WAKE_THREAD) &&
	    ((flags & ULF_WAKE_ALL) || operation == UL_UNFAIR_LOCK))
		return -EINVAL;
	if ((flags & ULF_WAKE_ALLOW_NON_OWNER) && operation != UL_UNFAIR_LOCK)
		return -EINVAL;
	ret = get_key(operation, uaddr, &key);
	if (ret)
		return ret;
	if (flags & ULF_WAKE_THREAD) {
		thread = darwin_own_thread_pid(port);
		if (!thread || thread == task_pid(current)) {
			put_pid(thread);
			return -ESRCH;
		}
	}

	bucket = get_bucket(&key);
	ret = -ENOENT;
	spin_lock(&bucket->lock);
	list_for_each_entry_safe(waiter, next, &bucket->waiters, link) {
		if (!same_key(&waiter->key, &key))
			continue;
		if (waiter->operation != operation) {
			ret = -EDOM;
			break;
		}
		if (thread && task_pid(waiter->task) != thread) {
			ret = -EALREADY;	/* others wait, but not this one */
			continue;
		}
		ret = 0;
		list_del(&waiter->link);
		/* Holds the task: the waiter is gone once it sees that it is woken */
		wake_q_add(&wake, waiter->task);
		smp_store_release(&waiter->woken, true);
		if (!(flags & ULF_WAKE_ALL))
			break;
	}
	spin_unlock(&bucket->lock);
	wake_up_q(&wake);
	put_pid(thread);
	return ret;
}

/*
 * With ULF_NO_ERRNO, an error is a negative result, and errno is left alone. As
 * the result is an int, it does not look like an error to our caller.
 */
static s64 ulock_result(u32 operation, int ret)
{
	if (ret < 0 && (operation & ULF_NO_ERRNO))
		return (u32)-darwin_errno(-ret);
	return ret;
}

/* ulock_wait(uint32_t operation, void *addr, uint64_t value, uint32_t timeout_us) */
s64 darwin_ulock_wait(struct darwin_call *call)
{
	u64 timeout = (u64)(u32)call->args[3] * NSEC_PER_USEC;

	return ulock_result(call->args[0], ulock_wait(call->args[0], call->args[1],
						      call->args[2], timeout));
}

/* The same in nanoseconds, followed by an argument without use */
s64 darwin_ulock_wait2(struct darwin_call *call)
{
	return ulock_result(call->args[0], ulock_wait(call->args[0], call->args[1],
						      call->args[2], call->args[3]));
}

/* ulock_wake(uint32_t operation, void *addr, uint64_t thread_port) */
s64 darwin_ulock_wake(struct darwin_call *call)
{
	return ulock_result(call->args[0], ulock_wake(call->args[0], call->args[1],
						      call->args[2]));
}

static int __init darwin_ulock_init(void)
{
	for (int i = 0; i < ARRAY_SIZE(buckets); i++) {
		spin_lock_init(&buckets[i].lock);
		INIT_LIST_HEAD(&buckets[i].waiters);
	}
	return 0;
}
core_initcall(darwin_ulock_init);
