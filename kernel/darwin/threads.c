// SPDX-License-Identifier: GPL-2.0
/*
 * Threads and work queues, for the pthread functions of Libc.
 *
 * A Darwin thread starts at a function of Libc, registered once, that gets its
 * arguments in registers. The kernel allocates its stack:
 *
 *	guard page | stack | struct _pthread
 *
 * A work queue is a pool of such threads that the kernel starts when there are
 * items to run and processors to run them. An item is only a pointer here, that
 * another function of Libc gets. That thread then asks for the next one.
 *
 * Since OS X 10.10, there are no more items: Libc asks for a number of threads with
 * a quality of service, and knows by itself what they have to do.
 */
#include <linux/completion.h>
#include <linux/cpumask.h>
#include <linux/darwin.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/hrtimer.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/smp.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#include <linux/workqueue.h>

#include <asm/darwin.h>

#include "internal.h"

#define GUARD_SIZE		PAGE_SIZE
#define PTHREAD_SIZE_MAX	0x10000
/* Where Mac OS X puts the first stacks of i386 processes */
#define STACK_HINT32		0xb0000000

#define MACH_THREAD_SELF	27	/* trap that gives the port of the thread */

/* Flags of bsdthread_create() */
#define THREAD_CUSTOM		0x01000000	/* the caller has made the stack */
#define THREAD_SETSCHED		0x02000000
#define THREAD_QOS		0x08000000	/* the low bits are a priority */
#define THREAD_DATA_SET		0x10000000	/* for the thread: it has its data */
#define THREAD_SUSPENDED	0x20000000
#define THREAD_QOS_MASK		0x00ffffff

/* What bsdthread_register() returns since OS X 10.10 */
#define FEATURE_DISPATCH	0x01		/* workq_kernreturn() has requests */
#define FEATURE_FINE_PRIORITY	0x02
#define FEATURE_CTL		0x04		/* bsdthread_ctl() */
#define FEATURE_SET_SELF	0x08		/* and its CTL_SET_SELF */
#define FEATURE_MAINTENANCE	0x10		/* that quality of service */
#define FEATURE_KEVENT		0x40		/* threads that come with events */
#define FEATURE_WORKLOOP	0x80
#define FEATURE_COOPERATIVE	0x100		/* since macOS 12: its own requests */
#define FEATURE_DEFAULT_QOS	0x40000000

#define FEATURES		(FEATURE_DISPATCH | FEATURE_FINE_PRIORITY | FEATURE_CTL | \
				 FEATURE_SET_SELF | FEATURE_MAINTENANCE | FEATURE_KEVENT | \
				 FEATURE_WORKLOOP | FEATURE_DEFAULT_QOS | \
				 (IS_ENABLED(CONFIG_DARWIN_MACOS14) ? FEATURE_COOPERATIVE : 0))

/* Commands of bsdthread_ctl() */
#define CTL_OVERRIDE_START	0x40
#define CTL_OVERRIDE_END	0x80
#define CTL_SET_SELF		0x100
#define CTL_OVERRIDE_RESET	0x200
#define CTL_OVERRIDE_DISPATCH	0x400
#define CTL_ASYNC_OVERRIDE_ADD	0x401
#define CTL_ASYNC_OVERRIDE_RESET 0x402
#define CTL_MAX_PARALLELISM	0x800
#define CTL_ALLOW_KILL		0x1000
#define CTL_APPLY_ATTR		0x2000
#define CTL_ALLOW_SIGNALS	0x4000

/* Flags of CTL_SET_SELF */
#define SELF_QOS		0x01
#define SELF_VOUCHER		0x02
#define SELF_FIXED_PRIORITY	0x04
#define SELF_TIMESHARE		0x08
#define SELF_KEVENT_UNBIND	0x10

/* Flags of CTL_MAX_PARALLELISM */
#define PARALLELISM_LOGICAL	0x1
#define PARALLELISM_REALTIME	0x2
#define PARALLELISM_CLUSTER	0x4		/* processors that share something */

/*
 * A priority, since OS X 10.10: a bit for the quality of service, and how far
 * below it, from -1 for not at all.
 */
#define PRIORITY_QOS_SHIFT	8
#define PRIORITY_QOS_MASK	0x003fff00
#define PRIORITY_EVENT_MANAGER	0x02000000
#define PRIORITY_SCHED		0x20000000
#define PRIORITY_OVERCOMMIT	0x80000000

enum qos {
	QOS_UNSPECIFIED,
	QOS_MAINTENANCE,
	QOS_BACKGROUND,
	QOS_UTILITY,
	QOS_DEFAULT,
	QOS_USER_INITIATED,
	QOS_USER_INTERACTIVE,
	NR_QOS
};

/* Commands of workq_kernreturn(). Since OS X 10.10, Libc asks for threads and not for items. */
#define WORKQ_ADD		1
#define WORKQ_RETURN		4
#define WORKQ_SETCONC		8
#define WORKQ_NEW_INTERFACE	0x10
#define WORKQ_REQUEST_THREADS	0x20
#define WORKQ_REQUEST_COOPERATIVE 0x30
#define WORKQ_KEVENT_RETURN	0x40
#define WORKQ_MANAGER_PRIORITY	0x80
#define WORKQ_WORKLOOP_RETURN	0x100
#define WORKQ_SHOULD_NARROW	0x200
#define WORKQ_SETUP_DISPATCH	0x400

/* What a thread of the pool is told since then, instead of an item */
#define UPCALL_QOS		0x00004000	/* the low bits are one */
#define UPCALL_OVERCOMMIT	0x00010000
#define UPCALL_REUSE		0x00020000
#define UPCALL_NEW_INTERFACE	0x00040000
#define UPCALL_DATA_SET		0x00200000	/* as for THREAD_DATA_SET */
#define UPCALL_COOPERATIVE	0x01000000

#define UPCALL_EXIT		(-1)		/* a number of events: end the thread */

#define WORKQ_ALL_PRIORITIES	WORKQ_PRIORITIES
#define WORKQ_OVERCOMMIT	0x10000

#define WORKQ_STACK_SIZE	0x80000
#define WORKQ_IDLE_NS		(5LL * NSEC_PER_SEC)
#define WORKQ_CHECK_MS		5

/*
 * State of a Darwin process
 */

static void workq_init(struct darwin_workq *wq);
static void workq_release(struct darwin_workq *wq);

/* Returns a reference on the state of the current process, NULL without memory */
struct darwin_process *darwin_process_get(void)
{
	struct signal_struct *sig = current->signal;
	struct darwin_process *process = smp_load_acquire(&sig->darwin), *old;

	if (!process) {
		process = kzalloc_obj(*process, GFP_KERNEL_ACCOUNT);
		if (!process)
			return NULL;
		refcount_set(&process->ref, 1);
		mutex_init(&process->lock);
		INIT_LIST_HEAD(&process->kqueues);
		workq_init(&process->workq);
		init_waitqueue_head(&process->resolver_wait);
		darwin_psynch_init(process);

		old = cmpxchg(&sig->darwin, NULL, process);
		if (old) {
			kfree(process);
			process = old;
		}
	}
	refcount_inc(&process->ref);
	return process;
}

void darwin_process_put(struct darwin_process *process)
{
	if (refcount_dec_and_test(&process->ref)) {
		kfree(process->restart);
		kfree(process);
	}
}

/* The program is gone, and all of its threads but this one */
void darwin_process_release(void)
{
	struct darwin_process *process = current->signal->darwin;

	if (!process)
		return;
	darwin_kqueue_release(process);
	workq_release(&process->workq);
	darwin_psynch_release(process);
	current->signal->darwin = NULL;
	darwin_process_put(process);
}

/*
 * Threads
 */

static enum qos priority_qos(u32 priority)
{
	enum qos qos;

	if (priority & (PRIORITY_SCHED | PRIORITY_EVENT_MANAGER))
		return QOS_UNSPECIFIED;
	qos = ffs((priority & PRIORITY_QOS_MASK) >> PRIORITY_QOS_SHIFT);
	return qos < NR_QOS ? qos : QOS_UNSPECIFIED;
}

static u32 qos_priority(enum qos qos)
{
	return 1U << (PRIORITY_QOS_SHIFT + qos - 1) | 0xff;
}

int darwin_priority_queue(u32 priority)
{
	enum qos qos = priority_qos(priority);

	return qos ? QOS_USER_INTERACTIVE - qos : -1;
}

bool darwin_priority_overcommit(u32 priority)
{
	return priority & PRIORITY_OVERCOMMIT;
}

/* Without how far below the quality of service it is */
u32 darwin_priority_normalize(u32 priority)
{
	enum qos qos = priority_qos(priority);

	return qos ? qos_priority(qos) | (priority & PRIORITY_OVERCOMMIT) : 0;
}

/*
 * What Libc and the kernel tell each other at that time, since OS X 10.10. It has
 * only grown since then, so its size is the version.
 */
struct registration {
	u64	version;
	u64	dispatch_queue;
	u64	main_priority;		/* from the kernel */
	u32	tsd_offset;
	u32	return_to_kernel;	/* a request to threads of work queues, unused */
	u32	port_offset;
	u64	stack_hint;		/* from the kernel, or 0 */
	u32	mutex_policy;		/* from the kernel, or 0 */
	u32	joinable_offset;
} __packed;
static_assert(sizeof(struct registration) == 52);

static int get_registration(struct registration *data, u64 uaddr, u64 size, u32 pthread_size)
{
	u64 room = 0;

	if (size < sizeof(data->version))
		return -EINVAL;
	if (copy_from_user(data, u64_to_user_ptr(uaddr), min(size, sizeof(*data))))
		return -EFAULT;
	if (data->version != size)
		return -EINVAL;

	/* An offset that is out of the structure counts as none */
	if (pthread_size >= sizeof(u64) && data->tsd_offset <= pthread_size - sizeof(u64))
		room = pthread_size - sizeof(u64) - data->tsd_offset;
	else
		data->tsd_offset = 0;
	if (data->dispatch_queue > room)
		data->dispatch_queue = 0;
	if (data->port_offset > room)
		data->port_offset = 0;
	return 0;
}

static int put_registration(struct registration *data, u64 uaddr, u64 size)
{
	data->version = sizeof(*data);
	data->main_priority = qos_priority(QOS_DEFAULT);
	data->stack_hint = 0;
	data->mutex_policy = 0;
	return copy_to_user(u64_to_user_ptr(uaddr), data, min(size, sizeof(*data))) ?
		-EINVAL : 0;
}

s64 darwin_bsdthread_register(struct darwin_call *call)
{
	struct registration data = { .dispatch_queue = call->args[5] };
	u64 udata = DARWIN_MACOS11 ? call->args[3] : 0;
	struct darwin_process *process;
	s64 ret = -EINVAL;

	if (udata) {
		ret = get_registration(&data, udata, call->args[4], call->args[2]);
		if (ret)
			return ret;
		ret = -EINVAL;
	}
	process = darwin_process_get();
	if (!process)
		return -ENOMEM;
	/* Libc registers again after a fork, where the child has a new state */
	scoped_guard(mutex, &process->lock) {
		if (!process->thread_start && call->args[0] &&
		    (u32)call->args[2] <= PTHREAD_SIZE_MAX) {
			process->workq_start = call->args[1];
			process->pthread_size = call->args[2];
			/* Before Mac OS X 10.6, there is no such argument */
			if (data.dispatch_queue < process->pthread_size)
				process->dispatch_queue = data.dispatch_queue;
			process->tsd_offset = data.tsd_offset;
			process->port_offset = data.port_offset;
			smp_store_release(&process->thread_start, call->args[0]);
			ret = 0;
		}
	}
	darwin_process_put(process);
	if (!ret && udata)
		ret = put_registration(&data, udata, call->args[4]);
	return ret ?: (DARWIN_MACOS11 ? FEATURES : 0);
}

/* The state of the current process once it has registered, or NULL */
static struct darwin_process *registered_process(void)
{
	struct darwin_process *process = smp_load_acquire(&current->signal->darwin);

	if (!process || !smp_load_acquire(&process->thread_start))
		return NULL;
	return process;
}

/* Returns the address of the guard page */
static unsigned long alloc_stack(size_t size, bool abi32)
{
	unsigned long base;
	int ret;

	base = vm_mmap(NULL, abi32 ? STACK_HINT32 : 0, size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, 0);
	if (IS_ERR_VALUE(base))
		return base;
	ret = darwin_mprotect(base, GUARD_SIZE, PROT_NONE);
	if (ret) {
		vm_munmap(base, size);
		return ret;
	}
	return base;
}

/*
 * A thread like the current one, which starts with the same registers except the
 * stack pointer. wake_up_new_task() remains to be called.
 */
static struct task_struct *new_thread(unsigned long sp)
{
	struct kernel_clone_args args = {
		.flags	= CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
			  CLONE_THREAD | CLONE_SYSVSEM,
		.stack	= sp,
	};

	return copy_process(NULL, 0, NUMA_NO_NODE, &args);
}

struct thread_start {
	struct callback_head		work;
	struct darwin_thread_regs	regs;
	u64				port;	/* where to write it, or 0 */
	bool				abi32;
	/* If it starts suspended, who creates it waits until it has a port */
	bool				suspended;
	int				error;
	refcount_t			refs;
	struct completion		ready;
};

static void put_start(struct thread_start *start)
{
	if (refcount_dec_and_test(&start->refs))
		kfree(start);
}

/* In the new thread, on its way to user space for the first time */
static void start_thread_work(struct callback_head *work)
{
	struct thread_start *start = container_of(work, struct thread_start, work);
	int error = -ESRCH;

	if (!(current->flags & PF_EXITING)) {
		/* Only the thread itself can ask for its port */
		start->regs.args[1] = darwin_mach_trap(MACH_THREAD_SELF, current_pt_regs());
		/* If this fails, so will the thread when it reads it */
		if (start->port)
			(void)put_user(start->regs.args[1], (u64 __user *)start->port);
		darwin_arch_start_thread(&start->regs, start->abi32);
		error = start->suspended ? darwin_mach_thread_suspend(start->regs.args[1]) : 0;
	}
	start->error = error;
	complete(&start->ready);
	put_start(start);
	/* Who creates it is told that it does not exist */
	if (error && !(current->flags & PF_EXITING))
		do_exit(0);
}

/*
 * The scheduling policy and priority that the flags can have are ignored: Linux
 * does not let a normal user raise them.
 */
s64 darwin_bsdthread_create(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();
	u64 stack = call->args[2], pthread = call->args[3];
	unsigned long base = 0, size = 0;
	u32 flags = call->args[4];
	struct thread_start *start;
	struct task_struct *task;
	bool suspended;
	int ret = 0;

	if (!process)
		return -EINVAL;
	suspended = DARWIN_MACOS11 && (flags & THREAD_SUSPENDED);
	if (DARWIN_MACOS11) {
		if ((flags & THREAD_QOS) && !(flags & THREAD_SETSCHED) &&
		    !priority_qos(flags & THREAD_QOS_MASK))
			return -EINVAL;
	}

	start = kzalloc_obj(*start, GFP_KERNEL_ACCOUNT);
	if (!start)
		return -ENOMEM;

	if (!(flags & THREAD_CUSTOM)) {
		/* The size of the stack, instead of its address */
		size = GUARD_SIZE + stack + process->pthread_size;
		if (stack > TASK_SIZE || !stack) {
			kfree(start);
			return -EINVAL;
		}
		base = alloc_stack(size, call->abi32);
		if (IS_ERR_VALUE(base)) {
			kfree(start);
			return -ENOMEM;
		}
		pthread = base + GUARD_SIZE + stack;
	}

	/* The thread would take this for a request that was not seen */
	if (suspended)
		flags &= ~THREAD_SUSPENDED;
	start->abi32 = call->abi32;
	start->suspended = suspended;
	refcount_set(&start->refs, 2);
	init_completion(&start->ready);
	start->regs = (struct darwin_thread_regs) {
		.ip	= process->thread_start,
		.sp	= flags & THREAD_CUSTOM ? stack : pthread,
		.args	= { pthread, 0, call->args[0], call->args[1], stack, flags },
	};
	if (process->tsd_offset) {
		start->regs.data = pthread + process->tsd_offset;
		start->regs.args[5] |= THREAD_DATA_SET;
		if (process->port_offset)
			start->port = start->regs.data + process->port_offset;
	}
	init_task_work(&start->work, start_thread_work);

	task = new_thread(start->regs.sp);
	if (IS_ERR(task)) {
		kfree(start);
		if (size)
			vm_munmap(base, size);
		return PTR_ERR(task);
	}
	/* Cannot fail: the task has not run yet */
	if (WARN_ON_ONCE(task_work_add(task, &start->work, TWA_RESUME)))
		put_start(start);
	wake_up_new_task(task);
	if (suspended) {
		/* The port is what the caller resumes the thread with */
		ret = wait_for_completion_killable(&start->ready) ?: start->error;
		if (ret && size)
			vm_munmap(base, size);
	}
	put_start(start);
	return ret ?: pthread;
}

static void workq_thread_exit(bool abi32);

s64 darwin_bsdthread_terminate(struct darwin_call *call)
{
	int ret;

	if (DARWIN_MACOS11 && thread_group_leader(current) &&
	    call->args[0] && call->args[1]) {
		/* The first stack has things that others can look at, at its top */
		darwin_mprotect(call->args[0], PAGE_ALIGN_DOWN(call->args[1] - 1), PROT_NONE);
	} else if (call->args[0] && call->args[1]) {
		/* The stack of the thread itself, which it does not need any more */
		ret = vm_munmap(call->args[0], call->args[1]);
		if (ret)
			return ret;
	}
	workq_thread_exit(call->abi32);
	darwin_mach_thread_exit(call->args[2], call->args[3]);
	do_exit(0);
}

/*
 * Work queues
 *
 * A thread is active while it runs an item, idle while it waits for one. Items
 * wait when there are as many active threads as processors, unless they are
 * overcommitted. As active threads can sleep, workq_check() looks at them now and
 * then, and lets another one run if so. It cannot create threads, which only the
 * process itself can do: for this, an idle one is kept as long as items wait.
 */

struct workq_thread {
	struct hlist_node	hash;		/* in workq->threads */
	struct list_head	idle;		/* in workq->idle, unless active */
	struct task_struct	*task;
	unsigned long		base;		/* guard page */
	u64			item;
	struct darwin_thread_request *request;	/* if a queue of events needs it */
	u32			port;
	bool			active;
	bool			overcommit;	/* item not counted in nr_active */
	bool			arrived;	/* it has asked for its first item */
	bool			reused;		/* it has already run an item */
	bool			restarted;	/* a return whose changes have been made */
	unsigned long		switches;	/* at the last workq_check() */
	u64			runtime;
};

/* A request for a thread is an item that only has a priority: the first is the highest */
static_assert(WORKQ_QUEUES == NR_QOS - 1);

static unsigned int qos_queue(enum qos qos)
{
	return QOS_USER_INTERACTIVE - qos;
}

static u64 request_item(unsigned int queue)
{
	return UPCALL_NEW_INTERFACE | UPCALL_QOS | (QOS_USER_INTERACTIVE - queue);
}

static void workq_check(struct work_struct *work);

static void workq_init(struct darwin_workq *wq)
{
	spin_lock_init(&wq->lock);
	INIT_LIST_HEAD(&wq->idle);
	INIT_LIST_HEAD(&wq->events);
	INIT_LIST_HEAD(&wq->overcommit_events);
	hash_init(wq->threads);
	INIT_DELAYED_WORK(&wq->check, workq_check);
	for (int i = 0; i < WORKQ_QUEUES; i++)
		wq->concurrency[i] = min(num_online_cpus(), DARWIN_WORKQ_MAX_ACTIVE);
}

static void workq_release(struct darwin_workq *wq)
{
	struct hlist_node *next;
	struct workq_thread *t;
	int bucket;

	/* No other thread is left to start it again */
	cancel_delayed_work_sync(&wq->check);
	hash_for_each_safe(wq->threads, bucket, next, t, hash) {
		hash_del(&t->hash);
		put_task_struct(t->task);
		kfree(t);
	}
}

static struct workq_thread *workq_current(struct darwin_workq *wq)
{
	struct workq_thread *t;

	lockdep_assert_held(&wq->lock);
	hash_for_each_possible(wq->threads, t, hash, (unsigned long)current) {
		if (t->task == current)
			return t;
	}
	return NULL;
}

/* How many threads should run, given the priorities of the items that wait */
static unsigned int workq_limit(struct darwin_workq *wq)
{
	unsigned int limit = 0;

	for (int i = 0; i < WORKQ_QUEUES; i++) {
		if (wq->items[i].count)
			limit = max(limit, wq->concurrency[i]);
	}
	if (!list_empty(&wq->events)) {
		struct darwin_thread_request *request =
			list_first_entry(&wq->events, struct darwin_thread_request, link);

		limit = max(limit, wq->concurrency[request->queue]);
	}
	return limit;
}

/* How many more items can run now */
static unsigned int workq_room(struct darwin_workq *wq)
{
	unsigned int limit = workq_limit(wq);

	return limit > wq->nr_active ? limit - wq->nr_active : 0;
}

/* Whether something can run now, if it had a thread */
static bool workq_can_run(struct darwin_workq *wq)
{
	return wq->nr_overcommit || (wq->nr_items && workq_room(wq));
}

static void workq_bind(struct workq_thread *t, struct darwin_thread_request *request)
{
	list_del_init(&request->link);
	request->thread = t;
	t->request = request;
	t->item = request_item(request->queue) | request->upcall;
	if (request->overcommit && !(request->upcall & DARWIN_UPCALL_MANAGER))
		t->item |= UPCALL_OVERCOMMIT;
	t->active = true;
	t->overcommit = request->overcommit;
}

/* Give the next item to a thread that is not active */
static void workq_take(struct darwin_workq *wq, struct workq_thread *t)
{
	struct darwin_thread_request *request;

	request = list_first_entry_or_null(&wq->overcommit_events, struct darwin_thread_request, link);
	if (request) {
		wq->nr_overcommit--;
		workq_bind(t, request);
		return;
	}
	request = list_first_entry_or_null(&wq->events, struct darwin_thread_request, link);

	for (int i = 0; i < WORKQ_QUEUES; i++) {
		struct darwin_workq_items *items = &wq->items[i];

		if (request && request->queue <= i) {
			wq->nr_items--;
			wq->nr_active++;
			workq_bind(t, request);
			return;
		}
		if (!items->count)
			continue;
		if (wq->requests) {
			t->item = request_item(i);
			/* The other ones come first */
			if (items->cooperative == items->count) {
				t->item |= UPCALL_COOPERATIVE;
				items->cooperative--;
			}
		} else {
			t->item = items->item[items->first];
			items->first = (items->first + 1) % WORKQ_MAX_ITEMS;
		}
		items->count--;
		wq->nr_items--;
		wq->nr_active++;
		t->active = true;
		t->overcommit = false;
		return;
	}
}

static struct workq_thread *workq_pop_idle(struct darwin_workq *wq)
{
	struct workq_thread *t;

	t = list_first_entry_or_null(&wq->idle, struct workq_thread, idle);
	if (t) {
		list_del_init(&t->idle);
		wq->nr_idle--;
	}
	return t;
}

/* Give what can run to idle threads. They have to do the rest themselves. */
static void workq_wake_idle(struct darwin_workq *wq)
{
	struct workq_thread *t;

	while (workq_can_run(wq)) {
		t = workq_pop_idle(wq);
		if (!t)
			break;
		workq_take(wq, t);
		wake_up_process(t->task);
	}
}

static void workq_stop_active(struct darwin_workq *wq, struct workq_thread *t)
{
	if (t->active && !t->overcommit)
		wq->nr_active--;
	t->active = false;
}

/*
 * Whether a thread needs the processor. One that sleeps for a moment again and
 * again may well be awake each time that workq_check() looks: it does not, unless
 * it has used a good part of the time in between.
 */
static bool workq_is_running(struct workq_thread *t)
{
	unsigned long switches = READ_ONCE(t->task->nvcsw);
	u64 runtime = READ_ONCE(t->task->se.sum_exec_runtime);
	bool slept = switches != t->switches &&
		     runtime - t->runtime < WORKQ_CHECK_MS * NSEC_PER_MSEC / 2;

	t->switches = switches;
	t->runtime = runtime;
	return task_is_running(t->task) && !slept;
}

static void workq_check(struct work_struct *work)
{
	struct darwin_workq *wq = container_of(work, struct darwin_workq, check.work);
	unsigned int running = 0;
	struct workq_thread *t;
	int bucket;

	guard(spinlock_irq)(&wq->lock);
	if (!wq->nr_items)
		return;

	hash_for_each(wq->threads, bucket, t, hash) {
		if (t->active && !t->overcommit && workq_is_running(t))
			running++;
	}
	if (running < workq_limit(wq) && wq->nr_active < DARWIN_WORKQ_MAX_ACTIVE) {
		t = workq_pop_idle(wq);
		if (t) {
			workq_take(wq, t);
			wake_up_process(t->task);
		}
	}
	if (wq->nr_items)
		schedule_delayed_work(&wq->check, msecs_to_jiffies(WORKQ_CHECK_MS));
}

/*
 * Create a thread, which nr_threads already counts. It is idle, or active if it
 * comes with an overcommitted item.
 */
static int workq_create(struct darwin_process *process, bool abi32, const u64 *item)
{
	size_t size = GUARD_SIZE + WORKQ_STACK_SIZE + process->pthread_size;
	struct darwin_workq *wq = &process->workq;
	struct workq_thread *t;
	int ret = -ENOMEM;

	t = kzalloc_obj(*t, GFP_KERNEL_ACCOUNT);
	if (!t)
		goto err_count;
	INIT_LIST_HEAD(&t->idle);
	if (item) {
		t->item = *item;
		t->active = true;
		t->overcommit = true;
	}

	t->base = alloc_stack(size, abi32);
	if (IS_ERR_VALUE(t->base))
		goto err_free;

	t->task = new_thread(t->base + GUARD_SIZE + WORKQ_STACK_SIZE);
	if (IS_ERR(t->task)) {
		ret = PTR_ERR(t->task);
		vm_munmap(t->base, size);
		goto err_free;
	}
	get_task_struct(t->task);
	/* It asks for an item with a system call, as this one can be restarted */
	darwin_arch_start_workq(t->task, abi32);

	scoped_guard(spinlock_irq, &wq->lock)
		hash_add(wq->threads, &t->hash, (unsigned long)t->task);
	wake_up_new_task(t->task);
	return 0;

err_free:
	kfree(t);
err_count:
	scoped_guard(spinlock_irq, &wq->lock) {
		wq->nr_threads--;
		if (!item)
			wq->nr_starting--;
	}
	return ret;
}

/*
 * Get the items that wait running, as far as possible. An event can come when no
 * thread of the process is there to create one, so one is kept for the next.
 */
static int workq_run(struct darwin_process *process, bool abi32)
{
	struct darwin_workq *wq = &process->workq;
	int ret;

	for (;;) {
		scoped_guard(spinlock_irq, &wq->lock) {
			unsigned int want;

			workq_wake_idle(wq);
			want = wq->nr_overcommit + wq->has_events;
			if (wq->nr_items) {
				schedule_delayed_work(&wq->check,
						      msecs_to_jiffies(WORKQ_CHECK_MS));
				/* If not all of them can run, one more, for workq_check() */
				want += min(wq->nr_items, workq_room(wq) + 1);
			}
			if (!want)
				return 0;
			if (wq->nr_idle + wq->nr_starting >= want ||
			    wq->nr_threads >= DARWIN_WORKQ_MAX_THREADS)
				return 0;
			wq->nr_threads++;
			wq->nr_starting++;
		}
		ret = workq_create(process, abi32, NULL);
		if (ret)
			return ret;
	}
}

/* Run an item at once. Returns 1 if there are too many threads: it has to wait. */
static int workq_overcommit(struct darwin_process *process, bool abi32, u64 item)
{
	struct darwin_workq *wq = &process->workq;
	struct workq_thread *t;

	scoped_guard(spinlock_irq, &wq->lock) {
		t = workq_pop_idle(wq);
		if (t) {
			t->item = item;
			t->active = true;
			t->overcommit = true;
			wake_up_process(t->task);
		} else if (wq->nr_threads < DARWIN_WORKQ_MAX_THREADS) {
			wq->nr_threads++;
		} else {
			return 1;
		}
	}
	if (!t)
		return workq_create(process, abi32, &item);
	/* This may have been the spare one */
	workq_run(process, abi32);
	return 0;
}

static int workq_add(struct darwin_process *process, bool abi32, u64 item,
		     unsigned int priority, bool overcommit)
{
	struct darwin_workq *wq = &process->workq;
	struct darwin_workq_items *items;
	int ret;

	if (overcommit) {
		ret = workq_overcommit(process, abi32, item);
		if (ret <= 0)
			return ret;
	}

	scoped_guard(spinlock_irq, &wq->lock) {
		items = &wq->items[priority];
		if (items->count == WORKQ_MAX_ITEMS)
			return -ENOMEM;
		items->item[(items->first + items->count) % WORKQ_MAX_ITEMS] = item;
		items->count++;
		wq->nr_items++;
	}
	ret = workq_run(process, abi32);
	if (!ret)
		return 0;

	/*
	 * Without a new thread, the item runs when one is done with its own, if
	 * there are any. Otherwise take it back, unless a later call has added
	 * another one and now has to deal with this.
	 */
	guard(spinlock_irq)(&wq->lock);
	if (wq->nr_threads && ret != -ERESTARTNOINTR)
		return 0;
	if (!items->count ||
	    items->item[(items->first + items->count - 1) % WORKQ_MAX_ITEMS] != item)
		return 0;
	items->count--;
	wq->nr_items--;
	return ret;
}

/*
 * Since OS X 10.10. A request that cannot have a thread now is not an error: it
 * waits for one that is done, or for the next call.
 *
 * Since macOS 12, the ones for the tasks of Swift are cooperative: there are as many
 * threads as processors for them, and each has to know that it is one, to look for
 * work in the right place.
 */
static int workq_request(struct darwin_process *process, u32 count, u32 priority,
			 bool cooperative)
{
	struct darwin_workq *wq = &process->workq;
	enum qos qos = priority_qos(priority);
	unsigned int queue;
	int ret;

	if (!count || count > U16_MAX || !qos)
		return -EINVAL;
	if (cooperative && count > 1)
		return -EOPNOTSUPP;
	if (cooperative && (priority & PRIORITY_OVERCOMMIT))
		return -EINVAL;
	queue = qos_queue(qos);
	WRITE_ONCE(wq->requests, true);

	while (count && (priority & PRIORITY_OVERCOMMIT)) {
		ret = workq_overcommit(process, false, request_item(queue) | UPCALL_OVERCOMMIT);
		if (ret)
			break;
		count--;
	}
	if (!count)
		return 0;
	scoped_guard(spinlock_irq, &wq->lock) {
		wq->items[queue].count += count;
		if (cooperative)
			wq->items[queue].cooperative += count;
		wq->nr_items += count;
	}
	ret = workq_run(process, false);
	if (ret != -ERESTARTNOINTR)
		return 0;

	/* A signal comes first. If no thread remains to see the request, do it again. */
	guard(spinlock_irq)(&wq->lock);
	if (wq->nr_threads || wq->items[queue].count < count)
		return 0;
	wq->items[queue].count -= count;
	if (cooperative)
		wq->items[queue].cooperative -= count;
	wq->nr_items -= count;
	return ret;
}

/*
 * Requests of queues of events
 */

/* The current process has events for its pool from now on */
int darwin_workq_use_events(struct darwin_process *process)
{
	struct darwin_workq *wq = &process->workq;
	int ret;

	if (!process->workq_start)
		return -EINVAL;
	WRITE_ONCE(wq->open, true);
	WRITE_ONCE(wq->requests, true);
	WRITE_ONCE(wq->has_events, true);
	/* A signal comes first, and there may be no thread later */
	ret = workq_run(process, false);
	return ret == -ERESTARTNOINTR || !READ_ONCE(wq->nr_threads) ? ret : 0;
}

static void workq_unlist(struct darwin_workq *wq, struct darwin_thread_request *request)
{
	list_del_init(&request->link);
	if (request->overcommit)
		wq->nr_overcommit--;
	else
		wq->nr_items--;
}

/*
 * A queue needs a thread, unless it already has one. It can ask again, with other
 * values, as long as it waits. Can be called from any context.
 */
void darwin_workq_request(struct darwin_process *process, struct darwin_thread_request *request,
			  unsigned int queue, bool overcommit)
{
	struct darwin_workq *wq = &process->workq;
	struct darwin_thread_request *next;
	struct list_head *head;

	guard(spinlock_irqsave)(&wq->lock);
	if (request->thread)
		return;
	if (!list_empty(&request->link)) {
		if (request->queue == queue && request->overcommit == overcommit)
			return;
		workq_unlist(wq, request);
	}
	request->queue = queue;
	request->overcommit = overcommit;

	head = overcommit ? &wq->overcommit_events : &wq->events;
	list_for_each_entry(next, head, link) {
		if (next->queue > queue)
			break;
	}
	list_add_tail(&request->link, &next->link);
	if (overcommit)
		wq->nr_overcommit++;
	else
		wq->nr_items++;

	workq_wake_idle(wq);
	if (wq->nr_items)
		schedule_delayed_work(&wq->check, msecs_to_jiffies(WORKQ_CHECK_MS));
}

/* The queue no longer waits for a thread. This does not matter to one it has. */
void darwin_workq_withdraw(struct darwin_process *process, struct darwin_thread_request *request)
{
	guard(spinlock_irqsave)(&process->workq.lock);
	if (!list_empty(&request->link))
		workq_unlist(&process->workq, request);
}

/* The thread that the queue has no longer is for it */
void darwin_workq_unbind(struct darwin_process *process, struct darwin_thread_request *request)
{
	guard(spinlock_irqsave)(&process->workq.lock);
	request->thread->request = NULL;
	request->thread = NULL;
}

bool darwin_workq_serves(struct darwin_process *process, struct darwin_thread_request *request,
			 struct pid *thread)
{
	guard(spinlock_irqsave)(&process->workq.lock);
	return request->thread && task_pid(request->thread->task) == thread;
}

/* The request that the current thread is for, or NULL */
struct darwin_thread_request *darwin_workq_bound(struct darwin_process *process)
{
	struct workq_thread *t;

	guard(spinlock_irq)(&process->workq.lock);
	t = workq_current(&process->workq);
	return t ? t->request : NULL;
}

/* Whether more threads run than there should be, for one that could stop */
static int workq_should_narrow(struct darwin_workq *wq, u32 priority)
{
	enum qos qos = priority_qos(priority);
	struct workq_thread *t;

	guard(spinlock_irq)(&wq->lock);
	t = workq_current(wq);
	if (!t || t->overcommit || !qos)
		return -EINVAL;
	return wq->nr_active > wq->concurrency[qos_queue(qos)];
}

/* struct workq_dispatch_config: where dispatch queues have things for debuggers */
static int workq_setup_dispatch(u64 uaddr, u32 size)
{
	struct { u32 version, flags; } config = {};

	if (copy_from_user(&config, u64_to_user_ptr(uaddr), min(size, sizeof(config))))
		return -EFAULT;
	return config.flags || !config.version ? -EOPNOTSUPP : 0;
}

/* Only signals about what the thread itself does */
static void workq_block_signals(void)
{
	sigset_t set;

	sigfillset(&set);
	sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP) | sigmask(SIGILL) |
			    sigmask(SIGTRAP) | sigmask(SIGABRT) | sigmask(SIGFPE) |
			    sigmask(SIGBUS) | sigmask(SIGSEGV) | sigmask(SIGSYS) |
			    sigmask(SIGPIPE) | sigmask(SIGPROF));
	set_current_blocked(&set);
}

static unsigned long workq_stack_top(struct workq_thread *t)
{
	return t->base + GUARD_SIZE + WORKQ_STACK_SIZE;
}

/* Where a thread finds its events: at the top of its stack */
static unsigned long workq_event_list(struct workq_thread *t)
{
	return workq_stack_top(t) - DARWIN_KEVENT_LIST * sizeof(struct darwin_kevent_qos);
}

/* Go to the function of Libc, with an item. @count is a number of events, or UPCALL_EXIT. */
static void workq_upcall(struct darwin_call *call, struct darwin_process *process,
			 struct workq_thread *t, int count)
{
	bool requests = process->workq.requests, reused = t->reused;
	struct darwin_thread_regs regs = {};

	t->reused = true;
	if (!reused)
		t->port = darwin_mach_trap(MACH_THREAD_SELF, current_pt_regs());

	regs.ip = process->workq_start;
	regs.sp = workq_stack_top(t);
	regs.args[0] = regs.sp;
	regs.args[1] = t->port;
	regs.args[2] = t->base + GUARD_SIZE;
	regs.args[3] = requests ? 0 : t->item;
	regs.args[4] = requests ? t->item | (reused ? UPCALL_REUSE : 0) : reused;
	regs.args[5] = count;
	if (requests && !reused && process->tsd_offset) {
		regs.data = regs.args[0] + process->tsd_offset;
		regs.args[4] |= UPCALL_DATA_SET;
	}
	if (t->request) {
		regs.args[3] = workq_event_list(t);
		/* The identifier of a workloop comes just before the events */
		regs.sp = round_down(regs.args[3] - sizeof(u64), 16);
	}
	darwin_arch_start_thread(&regs, call->abi32);
	call->keep_regs = true;
}

/*
 * The current thread of the pool waits for an item. Returns 1 with one, 2 if
 * Libc has to end the thread, and 0 if it has never heard of it.
 */
static int workq_wait(struct darwin_workq *wq, struct workq_thread *t)
{
	ktime_t timeout = WORKQ_IDLE_NS;

	scoped_guard(spinlock_irq, &wq->lock) {
		if (t->arrived) {
			workq_stop_active(wq, t);
		} else {
			t->arrived = true;
			if (!t->active)
				wq->nr_starting--;
		}
		if (!t->active && workq_can_run(wq))
			workq_take(wq, t);
		if (!t->active) {
			list_add(&t->idle, &wq->idle);
			wq->nr_idle++;
		}
	}

	for (;;) {
		bool expired = false;

		set_current_state(TASK_INTERRUPTIBLE | TASK_FREEZABLE);
		if (!READ_ONCE(t->active) && !signal_pending(current))
			expired = !schedule_hrtimeout(&timeout, HRTIMER_MODE_REL);
		__set_current_state(TASK_RUNNING);

		guard(spinlock_irq)(&wq->lock);
		if (t->active)
			return 1;
		if (signal_pending(current)) {
			list_del_init(&t->idle);
			wq->nr_idle--;
			return -ERESTARTNOINTR;
		}
		if (expired) {
			timeout = WORKQ_IDLE_NS;
			/* workq_check() may need it, or an event */
			if ((wq->nr_items || wq->has_events) && wq->nr_idle == 1)
				continue;
			list_del_init(&t->idle);
			wq->nr_idle--;
			if (!wq->requests || !t->reused)
				return 0;
			/* Libc no longer expects to return from the call */
			t->item = request_item(qos_queue(QOS_DEFAULT));
			return 2;
		}
	}
}

/*
 * The current thread of the pool wants an item. Returns to the function of Libc
 * with one, or to the caller with 0 if there is none for a while: Libc ends the
 * thread then.
 */
static s64 workq_next(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();
	struct darwin_workq *wq;
	struct workq_thread *t;
	int ret;

	if (!process)
		return -EINVAL;
	wq = &process->workq;
	scoped_guard(spinlock_irq, &wq->lock)
		t = workq_current(wq);
	if (!t)
		return -EINVAL;
	workq_block_signals();

	do {
		ret = workq_wait(wq, t);
		if (ret <= 0)
			return ret;
		if (ret == 2) {
			workq_upcall(call, process, t, UPCALL_EXIT);
			return 0;
		}
		if (READ_ONCE(wq->nr_items) || READ_ONCE(wq->has_events))
			workq_run(process, call->abi32);
		if (!DARWIN_MACOS11 || !t->request)
			break;
		/* Some other thread may have dealt with the events in between */
		ret = darwin_kqueue_deliver(process, t->request, 0, 0, workq_event_list(t));
		if (ret < 0)
			return ret;
	} while (!ret);

	workq_upcall(call, process, t, t->request ? ret : 0);
	return 0;
}

/*
 * The current thread of the pool is done with what it had. If it is for a queue
 * of events, it gives changes for it, and goes on with the next events.
 */
static s64 workq_return(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();
	u64 changes = call->args[1];
	int nr_changes = call->args[2], ret;
	struct darwin_workq *wq;
	struct workq_thread *t;

	if (!process)
		return -EINVAL;
	wq = &process->workq;
	scoped_guard(spinlock_irq, &wq->lock)
		t = workq_current(wq);
	if (!t)
		return -EINVAL;
	if (t->restarted)
		nr_changes = 0;
	t->restarted = false;
	if (changes && nr_changes && !t->request)
		return -EINVAL;
	if (t->request) {
		ret = darwin_kqueue_deliver(process, t->request, changes, changes ? nr_changes : 0,
					    workq_event_list(t));
		if (ret < 0)
			return ret;
		if (ret) {
			workq_block_signals();
			workq_upcall(call, process, t, ret);
			return 0;
		}
	}
	ret = workq_next(call);
	t->restarted = ret == -ERESTARTNOINTR;
	return ret;
}

/* The current thread exits, and leaves the pool if it belongs to one */
static void workq_thread_exit(bool abi32)
{
	struct darwin_process *process = current->signal->darwin;
	struct darwin_workq *wq;
	struct workq_thread *t;

	if (!process)
		return;
	wq = &process->workq;
	scoped_guard(spinlock_irq, &wq->lock) {
		t = workq_current(wq);
		if (!t)
			return;
		/* Ended by another thread before it asked for an item */
		if (!t->arrived && !t->active)
			wq->nr_starting--;
	}
	if (DARWIN_MACOS11 && t->request)
		darwin_kqueue_unbind(process, t->request);
	scoped_guard(spinlock_irq, &wq->lock) {
		workq_stop_active(wq, t);
		hash_del(&t->hash);
		wq->nr_threads--;
	}
	put_task_struct(t->task);
	kfree(t);
	/* It may have been the last one able to take the items that wait */
	workq_run(process, abi32);
}

/* First system call of a thread of the pool, from the common page */
s64 darwin_workq_start(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();
	unsigned long base = 0;
	s64 ret;

	if (!process)
		return -EINVAL;
	ret = workq_next(call);
	if (ret || call->keep_regs)
		return ret;

	/* There was nothing to do: Libc has never heard of this thread */
	scoped_guard(spinlock_irq, &process->workq.lock)
		base = workq_current(&process->workq)->base;
	workq_thread_exit(call->abi32);
	vm_munmap(base, GUARD_SIZE + WORKQ_STACK_SIZE + process->pthread_size);
	do_exit(0);
}

s64 darwin_workq_open(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();

	if (!process || !process->workq_start)
		return -EINVAL;
	/* The threads start in the common page */
	if (!IS_ENABLED(CONFIG_64BIT))
		return -EOPNOTSUPP;
	WRITE_ONCE(process->workq.open, true);
	return 0;
}

s64 darwin_workq_kernreturn(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();
	u32 priority = call->args[3], count = call->args[2];
	struct darwin_workq *wq;

	/* These two come before workq_open() */
	if (DARWIN_MACOS11 && process) {
		if ((int)call->args[0] == WORKQ_SETUP_DISPATCH)
			return workq_setup_dispatch(call->args[1], count);
		if ((int)call->args[0] == WORKQ_NEW_INTERFACE)
			return 0;
	}
	if (!process || !READ_ONCE(process->workq.open))
		return -EINVAL;
	wq = &process->workq;

	switch ((int)call->args[0]) {
	case WORKQ_ADD:
		/*
		 * Mac OS X 10.5 has the priority as third argument, and there
		 * is no fourth one. Since 10.6 the third one is an affinity
		 * that Libc leaves at 0.
		 */
		if (call->abi32 && (count || (priority & ~WORKQ_OVERCOMMIT) >= WORKQ_PRIORITIES))
			priority = count;
		if ((priority & ~WORKQ_OVERCOMMIT) >= WORKQ_PRIORITIES)
			return -EINVAL;
		return workq_add(process, call->abi32, call->args[1],
				 priority & ~WORKQ_OVERCOMMIT,
				 priority & WORKQ_OVERCOMMIT);
	case WORKQ_RETURN:
		return DARWIN_MACOS11 ? workq_return(call) : workq_next(call);
	case WORKQ_SETCONC:
		if (priority > WORKQ_ALL_PRIORITIES)
			return -EINVAL;
		count = clamp(count, 1U, min(num_online_cpus(), DARWIN_WORKQ_MAX_ACTIVE));
		scoped_guard(spinlock_irq, &wq->lock) {
			for (int i = 0; i < WORKQ_PRIORITIES; i++) {
				if (i == priority || priority == WORKQ_ALL_PRIORITIES)
					wq->concurrency[i] = count;
			}
		}
		return 0;
	}
	if (!DARWIN_MACOS11)
		return -EINVAL;

	switch ((int)call->args[0]) {
	case WORKQ_KEVENT_RETURN:
	case WORKQ_WORKLOOP_RETURN:
		return workq_return(call);
	case WORKQ_REQUEST_THREADS:
		return workq_request(process, count, priority, false);
	case WORKQ_REQUEST_COOPERATIVE:
		return workq_request(process, count, priority, true);
	case WORKQ_MANAGER_PRIORITY:
		return (count & PRIORITY_SCHED) || priority_qos(count) ? 0 : -EINVAL;
	case WORKQ_SHOULD_NARROW:
		return workq_should_narrow(wq, count);
	}
	return -EINVAL;
}

/* The thread of the current process that a port is for, with a reference, or NULL */
struct pid *darwin_own_thread_pid(u32 port)
{
	struct pid *pid = darwin_mach_thread_pid(port);

	if (!pid)
		return NULL;
	scoped_guard(rcu) {
		struct task_struct *task = pid_task(pid, PIDTYPE_PID);

		if (task && same_thread_group(task, current))
			return pid;
	}
	put_pid(pid);
	return NULL;
}

static bool is_thread_port(u32 port)
{
	struct pid *pid = darwin_own_thread_pid(port);

	put_pid(pid);
	return pid;
}

static bool is_workq_thread(void)
{
	struct darwin_process *process = registered_process();

	if (!process)
		return false;
	guard(spinlock_irq)(&process->workq.lock);
	return workq_current(&process->workq);
}

/* The current thread of the pool leaves the ones that are counted, or joins them */
static void workq_set_overcommit(bool overcommit)
{
	struct darwin_process *process = registered_process();
	struct darwin_workq *wq = &process->workq;
	struct workq_thread *t;

	scoped_guard(spinlock_irq, &wq->lock) {
		t = workq_current(wq);
		if (!t->active || t->overcommit == overcommit)
			return;
		t->overcommit = overcommit;
		wq->nr_active += overcommit ? -1 : 1;
	}
	if (overcommit)
		workq_run(process, false);
}

/* The current thread of the pool has its events, and lets another one have the next */
static int thread_unbind(void)
{
	struct darwin_process *process = registered_process();
	struct darwin_thread_request *request = darwin_workq_bound(process);

	if (!DARWIN_MACOS11 || !request)
		return -EALREADY;
	if (request->upcall & (DARWIN_UPCALL_MANAGER | DARWIN_UPCALL_WORKLOOP))
		return -EINVAL;
	darwin_kqueue_unbind(process, request);
	return 0;
}

/*
 * What a thread says about itself. Nothing comes from the quality of service: a
 * normal user could lower the priority of a thread, but not raise it again.
 * Vouchers tell on whose behalf it works, which only matters to that.
 */
static int thread_set_self(u32 priority, u32 flags)
{
	bool workq = is_workq_thread();
	int ret = 0;

	if (flags & SELF_KEVENT_UNBIND)
		ret = workq ? thread_unbind() : -EINVAL;
	if ((flags & SELF_QOS) && !priority_qos(priority))
		return -EINVAL;
	if ((flags & SELF_QOS) && workq)
		workq_set_overcommit(priority & PRIORITY_OVERCOMMIT);
	if ((flags & (SELF_FIXED_PRIORITY | SELF_TIMESHARE)) && workq)
		return -EOPNOTSUPP;
	return ret;
}

/* The overrides lend a priority to a thread that others wait for */
s64 darwin_bsdthread_ctl(struct darwin_call *call)
{
	u64 arg1 = call->args[1], arg2 = call->args[2], arg3 = call->args[3];

	switch (call->args[0]) {
	case CTL_OVERRIDE_START:
	case CTL_OVERRIDE_DISPATCH:
		if (!priority_qos(arg2))
			return -EINVAL;
		return is_thread_port(arg1) ? 0 : -ESRCH;
	case CTL_OVERRIDE_END:
		if (arg3)
			return -EINVAL;
		return is_thread_port(arg1) ? 0 : -ESRCH;
	case CTL_OVERRIDE_RESET:
		return is_workq_thread() ? 0 : -EPERM;
	case CTL_SET_SELF:
		return thread_set_self(arg1, arg3);
	case CTL_MAX_PARALLELISM:
		if (arg3 || (arg2 & ~(PARALLELISM_LOGICAL | PARALLELISM_REALTIME |
				      PARALLELISM_CLUSTER)))
			return -EINVAL;
		if (arg2 & PARALLELISM_CLUSTER)
			return -EOPNOTSUPP;
		/* A quality of service here, not a priority */
		if (arg2 & PARALLELISM_REALTIME ? arg1 : !arg1 || arg1 >= NR_QOS)
			return -EINVAL;
		return num_online_cpus();
	case CTL_ALLOW_KILL:
		return arg2 || arg3 ? -EINVAL : 0;
	case CTL_ASYNC_OVERRIDE_ADD:
	case CTL_ASYNC_OVERRIDE_RESET:
	case CTL_APPLY_ATTR:
	case CTL_ALLOW_SIGNALS:
		return -EOPNOTSUPP;
	}
	return -EINVAL;
}

static void terminate_work(struct callback_head *work)
{
	if (current->flags & PF_EXITING) {
		kfree(work);
		return;
	}
	/* What comes after would be lost */
	if (work->next && !task_work_add(current, work, TWA_RESUME))
		return;
	kfree(work);
	workq_thread_exit(!darwin_task_is_64bit(current));
	do_exit(0);
}

int darwin_thread_terminate(struct pid *thread)
{
	struct callback_head *work = kmalloc_obj(*work);
	struct task_struct *task;

	if (!work)
		return -ENOMEM;
	init_task_work(work, terminate_work);
	task = get_pid_task(thread, PIDTYPE_PID);
	/* It has to stop waiting, and cannot be interrupted if it is ending */
	if (!task || !same_thread_group(task, current) ||
	    task_work_add(task, work, TWA_SIGNAL))
		kfree(work);
	if (task)
		put_task_struct(task);
	return 0;
}
EXPORT_SYMBOL_GPL(darwin_thread_terminate);

/* Used by the thread, until it has gone through it, and by who made it */
struct darwin_stop {
	struct callback_head	work;
	refcount_t		refs;
	bool			over;
	wait_queue_head_t	wait;
	struct task_struct	*task;
};

static void put_stop(struct darwin_stop *stop)
{
	if (!refcount_dec_and_test(&stop->refs))
		return;
	put_task_struct(stop->task);
	kfree(stop);
}

/* Signals have to wait too, other than those that end the process */
static void stop_work(struct callback_head *work)
{
	struct darwin_stop *stop = container_of(work, struct darwin_stop, work);

	if (!(current->flags & PF_EXITING))
		wait_event_state(stop->wait, READ_ONCE(stop->over),
				 (TASK_KILLABLE | TASK_NOLOAD | TASK_FREEZABLE));
	put_stop(stop);
}

struct darwin_stop *darwin_thread_stop(struct pid *thread)
{
	struct darwin_stop *stop = kzalloc_obj(*stop, GFP_KERNEL_ACCOUNT);

	if (!stop)
		return ERR_PTR(-ENOMEM);
	init_task_work(&stop->work, stop_work);
	refcount_set(&stop->refs, 2);
	init_waitqueue_head(&stop->wait);
	stop->task = get_pid_task(thread, PIDTYPE_PID);
	if (stop->task && same_thread_group(stop->task, current) &&
	    !task_work_add(stop->task, &stop->work, TWA_RESUME))
		return stop;
	if (stop->task)
		put_task_struct(stop->task);
	kfree(stop);
	return NULL;
}
EXPORT_SYMBOL_GPL(darwin_thread_stop);

void darwin_thread_continue(struct darwin_stop *stop)
{
	/* A thread that sleeps for long would collect them */
	if (task_work_cancel(stop->task, &stop->work)) {
		put_stop(stop);
	} else {
		WRITE_ONCE(stop->over, true);
		wake_up(&stop->wait);
	}
	put_stop(stop);
}
EXPORT_SYMBOL_GPL(darwin_thread_continue);

/*
 * The thread looks for work each time that it is about to leave the kernel. So
 * once it is seen to be there after the work was added, it can't leave. It is
 * seen when it does not run, which does not take long: it was interrupted.
 */
void darwin_thread_wait_stop(struct pid *thread)
{
	struct task_struct *task = get_pid_task(thread, PIDTYPE_PID);

	if (!task)
		return;
	/*
	 * This sleeps in between, as the thread may be waiting here for the
	 * current one.
	 */
	/* What is saved when it stops running has to be seen too */
	while ((task_is_running(task) || smp_load_acquire(&task->on_cpu)) &&
	       !fatal_signal_pending(current))
		usleep_range(20, 50);
	put_task_struct(task);
}
EXPORT_SYMBOL_GPL(darwin_thread_wait_stop);

void darwin_thread_handles(struct task_struct *task, u64 *data, u64 *queue)
{
	struct darwin_process *process = registered_process();

	*data = darwin_arch_thread_data(task);
	*queue = *data + (process ? process->dispatch_queue : 0);
}
EXPORT_SYMBOL_GPL(darwin_thread_handles);

int darwin_thread_state(struct pid *thread, u32 flavor, u32 *state, u32 *count)
{
	struct task_struct *task = get_pid_task(thread, PIDTYPE_PID);
	int ret = -ESRCH;

	if (!task)
		return ret;
	if (try_get_task_stack(task)) {
		if (!(READ_ONCE(task->flags) & PF_EXITING))
			ret = darwin_arch_thread_state(task, flavor, state, count);
		put_task_stack(task);
	}
	put_task_struct(task);
	return ret;
}
EXPORT_SYMBOL_GPL(darwin_thread_state);

/*
 * Code that starts over
 *
 * Objective-C reads its caches without a lock, in functions that can start over
 * at any time. To free an old cache, it has the kernel move the threads that are
 * in these functions to their start, where they read the address again.
 */

struct darwin_restart_ranges {
	unsigned int			count;
	struct darwin_restart_range	ranges[] __counted_by(count);
};

int darwin_set_restart_ranges(const struct darwin_restart_range *ranges, unsigned int count)
{
	struct darwin_restart_ranges *restart;
	struct darwin_process *process;
	int ret = 0;

	if (get_nr_threads(current) != 1)
		return -EOPNOTSUPP;
	restart = kmalloc_flex(*restart, ranges, count, GFP_KERNEL_ACCOUNT);
	if (!restart)
		return -ENOMEM;
	restart->count = count;
	memcpy(restart->ranges, ranges, count * sizeof(*ranges));

	process = darwin_process_get();
	if (!process) {
		kfree(restart);
		return -ENOMEM;
	}
	if (process->restart) {
		kfree(restart);
		ret = -EOPNOTSUPP;
	} else {
		/* Only this thread is there to look at it */
		process->restart = restart;
	}
	darwin_process_put(process);
	return ret;
}
EXPORT_SYMBOL_GPL(darwin_set_restart_ranges);

void darwin_restart_range(struct pt_regs *regs)
{
	struct darwin_process *process = current->signal->darwin;
	const struct darwin_restart_range *range;
	u64 ip = instruction_pointer(regs);
	unsigned int i;

	if (!process || !process->restart)
		return;
	for (i = 0; i < process->restart->count; i++) {
		range = &process->restart->ranges[i];
		if (ip > range->start && ip - range->start < range->length) {
			instruction_pointer_set(regs, range->start + range->recovery);
			return;
		}
	}
}

static void restart_work(struct callback_head *work)
{
	kfree(work);
	if (!(current->flags & PF_EXITING))
		darwin_restart_range(current_pt_regs());
}

static void nothing(void *info)
{
}

int darwin_restart_threads(void)
{
	struct darwin_process *process = current->signal->darwin;
	struct callback_head *spare = NULL, *work;
	struct task_struct *thread;
	unsigned int i, count;
	bool done;

	if (!process || !process->restart)
		return 0;
	do {
		/* With some more, for the threads that start meanwhile */
		count = get_nr_threads(current) + 8;
		for (i = 0; i < count; i++) {
			work = kmalloc_obj(*work, GFP_KERNEL_ACCOUNT);
			if (!work)
				break;
			work->next = spare;
			spare = work;
		}
		if (!spare)
			return -ENOMEM;

		done = true;
		rcu_read_lock();
		for_each_thread(current, thread) {
			if (thread == current)
				continue;
			/* It has one from before if it sleeps in the kernel */
			work = task_work_cancel_func(thread, restart_work);
			if (!work) {
				work = spare;
				if (!work) {
					done = false;
					break;
				}
				spare = work->next;
			}
			init_task_work(work, restart_work);
			if (task_work_add(thread, work, TWA_RESUME)) {
				/* It ends */
				work->next = spare;
				spare = work;
			}
		}
		rcu_read_unlock();
	} while (!done);

	while (spare) {
		work = spare;
		spare = work->next;
		kfree(work);
	}

	/*
	 * A thread that is in the kernel looks for work when it leaves it. One that
	 * is not will be there once its processor has handled this interrupt.
	 */
	preempt_disable();
	smp_call_function(nothing, NULL, true);
	preempt_enable();
	return 0;
}
EXPORT_SYMBOL_GPL(darwin_restart_threads);
