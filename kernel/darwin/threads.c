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
 */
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

/* Commands of workq_kernreturn() */
#define WORKQ_ADD		1
#define WORKQ_RETURN		4
#define WORKQ_SETCONC		8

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
	if (refcount_dec_and_test(&process->ref))
		kfree(process);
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

s64 darwin_bsdthread_register(struct darwin_call *call)
{
	struct darwin_process *process = darwin_process_get();
	s64 ret = -EINVAL;

	if (!process)
		return -ENOMEM;
	/* Libc registers again after a fork, where the child has a new state */
	scoped_guard(mutex, &process->lock) {
		if (!process->thread_start && call->args[0] &&
		    (u32)call->args[2] <= PTHREAD_SIZE_MAX) {
			process->workq_start = call->args[1];
			process->pthread_size = call->args[2];
			/* Before Mac OS X 10.6, there is no such argument */
			if (call->args[5] < process->pthread_size)
				process->dispatch_queue = call->args[5];
			smp_store_release(&process->thread_start, call->args[0]);
			ret = 0;
		}
	}
	darwin_process_put(process);
	return ret;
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
	bool				abi32;
};

/* In the new thread, on its way to user space for the first time */
static void start_thread_work(struct callback_head *work)
{
	struct thread_start *start = container_of(work, struct thread_start, work);

	if (!(current->flags & PF_EXITING)) {
		/* Only the thread itself can ask for its port */
		start->regs.args[1] = darwin_mach_trap(MACH_THREAD_SELF, current_pt_regs());
		darwin_arch_start_thread(&start->regs, start->abi32);
	}
	kfree(start);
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

	if (!process)
		return -EINVAL;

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

	start->abi32 = call->abi32;
	start->regs = (struct darwin_thread_regs) {
		.ip	= process->thread_start,
		.sp	= flags & THREAD_CUSTOM ? stack : pthread,
		.args	= { pthread, 0, call->args[0], call->args[1], stack, flags },
	};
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
		kfree(start);
	wake_up_new_task(task);
	return pthread;
}

static void workq_thread_exit(bool abi32);

s64 darwin_bsdthread_terminate(struct darwin_call *call)
{
	int ret;

	if (call->args[0] && call->args[1]) {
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
	u32			port;
	bool			active;
	bool			overcommit;	/* item not counted in nr_active */
	bool			arrived;	/* it has asked for its first item */
	bool			reused;		/* it has already run an item */
	unsigned long		switches;	/* at the last workq_check() */
	u64			runtime;
};

static void workq_check(struct work_struct *work);

static void workq_init(struct darwin_workq *wq)
{
	spin_lock_init(&wq->lock);
	INIT_LIST_HEAD(&wq->idle);
	hash_init(wq->threads);
	INIT_DELAYED_WORK(&wq->check, workq_check);
	for (int i = 0; i < WORKQ_PRIORITIES; i++)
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

	for (int i = 0; i < WORKQ_PRIORITIES; i++) {
		if (wq->items[i].count)
			limit = max(limit, wq->concurrency[i]);
	}
	return limit;
}

/* How many more items can run now */
static unsigned int workq_room(struct darwin_workq *wq)
{
	unsigned int limit = workq_limit(wq);

	return limit > wq->nr_active ? limit - wq->nr_active : 0;
}

/* Give the next item to a thread that is not active */
static void workq_take(struct darwin_workq *wq, struct workq_thread *t)
{
	for (int i = 0; i < WORKQ_PRIORITIES; i++) {
		struct darwin_workq_items *items = &wq->items[i];

		if (!items->count)
			continue;
		t->item = items->item[items->first];
		items->first = (items->first + 1) % WORKQ_MAX_ITEMS;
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

	guard(spinlock)(&wq->lock);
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

	scoped_guard(spinlock, &wq->lock)
		hash_add(wq->threads, &t->hash, (unsigned long)t->task);
	wake_up_new_task(t->task);
	return 0;

err_free:
	kfree(t);
err_count:
	scoped_guard(spinlock, &wq->lock) {
		wq->nr_threads--;
		if (!item)
			wq->nr_starting--;
	}
	return ret;
}

/* Get the items that wait running, as far as possible */
static int workq_run(struct darwin_process *process, bool abi32)
{
	struct darwin_workq *wq = &process->workq;
	struct workq_thread *t;
	int ret;

	for (;;) {
		scoped_guard(spinlock, &wq->lock) {
			unsigned int room, want;

			while (wq->nr_items && workq_room(wq)) {
				t = workq_pop_idle(wq);
				if (!t)
					break;
				workq_take(wq, t);
				wake_up_process(t->task);
			}
			if (!wq->nr_items)
				return 0;

			schedule_delayed_work(&wq->check, msecs_to_jiffies(WORKQ_CHECK_MS));
			/* If not all of them can run, one more, for workq_check() */
			room = workq_room(wq);
			want = min(wq->nr_items, room + 1);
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

static int workq_add(struct darwin_process *process, bool abi32, u64 item,
		     unsigned int priority, bool overcommit)
{
	struct darwin_workq *wq = &process->workq;
	struct darwin_workq_items *items;
	struct workq_thread *t;
	int ret;

	if (overcommit) {
		scoped_guard(spinlock, &wq->lock) {
			t = workq_pop_idle(wq);
			if (t) {
				t->item = item;
				t->active = true;
				t->overcommit = true;
				wake_up_process(t->task);
			} else if (wq->nr_threads < DARWIN_WORKQ_MAX_THREADS) {
				wq->nr_threads++;
			} else {
				overcommit = false;	/* it has to wait */
			}
		}
		if (t) {
			/* This may have been the spare one */
			workq_run(process, abi32);
			return 0;
		}
		if (overcommit)
			return workq_create(process, abi32, &item);
	}

	scoped_guard(spinlock, &wq->lock) {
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
	guard(spinlock)(&wq->lock);
	if (wq->nr_threads && ret != -ERESTARTNOINTR)
		return 0;
	if (!items->count ||
	    items->item[(items->first + items->count - 1) % WORKQ_MAX_ITEMS] != item)
		return 0;
	items->count--;
	wq->nr_items--;
	return ret;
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

/*
 * The current thread of the pool wants an item. Returns to the function of Libc
 * with one, or to the caller with 0 if there is none for a while: Libc ends the
 * thread then.
 */
static s64 workq_next(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();
	struct darwin_thread_regs regs = {};
	ktime_t timeout = WORKQ_IDLE_NS;
	struct darwin_workq *wq;
	struct workq_thread *t;
	bool more, reused;

	if (!process)
		return -EINVAL;
	wq = &process->workq;

	scoped_guard(spinlock, &wq->lock) {
		t = workq_current(wq);
		if (!t)
			return -EINVAL;
		if (t->arrived) {
			workq_stop_active(wq, t);
		} else {
			t->arrived = true;
			if (!t->active)
				wq->nr_starting--;
		}
		if (!t->active && wq->nr_items && workq_room(wq))
			workq_take(wq, t);
		if (!t->active) {
			list_add(&t->idle, &wq->idle);
			wq->nr_idle++;
		}
	}
	workq_block_signals();

	for (;;) {
		bool expired = false;

		set_current_state(TASK_INTERRUPTIBLE | TASK_FREEZABLE);
		if (!READ_ONCE(t->active) && !signal_pending(current))
			expired = !schedule_hrtimeout(&timeout, HRTIMER_MODE_REL);
		__set_current_state(TASK_RUNNING);

		guard(spinlock)(&wq->lock);
		if (t->active)
			break;
		if (signal_pending(current)) {
			list_del_init(&t->idle);
			wq->nr_idle--;
			return -ERESTARTNOINTR;
		}
		if (expired) {
			timeout = WORKQ_IDLE_NS;
			/* workq_check() may need it */
			if (wq->nr_items && wq->nr_idle == 1)
				continue;
			list_del_init(&t->idle);
			wq->nr_idle--;
			return 0;
		}
	}

	scoped_guard(spinlock, &wq->lock) {
		more = wq->nr_items;
		reused = t->reused;
		t->reused = true;
	}
	if (more)
		workq_run(process, call->abi32);
	if (!reused)
		t->port = darwin_mach_trap(MACH_THREAD_SELF, current_pt_regs());

	regs.ip = process->workq_start;
	regs.sp = t->base + GUARD_SIZE + WORKQ_STACK_SIZE;
	regs.args[0] = regs.sp;
	regs.args[1] = t->port;
	regs.args[2] = t->base + GUARD_SIZE;
	regs.args[3] = t->item;
	regs.args[4] = reused;
	darwin_arch_start_thread(&regs, call->abi32);
	call->keep_regs = true;
	return 0;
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
	scoped_guard(spinlock, &wq->lock) {
		t = workq_current(wq);
		if (!t)
			return;
		/* Ended by another thread before it asked for an item */
		if (!t->arrived && !t->active)
			wq->nr_starting--;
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
	scoped_guard(spinlock, &process->workq.lock)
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
	if (!IS_ENABLED(CONFIG_X86_64))
		return -EOPNOTSUPP;
	WRITE_ONCE(process->workq.open, true);
	return 0;
}

s64 darwin_workq_kernreturn(struct darwin_call *call)
{
	struct darwin_process *process = registered_process();
	u32 priority = call->args[3], count = call->args[2];
	struct darwin_workq *wq;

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
		return workq_next(call);
	case WORKQ_SETCONC:
		if (priority > WORKQ_ALL_PRIORITIES)
			return -EINVAL;
		count = clamp(count, 1U, min(num_online_cpus(), DARWIN_WORKQ_MAX_ACTIVE));
		scoped_guard(spinlock, &wq->lock) {
			for (int i = 0; i < WORKQ_PRIORITIES; i++) {
				if (i == priority || priority == WORKQ_ALL_PRIORITIES)
					wq->concurrency[i] = count;
			}
		}
		return 0;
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
