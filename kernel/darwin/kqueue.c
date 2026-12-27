// SPDX-License-Identifier: GPL-2.0
/*
 * kqueue() and kevent(): the event queues of BSD.
 *
 * A knote is what a program asked to watch: a filter, such as "readable", and
 * an identifier, such as a file descriptor. Its source calls knote_activate()
 * when something may have happened, which puts it on the ready list. Only the
 * scan, in process context, finds out if the filter has an event to report.
 *
 * Locks, outermost first: darwin_process.lock, kqueue.mutex, those of the source,
 * kqueue.lock.
 *
 * Differences with BSD:
 *  - A kqueue cannot be watched by another kqueue. It can be by poll().
 *  - A child process inherits the descriptor, but cannot use it.
 *  - Files, file systems, memory pressure and asynchronous I/O are
 *    missing. Of a process, only fork, exec and exit can be watched.
 */
#include <linux/anon_inodes.h>
#include <linux/darwin.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/eventpoll.h>
#include <net/sock.h>

#include <asm/ioctls.h>

#include "kqueue.h"

/* Can be called from any context */
void knote_activate(struct knote *kn)
{
	struct kqueue *kq = kn->kq;

	scoped_guard(spinlock_irqsave, &kq->lock) {
		/* Its source is looked at once it is enabled */
		if (kn->disabled)
			return;
		if (list_empty(&kn->ready))
			list_add_tail(&kn->ready, &kn->bucket->ready);
		if (DARWIN_MACOS11 && kq->kind != KQUEUE_FILE)
			kqueue_request_thread(kn->bucket);
	}
	wake_up_poll(&kq->wait, EPOLLIN | EPOLLRDNORM);
}

/*
 * EVFILT_READ and EVFILT_WRITE
 */

#define READ_MASK	(EPOLLIN | EPOLLRDNORM | EPOLLRDHUP | EPOLLHUP | EPOLLERR)
#define WRITE_MASK	(EPOLLOUT | EPOLLWRNORM | EPOLLHUP | EPOLLERR)

/* One for each wait queue of a file, there can be several */
struct fd_wait {
	struct list_head	link;
	struct knote		*kn;
	struct wait_queue_head	*head;
	struct wait_queue_entry	entry;
};

struct fd_poll_table {
	struct poll_table_struct	pt;
	struct knote			*kn;
};

static int fd_wake(struct wait_queue_entry *entry, unsigned int mode, int sync,
		   void *key)
{
	struct fd_wait *wait = container_of(entry, struct fd_wait, entry);
	__poll_t events = key_to_poll(key);

	if (!events || (events & wait->kn->fd.mask))
		knote_activate(wait->kn);

	if (events & POLLFREE) {
		/* The queue goes away. This must be the last access to @wait. */
		list_del_init(&entry->entry);
		smp_store_release(&wait->head, NULL);
	}
	return 0;
}

static void fd_queue(struct file *file, struct wait_queue_head *head,
		     struct poll_table_struct *pt)
{
	struct knote *kn = container_of(pt, struct fd_poll_table, pt)->kn;
	struct fd_wait *wait = kmalloc_obj(*wait, GFP_KERNEL_ACCOUNT);

	if (!wait) {
		kn->fd.failed = true;
		return;
	}
	wait->kn = kn;
	wait->head = head;
	init_waitqueue_func_entry(&wait->entry, fd_wake);
	list_add(&wait->link, &kn->fd.waits);
	add_wait_queue(head, &wait->entry);
}

static void fd_detach(struct knote *kn)
{
	struct fd_wait *wait, *next;

	list_for_each_entry_safe(wait, next, &kn->fd.waits, link) {
		scoped_guard(rcu) {
			/* RCU keeps the queue, see fd_wake() and POLLFREE */
			struct wait_queue_head *head = smp_load_acquire(&wait->head);

			if (head)
				remove_wait_queue(head, &wait->entry);
		}
		kfree(wait);
	}
	fput(kn->fd.file);
}

static bool is_event_queue(struct file *file)
{
#ifdef CONFIG_EPOLL
	if (is_file_epoll(file))
		return true;
#endif
	return is_file_kqueue(file);
}

static int fd_attach(struct knote *kn)
{
	struct fd_poll_table table = { .kn = kn };
	struct file *file;

	file = kn->want.ident <= INT_MAX ? fget(kn->want.ident) : NULL;
	if (!file)
		return -EBADF;
	/* Watching each other would never end */
	if (is_event_queue(file)) {
		fput(file);
		return -EINVAL;
	}

	INIT_LIST_HEAD(&kn->fd.waits);
	kn->fd.file = file;
	kn->fd.mask = kn->want.filter == DARWIN_EVFILT_READ ? READ_MASK : WRITE_MASK;

	init_poll_funcptr(&table.pt, fd_queue);
	/* EPOLLET asks for a wakeup each time, even if nothing has been read */
	table.pt._key = kn->fd.mask | EPOLLET;
	vfs_poll(file, &table.pt);
	if (kn->fd.failed) {
		fd_detach(kn);
		return -ENOMEM;
	}
	return 0;
}

static int read_event(struct knote *kn, struct darwin_kevent *ev,
		      int __user *scratch)
{
	struct file *file = kn->fd.file;
	struct inode *inode = file_inode(file);
	__poll_t events;
	int count;

	/* What remains, which is negative past the end */
	if (S_ISREG(inode->i_mode)) {
		ev->data = i_size_read(inode) - READ_ONCE(file->f_pos);
		return ev->data != 0;
	}

	events = vfs_poll(file, NULL) & READ_MASK;
	if (!events)
		return 0;
	if (events & (EPOLLHUP | EPOLLRDHUP | EPOLLERR))
		ev->flags |= DARWIN_EV_EOF;
	if (!scratch)
		return 1;

	/*
	 * The number of bytes. Files without it, such as a socket that listens,
	 * have at least one thing to give. So has a socket that counts 0 bytes
	 * before an urgent one, or in an empty datagram.
	 */
	ev->data = !(ev->flags & DARWIN_EV_EOF);
	if (file->f_op->unlocked_ioctl &&
	    !file->f_op->unlocked_ioctl(file, FIONREAD, (unsigned long)scratch)) {
		if (get_user(count, scratch))
			return -EFAULT;
		if (count)
			ev->data = count;
	}
	if ((kn->want.fflags & DARWIN_NOTE_LOWAT) && ev->data < kn->want.data)
		return !!(ev->flags & DARWIN_EV_EOF);
	return 1;
}

static int write_event(struct knote *kn, struct darwin_kevent *ev,
		       int __user *scratch)
{
	__poll_t events = vfs_poll(kn->fd.file, NULL) & WRITE_MASK;
	struct socket *sock = NULL;

	if (!events)
		return 0;
	if (events & (EPOLLHUP | EPOLLERR))
		ev->flags |= DARWIN_EV_EOF;

	/* The room. A pipe that is writable has at least a page. */
	ev->data = PAGE_SIZE;
	if (IS_ENABLED(CONFIG_NET))
		sock = sock_from_file(kn->fd.file);
	if (sock && sock->sk)
		ev->data = sock_wspace(sock->sk);
	if ((kn->want.fflags & DARWIN_NOTE_LOWAT) && sock &&
	    ev->data < kn->want.data)
		return !!(ev->flags & DARWIN_EV_EOF);
	return 1;
}

static const struct filter read_filter = {
	.is_fd	= true,
	.attach	= fd_attach,
	.detach	= fd_detach,
	.event	= read_event,
};

static const struct filter write_filter = {
	.is_fd	= true,
	.attach	= fd_attach,
	.detach	= fd_detach,
	.event	= write_event,
};

/*
 * EVFILT_TIMER
 */

/*
 * As for timerfd, a periodic timer only starts again once its event has been
 * reported: a very short period cannot keep the processor busy.
 */
static enum hrtimer_restart timer_fire(struct hrtimer *timer)
{
	struct knote *kn = container_of(timer, struct knote, timer.timer);

	WRITE_ONCE(kn->timer.expired, true);
	knote_activate(kn);
	return HRTIMER_NORESTART;
}

static int timer_start(struct knote *kn)
{
	u32 flags = kn->want.fflags;
	clockid_t clock = CLOCK_MONOTONIC;
	u64 unit, ns, leeway = 0;

	if (!DARWIN_MACOS11)
		flags &= ~DARWIN_NOTE_MACHTIME;
	else if (flags & DARWIN_NOTE_CONTINUOUS)
		clock = CLOCK_BOOTTIME;

	switch (flags & (DARWIN_NOTE_SECONDS | DARWIN_NOTE_USECONDS |
			 DARWIN_NOTE_NSECONDS | DARWIN_NOTE_MACHTIME)) {
	case 0:
		unit = NSEC_PER_MSEC;
		break;
	case DARWIN_NOTE_SECONDS:
		unit = NSEC_PER_SEC;
		break;
	case DARWIN_NOTE_USECONDS:
		unit = NSEC_PER_USEC;
		break;
	case DARWIN_NOTE_NSECONDS:
	case DARWIN_NOTE_MACHTIME:	/* the unit is what mach_timebase_info() says */
		unit = 1;
		break;
	default:
		return -EINVAL;
	}
	if (check_mul_overflow((u64)kn->want.data, unit, &ns) || ns > KTIME_MAX)
		ns = KTIME_MAX;

	kn->timer.period = 0;
	kn->timer.expired = false;
	if (flags & DARWIN_NOTE_ABSOLUTE) {
		/* A date, but later changes of the clock do not count */
		u64 now = ktime_get_real_ns();

		if (flags & DARWIN_NOTE_MACHTIME)
			now = clock == CLOCK_BOOTTIME ? ktime_get_boottime_ns() : ktime_get_ns();
		ns = ns > now ? ns - now : 0;
	} else if (DARWIN_MACOS11 && kn->want.data < 0) {
		ns = 0;		/* at once, and only then */
	} else if (!(kn->want.flags & DARWIN_EV_ONESHOT)) {
		kn->timer.period = ns;
	}
	if (DARWIN_MACOS11 && (flags & DARWIN_NOTE_LEEWAY) &&
	    check_mul_overflow(kn->want.ext[1], unit, &leeway))
		leeway = 0;
	hrtimer_setup(&kn->timer.timer, timer_fire, clock, HRTIMER_MODE_REL);
	hrtimer_start_range_ns(&kn->timer.timer, ns, min(leeway, NSEC_PER_SEC), HRTIMER_MODE_REL);
	return 0;
}

static int timer_attach(struct knote *kn)
{
	kn->want.flags |= DARWIN_EV_CLEAR;
	return timer_start(kn);
}

static void timer_detach(struct knote *kn)
{
	hrtimer_cancel(&kn->timer.timer);
}

static int timer_touch(struct knote *kn, const struct darwin_kevent *change)
{
	hrtimer_cancel(&kn->timer.timer);
	kn->want.fflags = change->fflags;
	kn->want.data = change->data;
	kn->want.ext[1] = change->ext[1];
	return timer_start(kn);
}

static int timer_event(struct knote *kn, struct darwin_kevent *ev,
		       int __user *scratch)
{
	if (!READ_ONCE(kn->timer.expired))
		return 0;

	/* How many times it has expired */
	ev->ext[0] = 0;
	ev->data = 1;
	if (kn->timer.period) {
		ktime_t late = ktime_sub(hrtimer_cb_get_time(&kn->timer.timer),
					 hrtimer_get_expires(&kn->timer.timer));

		ev->data += max_t(s64, ktime_divns(late, kn->timer.period), 0);
	}
	return 1;
}

static void timer_done(struct knote *kn)
{
	kn->timer.expired = false;
	if (kn->timer.period) {
		hrtimer_forward_now(&kn->timer.timer, kn->timer.period);
		hrtimer_restart(&kn->timer.timer);
	}
}

static const struct filter timer_filter = {
	.attach	= timer_attach,
	.detach	= timer_detach,
	.touch	= timer_touch,
	.event	= timer_event,
	.done	= timer_done,
};

/*
 * EVFILT_USER: events that the program triggers itself
 */

static int user_touch(struct knote *kn, const struct darwin_kevent *change)
{
	u32 flags = change->fflags & DARWIN_NOTE_FFLAGSMASK;

	if (change->fflags & DARWIN_NOTE_TRIGGER)
		kn->user.triggered = true;

	switch (change->fflags & DARWIN_NOTE_FFCTRLMASK) {
	case DARWIN_NOTE_FFAND:
		kn->want.fflags &= flags;
		break;
	case DARWIN_NOTE_FFOR:
		kn->want.fflags |= flags;
		break;
	case DARWIN_NOTE_FFCOPY:
		kn->want.fflags = flags;
		break;
	}
	kn->want.data = change->data;
	return 0;
}

static int user_attach(struct knote *kn)
{
	kn->user.triggered = kn->want.fflags & DARWIN_NOTE_TRIGGER;
	kn->want.fflags &= DARWIN_NOTE_FFLAGSMASK;
	return 0;
}

static void user_detach(struct knote *kn)
{
}

static int user_event(struct knote *kn, struct darwin_kevent *ev,
		      int __user *scratch)
{
	ev->fflags = kn->want.fflags;
	ev->data = kn->want.data;
	return kn->user.triggered;
}

static void user_done(struct knote *kn)
{
	if (kn->want.flags & DARWIN_EV_CLEAR)
		kn->user.triggered = false;
}

static const struct filter user_filter = {
	.attach	= user_attach,
	.detach	= user_detach,
	.touch	= user_touch,
	.event	= user_event,
	.done	= user_done,
};

/*
 * EVFILT_PROC: what happens to a process
 */

/*
 * Fork, exec and signals use the queue of the process that is there for its exit, with
 * keys that mean nothing to poll().
 */
#define KEY_FORK	((__force __poll_t)0x10000)
#define KEY_EXEC	((__force __poll_t)0x20000)
#define KEY_SIGNAL	((__force __poll_t)0x40000)
#define KEY_SIGNAL_SHIFT 20

/* The current process has done something */
void darwin_kqueue_note(u32 note)
{
	__wake_up(&task_tgid(current)->wait_pidfd, TASK_NORMAL, 0,
		  poll_to_key(note == DARWIN_NOTE_FORK ? KEY_FORK : KEY_EXEC));
}

/* The caller is in an RCU read-side critical section */
static bool pid_exited(struct pid *pid, struct task_struct **task)
{
	*task = pid_task(pid, PIDTYPE_TGID);
	return !*task || ((*task)->exit_state && !delay_group_leader(*task));
}

static int proc_wake(struct wait_queue_entry *entry, unsigned int mode, int sync,
		     void *key)
{
	struct knote *kn = container_of(entry, struct knote, proc.wait);
	__poll_t events = key_to_poll(key);
	struct signal_struct *sig;
	struct task_struct *task;

	if (events & KEY_SIGNAL)
		return 0;
	if (events & (KEY_FORK | KEY_EXEC)) {
		atomic_or(events & KEY_FORK ? DARWIN_NOTE_FORK : DARWIN_NOTE_EXEC,
			  &kn->proc.notes);
		knote_activate(kn);
		return 0;
	}

	/* The queue is also woken when the parent has got the status */
	if (READ_ONCE(kn->proc.exited))
		return 0;

	guard(rcu)();
	if (!pid_exited(kn->proc.pid, &task))
		return 0;
	/* The status is still there: no one can have asked for it yet */
	if (task) {
		sig = READ_ONCE(task->signal);
		kn->proc.status = sig && (sig->flags & SIGNAL_GROUP_EXIT) ?
			sig->group_exit_code : task->exit_code;
	}
	smp_store_release(&kn->proc.exited, true);
	knote_activate(kn);
	return 0;
}

static void proc_detach(struct knote *kn)
{
	remove_wait_queue(&kn->proc.pid->wait_pidfd, &kn->proc.wait);
	put_pid(kn->proc.pid);
}

static int proc_attach(struct knote *kn)
{
	struct task_struct *task;
	struct pid *pid;
	int ret = 0;

	if (kn->want.fflags & ~(DARWIN_NOTE_EXIT | DARWIN_NOTE_EXITSTATUS |
				DARWIN_NOTE_FORK | DARWIN_NOTE_EXEC))
		return -EOPNOTSUPP;
	/* As on BSD: what happened is only reported once */
	kn->want.flags |= DARWIN_EV_CLEAR;

	pid = kn->want.ident <= INT_MAX ? find_get_pid(kn->want.ident) : NULL;
	if (!pid)
		return -ESRCH;
	kn->proc.pid = pid;
	init_waitqueue_func_entry(&kn->proc.wait, proc_wake);
	add_wait_queue(&pid->wait_pidfd, &kn->proc.wait);

	scoped_guard(rcu) {
		if (pid_exited(pid, &task))
			/* Unless this has just happened */
			ret = smp_load_acquire(&kn->proc.exited) ? 0 : -ESRCH;
		else if ((kn->want.fflags & DARWIN_NOTE_EXITSTATUS) &&
			 !same_thread_group(rcu_dereference(task->real_parent), current))
			ret = -EACCES;
	}
	if (ret)
		proc_detach(kn);
	return ret;
}

static int proc_event(struct knote *kn, struct darwin_kevent *ev,
		      int __user *scratch)
{
	u32 notes = atomic_read(&kn->proc.notes) & kn->want.fflags;

	kn->proc.reported = notes;
	if ((kn->want.fflags & DARWIN_NOTE_EXIT) && smp_load_acquire(&kn->proc.exited)) {
		notes |= kn->want.fflags & (DARWIN_NOTE_EXIT | DARWIN_NOTE_EXITSTATUS);
		ev->flags |= DARWIN_EV_EOF | DARWIN_EV_ONESHOT;
		if (kn->want.fflags & DARWIN_NOTE_EXITSTATUS)
			ev->data = linux_to_darwin_wait_status(kn->proc.status);
	}
	ev->fflags = notes;
	return notes != 0;
}

static void proc_done(struct knote *kn)
{
	atomic_andnot(kn->proc.reported, &kn->proc.notes);
}

static const struct filter proc_filter = {
	.attach	= proc_attach,
	.detach	= proc_detach,
	.event	= proc_event,
	.done	= proc_done,
};

/*
 * EVFILT_SIGNAL: how many times the process got a signal, even if it is ignored or
 * blocked
 */

/* Called with the siglock of @task held */
void __darwin_signal(struct task_struct *task, int sig)
{
	__poll_t key = KEY_SIGNAL | (__force __poll_t)((u32)sig << KEY_SIGNAL_SHIFT);

	BUILD_BUG_ON(_NSIG << KEY_SIGNAL_SHIFT > (__force u32)EPOLLEXCLUSIVE);
	__wake_up(&task_tgid(task)->wait_pidfd, TASK_NORMAL, 0, poll_to_key(key));
}

static int signal_wake(struct wait_queue_entry *entry, unsigned int mode, int sync,
		       void *key)
{
	struct knote *kn = container_of(entry, struct knote, signal.wait);
	__poll_t events = key_to_poll(key);

	if ((events & KEY_SIGNAL) &&
	    (__force u32)events >> KEY_SIGNAL_SHIFT == kn->signal.sig) {
		atomic_inc(&kn->signal.count);
		knote_activate(kn);
	}
	return 0;
}

static int signal_attach(struct knote *kn)
{
	int sig = kn->want.ident < DARWIN_NSIG ? darwin_to_linux_signal(kn->want.ident) : 0;

	if (sig <= 0)
		return -EINVAL;
	kn->signal.sig = sig;
	kn->signal.pid = get_pid(task_tgid(current));
	kn->want.flags |= DARWIN_EV_CLEAR;
	init_waitqueue_func_entry(&kn->signal.wait, signal_wake);
	add_wait_queue(&kn->signal.pid->wait_pidfd, &kn->signal.wait);
	return 0;
}

static void signal_detach(struct knote *kn)
{
	remove_wait_queue(&kn->signal.pid->wait_pidfd, &kn->signal.wait);
	put_pid(kn->signal.pid);
}

static int signal_event(struct knote *kn, struct darwin_kevent *ev,
			int __user *scratch)
{
	kn->signal.reported = atomic_read(&kn->signal.count);
	ev->data = kn->signal.reported;
	return kn->signal.reported != 0;
}

static void signal_done(struct knote *kn)
{
	atomic_sub(kn->signal.reported, &kn->signal.count);
}

static const struct filter signal_filter = {
	.attach	= signal_attach,
	.detach	= signal_detach,
	.event	= signal_event,
	.done	= signal_done,
};

/*
 * EVFILT_MACHPORT: a port set that has a message, or for macOS 11 a port
 */

#define MACH_RCV_MSG		0x00000002
#define MACH_RCV_TOO_LARGE	0x10004004

static int mach_wake(struct wait_queue_entry *entry, unsigned int mode, int sync,
		     void *key)
{
	knote_activate(container_of(entry, struct knote, mach.wait));
	return 0;
}

static int mach_attach(struct knote *kn)
{
	const struct darwin_mach_ops *ops = darwin_mach_ops_get();
	int ret = -EOPNOTSUPP;

	if (!ops)
		return ret;
	kn->mach.ops = ops;
	init_waitqueue_func_entry(&kn->mach.wait, mach_wake);
	if (ops->set_watch && ops->set_ready && ops->set_unwatch)
		ret = ops->set_watch(kn->want.ident, &kn->mach.wait, &kn->mach.set);
	if (ret)
		module_put(ops->owner);
	return ret;
}

static void mach_detach(struct knote *kn)
{
	kn->mach.ops->set_unwatch(kn->mach.set, &kn->mach.wait);
	module_put(kn->mach.ops->owner);
}

static int mach_event(struct knote *kn, struct darwin_kevent *ev,
		      int __user *scratch)
{
	u32 port = 0, size = 0;
	int ret = kn->mach.ops->set_ready(kn->mach.set, kn->want.ident, &port, &size);

	if (ret < 0) {
		/* The set is gone */
		if (DARWIN_MACOS11 && kn->tell_vanished) {
			kn->last = DARWIN_EV_VANISHED;
			ev->flags = DARWIN_EV_DISPATCH2 | DARWIN_EV_ONESHOT | kn->last;
			return 1;
		}
		ev->flags |= DARWIN_EV_EOF | DARWIN_EV_ONESHOT;
		return 1;
	}
	ev->data = port;
	/*
	 * The program can ask for the message itself. Say that it is too large to
	 * come with the event: the program then receives it, with a buffer of that
	 * size.
	 */
	if (DARWIN_MACOS11 && ret && (kn->want.fflags & MACH_RCV_MSG)) {
		ev->fflags = MACH_RCV_TOO_LARGE;
		ev->ext[0] = 0;
		ev->ext[1] = size;
	}
	return ret;
}

static const struct filter mach_filter = {
	.attach	= mach_attach,
	.detach	= mach_detach,
	.event	= mach_event,
};

/*
 * EVFILT_MEMORYSTATUS: the memory never runs low in a way that a program is told.
 * Every one that has dispatch queues asks.
 */

static int quiet_attach(struct knote *kn)
{
	return 0;
}

static void quiet_detach(struct knote *kn)
{
}

static int quiet_event(struct knote *kn, struct darwin_kevent *ev, int __user *scratch)
{
	return 0;
}

static const struct filter quiet_filter = {
	.attach	= quiet_attach,
	.detach	= quiet_detach,
	.event	= quiet_event,
};

static const struct filter *find_filter(s16 filter)
{
	if (DARWIN_MACOS11 && filter == DARWIN_EVFILT_MEMORYSTATUS)
		return &quiet_filter;

	switch (filter) {
	case DARWIN_EVFILT_READ:
		return &read_filter;
	case DARWIN_EVFILT_WRITE:
		return &write_filter;
	case DARWIN_EVFILT_TIMER:
		return &timer_filter;
	case DARWIN_EVFILT_USER:
		return &user_filter;
	case DARWIN_EVFILT_PROC:
		return &proc_filter;
	case DARWIN_EVFILT_SIGNAL:
		return &signal_filter;
	case DARWIN_EVFILT_MACHPORT:
		return &mach_filter;
	}
	if (filter < 0 && filter >= (DARWIN_MACOS11 ? DARWIN_EVFILT_WORKLOOP : DARWIN_EVFILT_LAST))
		return ERR_PTR(-EOPNOTSUPP);
	return ERR_PTR(-EINVAL);
}

/*
 * The queue. Everything below that takes a knote needs kq->mutex.
 */

void knote_drop(struct knote *kn)
{
	struct kqueue *kq = kn->kq;

	hash_del(&kn->hash);
	kq->nr_knotes--;
	kn->filter->detach(kn);
	/* Nothing can activate it any more */
	scoped_guard(spinlock_irq, &kq->lock)
		list_del_init(&kn->ready);
	kfree(kn);
}

/* Since OS X 10.10, some knotes have their udata as part of their identity */
static bool same_identity(const struct darwin_kevent *a, const struct darwin_kevent *b)
{
	if (a->ident != b->ident || a->filter != b->filter)
		return false;
	if (!DARWIN_MACOS11 || !((a->flags | b->flags) & DARWIN_EV_UDATA_SPECIFIC))
		return true;
	return (a->flags & b->flags & DARWIN_EV_UDATA_SPECIFIC) && a->udata == b->udata;
}

struct knote *knote_find(struct kqueue *kq, const struct darwin_kevent *change)
{
	struct knote *kn;

	hash_for_each_possible(kq->knotes, kn, hash, change->ident) {
		if (same_identity(&kn->want, change))
			return kn;
	}
	return NULL;
}

static struct kqueue_bucket *priority_bucket(struct kqueue *kq, u32 priority)
{
	int queue = darwin_priority_queue(priority);

	if (kq->kind != KQUEUE_POOL)
		return &kq->bucket[0];
	/* The last one is for what has none: a single thread manages it */
	return &kq->bucket[queue < 0 ? WORKQ_QUEUES : queue];
}

/* A knote for filter->attach(), and then knote_insert() */
struct knote *knote_alloc(struct kqueue *kq, const struct filter *filter,
			  const struct darwin_kevent *change)
{
	struct knote *kn = kzalloc_obj(*kn, GFP_KERNEL_ACCOUNT);

	if (!kn)
		return NULL;
	INIT_LIST_HEAD(&kn->ready);
	kn->kq = kq;
	kn->filter = filter;
	kn->want = *change;
	kn->want.qos = darwin_priority_normalize(change->qos);
	kn->bucket = priority_bucket(kq, change->qos);
	kn->disabled = change->flags & DARWIN_EV_DISABLE;
	if (DARWIN_MACOS11) {
		kn->tell_vanished = change->flags & DARWIN_EV_VANISHED;
		kn->want.flags &= ~DARWIN_EV_VANISHED;
	}
	return kn;
}

void knote_insert(struct knote *kn)
{
	hash_add(kn->kq->knotes, &kn->hash, kn->want.ident);
	kn->kq->nr_knotes++;
}

void knote_set_disabled(struct knote *kn, bool disabled)
{
	guard(spinlock_irq)(&kn->kq->lock);
	kn->disabled = disabled;
}

/* To be followed by knote_activate() */
void knote_set_priority(struct knote *kn, u32 priority)
{
	guard(spinlock_irq)(&kn->kq->lock);
	kn->want.qos = darwin_priority_normalize(priority);
	kn->bucket = priority_bucket(kn->kq, priority);
	list_del_init(&kn->ready);
}

/* False if the descriptor has been closed, or is another file now */
static bool knote_has_fd(struct knote *kn)
{
	CLASS(fd_raw, f)(kn->want.ident);

	return fd_file(f) == kn->fd.file;
}

static int knote_touch(struct knote *kn, struct darwin_kevent *change)
{
	int ret = 0;

	if (change->flags & DARWIN_EV_DISABLE)
		knote_set_disabled(kn, true);
	else if (change->flags & DARWIN_EV_ENABLE)
		knote_set_disabled(kn, false);
	/* The source is not there any more */
	if (kn->last)
		return 0;

	kn->want.udata = change->udata;
	if (DARWIN_MACOS11 && change->qos && kn->kq->kind != KQUEUE_FILE)
		knote_set_priority(kn, change->qos);
	if (kn->filter->touch) {
		ret = kn->filter->touch(kn, change);
	} else {
		kn->want.fflags = change->fflags;
		kn->want.data = change->data;
	}
	return ret;
}

/* A change that needs an existing knote, without one */
static int no_knote(struct kqueue *kq, const struct filter *filter,
		    const struct darwin_kevent *change)
{
	/* Both flags mean that it does not matter */
	if (kq->kind == KQUEUE_WORKLOOP && (change->flags & DARWIN_EV_ADD))
		return 0;
	if (filter->is_fd && !DARWIN_MACOS11) {
		CLASS(fd_raw, f)(change->ident);

		if (change->ident > INT_MAX || fd_empty(f))
			return -EBADF;
	}
	return -ENOENT;
}

/* @wait is only there if the current thread may wait because of the change */
static int kqueue_change(struct kqueue *kq, struct darwin_kevent *change,
			 struct workloop_wait *wait)
{
	const struct filter *filter;
	struct knote *kn;
	int ret = 0;

	guard(mutex)(&kq->mutex);
	if (DARWIN_MACOS11) {
		if ((change->flags & DARWIN_EV_VANISHED) &&
		    ((change->flags & DARWIN_EV_DISPATCH2) != DARWIN_EV_DISPATCH2 ||
		     !(change->flags & DARWIN_EV_ADD)))
			return -EINVAL;
		if (change->filter == DARWIN_EVFILT_WORKLOOP)
			return workloop_change(kq, change, wait);
	}

	filter = find_filter(change->filter);
	if (IS_ERR(filter))
		return PTR_ERR(filter);
	kn = knote_find(kq, change);
	/* There is no thread without a priority for a workloop */
	if (kq->kind == KQUEUE_WORKLOOP &&
	    !(change->flags & (DARWIN_EV_DISABLE | DARWIN_EV_DELETE)) &&
	    darwin_priority_queue(kn ? kn->want.qos : change->qos) < 0)
		return -ERANGE;

	if (!kn) {
		if ((change->flags & (DARWIN_EV_ADD | DARWIN_EV_DELETE)) != DARWIN_EV_ADD)
			return no_knote(kq, filter, change);

		kn = knote_alloc(kq, filter, change);
		if (!kn)
			return -ENOMEM;
		ret = filter->attach(kn);
		if (ret) {
			/* It may have been activated in between */
			scoped_guard(spinlock_irq, &kq->lock)
				list_del_init(&kn->ready);
			kfree(kn);
			return ret;
		}
		knote_insert(kn);
		/*
		 * Pairs with darwin_kqueue_fd_closed(): a close() either finds the
		 * knote or has already changed the descriptor.
		 */
		if (filter->is_fd && !knote_has_fd(kn)) {
			knote_drop(kn);
			return -EBADF;
		}
	} else if (change->flags & DARWIN_EV_DELETE) {
		/*
		 * Another thread may still deal with its last event. The knote goes
		 * once that one is done, and enables it.
		 */
		if (DARWIN_MACOS11 && kn->disabled && !(change->flags & DARWIN_EV_ENABLE) &&
		    (kn->want.flags & DARWIN_EV_DISPATCH2) == DARWIN_EV_DISPATCH2) {
			kn->last = DARWIN_EV_DELETE;
			return -EINPROGRESS;
		}
		knote_drop(kn);
		return 0;
	} else {
		ret = knote_touch(kn, change);
	}
	knote_activate(kn);
	return ret;
}

/*
 * Ask a knote taken off the ready list. An event that comes from now on puts it
 * back there.
 */
static int knote_event(struct knote *kn, struct darwin_kevent *ev,
		       int __user *scratch)
{
	if (kn->disabled)
		return 0;

	*ev = (struct darwin_kevent) {
		.ident	= kn->want.ident,
		.filter	= kn->want.filter,
		.flags	= kn->want.flags,
		.udata	= kn->want.udata,
	};
	if (DARWIN_MACOS11) {
		ev->qos = kn->want.qos;
		if (kn->last) {
			ev->flags = DARWIN_EV_DISPATCH2 | DARWIN_EV_ONESHOT | kn->last;
			return 1;
		}
		memcpy(ev->ext, kn->want.ext, sizeof(ev->ext));
	}
	return kn->filter->event(kn, ev, scratch);
}

/* What becomes of a knote whose event has been reported */
static void knote_reported(struct knote *kn, const struct darwin_kevent *ev)
{
	if (ev->flags & DARWIN_EV_ONESHOT) {
		if (DARWIN_MACOS11 && !kn->last &&
		    (kn->want.flags & DARWIN_EV_DISPATCH2) == DARWIN_EV_DISPATCH2) {
			/* It goes once the program is done with the event */
			kn->last = DARWIN_EV_DELETE;
			knote_set_disabled(kn, true);
			return;
		}
		knote_drop(kn);
		return;
	}
	if (kn->filter->done)
		kn->filter->done(kn);
	if (kn->want.flags & DARWIN_EV_DISPATCH)
		knote_set_disabled(kn, true);
	else if (!(kn->want.flags & DARWIN_EV_CLEAR))
		knote_activate(kn);
}

static size_t event_size(enum kevent_layout layout)
{
	switch (layout) {
	case KEVENT_32:
		return sizeof(struct darwin_kevent32);
	case KEVENT_64:
		return sizeof(struct darwin_kevent64);
	case KEVENT_64_EXT:
		return sizeof(struct darwin_kevent64_ext);
	case KEVENT_QOS:
		break;
	}
	return sizeof(struct darwin_kevent_qos);
}

static void __user *event_ptr(u64 uaddr, int index, enum kevent_layout layout)
{
	return (void __user *)(unsigned long)(uaddr + index * event_size(layout));
}

#define CONVERT_KEVENT(to, from)		\
	(to) = (typeof(to)) {			\
		.ident	= (from).ident,		\
		.filter	= (from).filter,	\
		.flags	= (from).flags,		\
		.fflags	= (from).fflags,	\
		.data	= (from).data,		\
		.udata	= (from).udata,		\
	}

union user_kevent {
	struct darwin_kevent32		ev32;
	struct darwin_kevent64		ev64;
	struct darwin_kevent64_ext	ext;
	struct darwin_kevent_qos	qos;
};

static int get_event(struct darwin_kevent *ev, u64 uaddr, int index, enum kevent_layout layout)
{
	union user_kevent from;

	if (copy_from_user(&from, event_ptr(uaddr, index, layout), event_size(layout)))
		return -EFAULT;
	switch (layout) {
	case KEVENT_32:
		CONVERT_KEVENT(*ev, from.ev32);
		break;
	case KEVENT_64:
		CONVERT_KEVENT(*ev, from.ev64);
		break;
	case KEVENT_64_EXT:
		CONVERT_KEVENT(*ev, from.ext);
		memcpy(ev->ext, from.ext.ext, sizeof(from.ext.ext));
		break;
	case KEVENT_QOS:
		CONVERT_KEVENT(*ev, from.qos);
		ev->qos = from.qos.qos;
		memcpy(ev->ext, from.qos.ext, sizeof(from.qos.ext));
		break;
	}
	return 0;
}

static int put_event(const struct darwin_kevent *ev, u64 uaddr, int index,
		     enum kevent_layout layout)
{
	union user_kevent to;

	switch (layout) {
	case KEVENT_32:
		CONVERT_KEVENT(to.ev32, *ev);
		break;
	case KEVENT_64:
		CONVERT_KEVENT(to.ev64, *ev);
		break;
	case KEVENT_64_EXT:
		CONVERT_KEVENT(to.ext, *ev);
		memcpy(to.ext.ext, ev->ext, sizeof(to.ext.ext));
		break;
	case KEVENT_QOS:
		CONVERT_KEVENT(to.qos, *ev);
		to.qos.qos = ev->qos;
		memcpy(to.qos.ext, ev->ext, sizeof(to.qos.ext));
		break;
	}
	return copy_to_user(event_ptr(uaddr, index, layout), &to, event_size(layout)) ?
		-EFAULT : 0;
}

/* Put back the knotes that have not been looked at */
static void kqueue_put_back(struct kqueue *kq, struct kqueue_bucket *bucket,
			    struct list_head *todo)
{
	scoped_guard(spinlock_irq, &kq->lock) {
		if (list_empty(todo))
			return;
		list_splice(todo, &bucket->ready);
	}
	/* Another thread may have found the list empty in between */
	wake_up(&kq->wait);
}

/* Report up to @max events. Returns their number. */
int kqueue_scan(struct kqueue *kq, struct kqueue_bucket *bucket, u64 events, int max,
		enum kevent_layout layout)
{
	struct darwin_kevent ev;
	struct knote *kn;
	LIST_HEAD(todo);
	int count = 0, ret = 0;

	guard(mutex)(&kq->mutex);
	scoped_guard(spinlock_irq, &kq->lock)
		list_splice_init(&bucket->ready, &todo);

	while (count < max) {
		scoped_guard(spinlock_irq, &kq->lock) {
			kn = list_first_entry_or_null(&todo, struct knote, ready);
			if (kn)
				list_del_init(&kn->ready);
		}
		if (!kn)
			break;

		ret = knote_event(kn, &ev, event_ptr(events, count, layout));
		if (ret > 0)
			ret = put_event(&ev, events, count, layout) ?: 1;
		if (ret < 0) {
			/* Nothing is lost */
			knote_activate(kn);
			break;
		}
		if (!ret)
			continue;
		count++;
		knote_reported(kn, &ev);
	}

	kqueue_put_back(kq, bucket, &todo);
	return count ?: min(ret, 0);
}

static bool kqueue_has_event(struct kqueue *kq)
{
	struct kqueue_bucket *bucket = &kq->bucket[0];
	struct darwin_kevent ev;
	struct knote *kn;
	LIST_HEAD(todo);
	bool ret = false;

	guard(mutex)(&kq->mutex);
	scoped_guard(spinlock_irq, &kq->lock)
		list_splice_init(&bucket->ready, &todo);
	while (!ret) {
		scoped_guard(spinlock_irq, &kq->lock) {
			kn = list_first_entry_or_null(&todo, struct knote, ready);
			if (kn)
				list_del_init(&kn->ready);
		}
		if (!kn)
			break;
		ret = knote_event(kn, &ev, NULL);
		if (ret) {
			scoped_guard(spinlock_irq, &kq->lock) {
				if (list_empty(&kn->ready))
					list_add(&kn->ready, &todo);
			}
		}
	}
	kqueue_put_back(kq, bucket, &todo);
	return ret;
}

static __poll_t kqueue_poll(struct file *file, struct poll_table_struct *pt)
{
	struct kqueue *kq = file->private_data;

	poll_wait(file, &kq->wait, pt);
	return kqueue_has_event(kq) ? EPOLLIN | EPOLLRDNORM : 0;
}

void kqueue_drop_all(struct kqueue *kq)
{
	struct hlist_node *next;
	struct knote *kn;
	int bucket;

	guard(mutex)(&kq->mutex);
	hash_for_each_safe(kq->knotes, bucket, next, kn, hash)
		knote_drop(kn);
}

static int kqueue_release(struct inode *inode, struct file *file)
{
	struct kqueue *kq = file->private_data;

	scoped_guard(mutex, &kq->process->lock)
		list_del_init(&kq->link);
	kqueue_drop_all(kq);
	darwin_process_put(kq->process);
	kfree(kq);
	return 0;
}

static const struct file_operations kqueue_fops = {
	.owner		= THIS_MODULE,
	.release	= kqueue_release,
	.poll		= kqueue_poll,
	.llseek		= noop_llseek,
};

bool is_file_kqueue(struct file *file)
{
	return file->f_op == &kqueue_fops;
}

struct kqueue *kqueue_alloc(struct darwin_process *process, enum kqueue_kind kind,
			    unsigned int nr_buckets)
{
	struct kqueue *kq = kzalloc_flex(*kq, bucket, nr_buckets, GFP_KERNEL_ACCOUNT);

	if (!kq)
		return NULL;
	kq->nr_buckets = nr_buckets;
	kq->process = process;
	kq->kind = kind;
	mutex_init(&kq->mutex);
	hash_init(kq->knotes);
	spin_lock_init(&kq->lock);
	init_waitqueue_head(&kq->wait);
	for (int i = 0; i < nr_buckets; i++) {
		kq->bucket[i].kq = kq;
		INIT_LIST_HEAD(&kq->bucket[i].ready);
		INIT_LIST_HEAD(&kq->bucket[i].request.link);
	}
	return kq;
}

s64 darwin_kqueue(struct darwin_call *call)
{
	struct darwin_process *process = darwin_process_get();
	struct kqueue *kq;
	int fd;

	if (!process)
		return -ENOMEM;
	kq = kqueue_alloc(process, KQUEUE_FILE, 1);
	if (!kq) {
		darwin_process_put(process);
		return -ENOMEM;
	}

	/* First, as another thread can close the descriptor as soon as it exists */
	scoped_guard(mutex, &process->lock)
		list_add(&kq->link, &process->kqueues);

	fd = anon_inode_getfd("[kqueue]", &kqueue_fops, kq, O_RDWR);
	if (fd < 0) {
		scoped_guard(mutex, &process->lock)
			list_del(&kq->link);
		darwin_process_put(process);
		kfree(kq);
	}
	return fd;
}

/* Drop what watches a descriptor that no longer is the same file */
void darwin_kqueue_fd_closed(int fd)
{
	struct darwin_process *process = smp_load_acquire(&current->signal->darwin);
	struct kqueue *kq, *next_kq;
	struct hlist_node *next;
	struct knote *kn;

	if (!process || list_empty_careful(&process->kqueues))
		return;

	guard(mutex)(&process->lock);
	list_for_each_entry_safe(kq, next_kq, &process->kqueues, link) {
		mutex_lock(&kq->mutex);
		hash_for_each_possible_safe(kq->knotes, kn, next, hash, (u64)fd) {
			if (!kn->filter->is_fd || kn->want.ident != fd || knote_has_fd(kn))
				continue;
			if (DARWIN_MACOS11 && kn->tell_vanished) {
				kn->filter->detach(kn);
				kn->filter = &quiet_filter;
				if (!kn->last)
					kn->last = DARWIN_EV_VANISHED;
				knote_activate(kn);
			} else {
				knote_drop(kn);
			}
		}
		mutex_unlock(&kq->mutex);
		if (DARWIN_MACOS11 && kq->kind == KQUEUE_WORKLOOP)
			workloop_free_unused(kq);
	}
}

/*
 * The program is gone. A kqueue can outlive it in a child process, but it has no
 * use there, and must not hold on to files or ports.
 */
void darwin_kqueue_release(struct darwin_process *process)
{
	struct kqueue *kq, *next;

	guard(mutex)(&process->lock);
	list_for_each_entry_safe(kq, next, &process->kqueues, link) {
		list_del_init(&kq->link);
		kqueue_drop_all(kq);
		if (DARWIN_MACOS11 && kq->kind != KQUEUE_FILE)
			kqueue_release_pool(kq);
	}
}

int kqueue_get_timeout(u64 uaddr, bool abi32, ktime_t *end)
{
	const void __user *from = (const void __user *)(unsigned long)uaddr;
	struct timespec64 ts;
	s32 ts32[2];
	s64 ts64[2];

	if (abi32) {
		if (copy_from_user(ts32, from, sizeof(ts32)))
			return -EFAULT;
		ts = (struct timespec64) { ts32[0], ts32[1] };
	} else {
		if (copy_from_user(ts64, from, sizeof(ts64)))
			return -EFAULT;
		ts = (struct timespec64) { ts64[0], ts64[1] };
	}
	if (!timespec64_valid(&ts))
		return -EINVAL;
	*end = timespec64_to_ktime(ts);
	if (*end)
		*end = ktime_add_safe(ktime_get(), *end);
	return 0;
}

/* Apply the changes. Returns the number of events that tell their result. */
int kqueue_change_all(struct kqueue *kq, u64 changes, int nr_changes, u64 events, int nr_events,
		      enum kevent_layout layout, struct workloop_wait *wait)
{
	struct darwin_kevent change;
	int count = 0, ret;

	for (int i = 0; i < nr_changes; i++) {
		bool may_wait = wait && i == nr_changes - 1 && count < nr_events;

		ret = get_event(&change, changes, i, layout);
		if (ret)
			return ret;
		change.flags &= ~DARWIN_EV_SYSFLAGS;
		ret = kqueue_change(kq, &change, may_wait ? wait : NULL);
		if (DARWIN_MACOS11 && !ret && may_wait && wait->kn)
			ret = workloop_wait(wait, kq);
		if (!ret && !(change.flags & DARWIN_EV_RECEIPT))
			continue;
		if (count >= nr_events) {
			if (ret)
				return ret;
			continue;
		}
		if (DARWIN_MACOS11)
			change.flags |= DARWIN_EV_ERROR;
		else
			change.flags = DARWIN_EV_ERROR;
		change.data = ret ? darwin_errno(-ret) : 0;
		ret = put_event(&change, events, count++, layout);
		if (ret)
			return ret;
		cond_resched();
	}
	return count;
}

/* Wait for events until @end, which is 0 not to wait. Returns their number. */
int kqueue_wait(struct kqueue *kq, struct kqueue_bucket *bucket, u64 events, int max,
		enum kevent_layout layout, ktime_t end)
{
	int ret;

	for (;;) {
		DEFINE_WAIT(wait);
		bool expired = false;

		ret = kqueue_scan(kq, bucket, events, max, layout);
		if (ret || !end)
			return ret;

		prepare_to_wait(&kq->wait, &wait, TASK_INTERRUPTIBLE | TASK_FREEZABLE);
		if (signal_pending(current))
			ret = -EINTR;
		else if (list_empty_careful(&bucket->ready))
			expired = !schedule_hrtimeout_range(end == KTIME_MAX ? NULL : &end,
							    current->timer_slack_ns,
							    HRTIMER_MODE_ABS);
		finish_wait(&kq->wait, &wait);
		if (ret)
			return ret;
		if (expired)
			end = 0;	/* a last look */
	}
}

/* The queue that a descriptor is for, or NULL */
struct kqueue *kqueue_from_file(struct file *file)
{
	struct kqueue *kq;

	if (!file || !is_file_kqueue(file))
		return NULL;
	kq = file->private_data;
	/* On BSD, a child does not have the descriptors of its parent */
	return kq->process == current->signal->darwin ? kq : NULL;
}

s64 darwin_kevent(struct darwin_call *call)
{
	enum kevent_layout layout = call->abi32 ? KEVENT_32 : KEVENT_64;
	CLASS(fd, f)(call->args[0]);
	int nevents = call->args[4], ret;
	ktime_t end = KTIME_MAX;
	struct kqueue *kq = kqueue_from_file(fd_file(f));

	if (!kq)
		return -EBADF;
	if (nevents < 0)
		return -EINVAL;

	if (call->args[5]) {
		ret = kqueue_get_timeout(call->args[5], call->abi32, &end);
		if (ret)
			return ret;
	}

	ret = kqueue_change_all(kq, call->args[1], call->args[2], call->args[3], nevents,
				layout, NULL);
	if (ret || !nevents)
		return ret;
	return kqueue_wait(kq, &kq->bucket[0], call->args[3], nevents, layout, end);
}
