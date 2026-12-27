/* SPDX-License-Identifier: GPL-2.0 */
/* What the event queues of kqueue.c and the ones of the thread pool share */
#ifndef _KERNEL_DARWIN_KQUEUE_H
#define _KERNEL_DARWIN_KQUEUE_H

#include <linux/hashtable.h>
#include <linux/hrtimer.h>

#include "internal.h"

enum kqueue_kind {
	KQUEUE_FILE,		/* has a descriptor */
	KQUEUE_POOL,		/* the one of the thread pool, with a bucket by priority */
	KQUEUE_WORKLOOP,	/* one of many, for a serial queue of the program */
};

/* A thread of the pool takes the events of one of these */
struct kqueue_bucket {
	struct kqueue			*kq;
	struct list_head		ready;
	struct darwin_thread_request	request;
};

struct kqueue {
	struct darwin_process	*process;
	struct list_head	link;		/* in process->kqueues */
	struct mutex		mutex;		/* protects the knotes */
	DECLARE_HASHTABLE(knotes, 6);
	spinlock_t		lock;		/* protects the ready lists */
	wait_queue_head_t	wait;
	enum kqueue_kind	kind;
	/* The rest is for those without a descriptor */
	unsigned int		nr_knotes;
	unsigned int		users;		/* protected by process->lock */
	u64			id;
	struct pid		*owner;		/* the thread that runs the serial queue */
	struct knote		*thread_request;
	bool			overcommit;	/* that one asks for more than the processors */
	unsigned int		nr_buckets;
	struct kqueue_bucket	bucket[] __counted_by(nr_buckets);
};

struct filter {
	bool	is_fd;
	int	(*attach)(struct knote *kn);
	void	(*detach)(struct knote *kn);
	/* The knote exists already and has new values. Optional. */
	int	(*touch)(struct knote *kn, const struct darwin_kevent *change);
	/*
	 * Complete @ev and return 1 if there is an event, 0 if not. @scratch is
	 * a place for an int in user memory, or NULL to only have the answer,
	 * which must leave the state as it is.
	 */
	int	(*event)(struct knote *kn, struct darwin_kevent *ev,
			 int __user *scratch);
	/* The event has been reported */
	void	(*done)(struct knote *kn);
};

/* A thread that waits for its turn in a serial queue */
struct workloop_wait {
	struct task_struct	*task;
	struct knote		*kn;		/* set if it has to wait */
	bool			woken;
};

struct knote {
	struct hlist_node	hash;
	struct list_head	ready;
	struct kqueue		*kq;
	struct kqueue_bucket	*bucket;
	const struct filter	*filter;
	/* The values given by the program */
	struct darwin_kevent	want;
	bool			disabled;	/* changes with kq->lock */
	bool			tell_vanished;	/* when the source goes away */
	/* DARWIN_EV_VANISHED or DARWIN_EV_DELETE: only that remains to be told */
	u16			last;
	union {
		struct {
			struct file		*file;
			struct list_head	waits;
			__poll_t		mask;
			bool			failed;
		} fd;
		struct {
			struct hrtimer		timer;
			ktime_t			period;
			bool			expired;
		} timer;
		struct {
			struct pid		*pid;
			struct wait_queue_entry	wait;
			int			status;
			bool			exited;
			atomic_t		notes;
			u32			reported;
		} proc;
		struct {
			struct pid		*pid;
			struct wait_queue_entry	wait;
			u32			sig;	/* Linux number */
			atomic_t		count;
			int			reported;
		} signal;
		struct {
			const struct darwin_mach_ops *ops;
			void			*set;
			struct wait_queue_entry	wait;
		} mach;
		struct {
			bool			triggered;
		} user;
		struct {
			bool			triggered;
			struct task_struct	*thread;	/* only to compare */
			struct workloop_wait	*wait;
		} loop;
	};
};

/* How events are in user space */
enum kevent_layout {
	KEVENT_32,
	KEVENT_64,
	KEVENT_64_EXT,
	KEVENT_QOS,
};

struct kqueue *kqueue_alloc(struct darwin_process *process, enum kqueue_kind kind,
			    unsigned int nr_buckets);
void kqueue_drop_all(struct kqueue *kq);
int kqueue_change_all(struct kqueue *kq, u64 changes, int nr_changes, u64 events, int nr_events,
		      enum kevent_layout layout, struct workloop_wait *wait);
int kqueue_wait(struct kqueue *kq, struct kqueue_bucket *bucket, u64 events, int max,
		enum kevent_layout layout, ktime_t end);
int kqueue_get_timeout(u64 uaddr, bool abi32, ktime_t *end);
struct kqueue *kqueue_from_file(struct file *file);
int kqueue_scan(struct kqueue *kq, struct kqueue_bucket *bucket, u64 events, int max,
		enum kevent_layout layout);

struct knote *knote_find(struct kqueue *kq, const struct darwin_kevent *change);
struct knote *knote_alloc(struct kqueue *kq, const struct filter *filter,
			  const struct darwin_kevent *change);
void knote_insert(struct knote *kn);
void knote_set_disabled(struct knote *kn, bool disabled);
void knote_set_priority(struct knote *kn, u32 priority);
void knote_activate(struct knote *kn);
void knote_drop(struct knote *kn);

/* workloop.c */
void kqueue_request_thread(struct kqueue_bucket *bucket);
int workloop_change(struct kqueue *kq, struct darwin_kevent *change, struct workloop_wait *wait);
int workloop_wait(struct workloop_wait *wait, struct kqueue *kq);
void workloop_free_unused(struct kqueue *kq);
void kqueue_release_pool(struct kqueue *kq);

#endif /* _KERNEL_DARWIN_KQUEUE_H */
