/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _DARWIN_MACH_INTERNAL_H
#define _DARWIN_MACH_INTERNAL_H

#include <linux/idr.h>
#include <linux/init.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/rbtree.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/uidgid.h>
#include <linux/wait.h>
#include <linux/xarray.h>

#ifdef CONFIG_X86
#include <asm/syscall.h>
#endif

#include "abi.h"

struct darwin_stop;
struct file;
struct mach_timer;
struct pid;
struct pt_regs;
struct signal_struct;

/* Names in a space, and kernel objects a space owns: a limit on each */
#define MACH_SPACE_MAX		65536
/* Inline part of a message, and all of its out-of-line memory */
#define MACH_MSG_SIZE_MAX	(1U << 20)
#define MACH_MSG_OOL_MAX	(64U << 20)
/* Ports in one array */
#define MACH_MSG_PORTS_MAX	MACH_SPACE_MAX

/* Is the current process a 64-bit program, going by how it made the trap? */
static inline bool mach_is_64bit(void)
{
#ifdef CONFIG_X86
	return !in_ia32_syscall();
#else
	return true;
#endif
}

/* arch-*.c */
#define MACH_TRAP_ARGS_MAX	8
bool mach_trap_args(struct pt_regs *regs, unsigned long *args, unsigned int count);
void mach_cpu_type(u32 *type, u32 *subtype);

#define MACH_WAIT_STATE		(TASK_INTERRUPTIBLE | TASK_FREEZABLE)

enum mach_port_kind {
	MACH_PORT_QUEUE,	/* Receive right in user space, or in transit */
	MACH_PORT_SET,		/* Receives what comes to its members */
	/* Kernel objects. A message sent to one is a request to the kernel. */
	MACH_PORT_TASK,
	MACH_PORT_THREAD,
	MACH_PORT_HOST,
	MACH_PORT_CLOCK,
	MACH_PORT_SEMAPHORE,
	MACH_PORT_SESSION,	/* Of audit: only something to show */
	MACH_PORT_MEMORY,	/* A memory object, which never changes */
	MACH_PORT_TASK_NAME,	/* Tells which task it is, without control of it */
	MACH_PORT_FILE,		/* An open file, to be sent in a message */
	MACH_PORT_VOUCHER,	/* On whose behalf something is done: see fast.c */
	/* What there is of IOKit: the way in, the root of all and of power management */
	MACH_PORT_IO_MASTER,
	MACH_PORT_IO_ROOT,
	MACH_PORT_IO_POWER,
	MACH_PORT_IO_CONNECT,	/* An open service */
	MACH_PORT_IO_NOTIFY,	/* A notification that never comes */
	MACH_PORT_IO_ITERATOR,	/* On nothing */
};

/* A right outside of any space. It owns a reference on the port. */
struct mach_right {
	struct mach_port	*port;	/* May be NULL or MACH_DEAD */
	u8			type;	/* MACH_MSG_TYPE_MOVE_* or 0 */
};

struct mach_port {
	refcount_t		refs;
	enum mach_port_kind	kind;
	/* The receive right or the kernel object is gone. Never reset. */
	bool			dead;
	/* The holder of the receive right, or the owner of the kernel object */
	struct mach_space	*space;
	/* Names with a notification to send when it dies: struct mach_entry */
	struct list_head	requests;
	/* For the first two kinds */
	wait_queue_head_t	receivers;

	union {
		struct {
			/* Where the message carrying the receive right goes */
			struct mach_port	*transit;
			struct list_head	messages;
			unsigned int		nr_messages;
			unsigned int		limit;
			u32			seqno;
			/* For the receiver, who gets it in trailers */
			u64			context;
			/* The receive right is only for who knows the context */
			bool			guarded;
			bool			strict;		/* It is a secret */
			bool			immovable;	/* It stays in the space */
			wait_queue_head_t	senders;
			struct list_head	sets;		/* struct mach_member */
			struct mach_timer	*timer;
			/* Names with send rights, and such rights in transit */
			unsigned int		nr_send;
			/* Send-once rights */
			unsigned int		nr_send_once;
			/* Since the receiver got it */
			u32			make_send_count;
			/* Send-once rights, for when these events happen */
			struct mach_right	no_senders;
			struct mach_right	destroyed;
		};
		/* The first member is the next to be received from */
		struct list_head	members;		/* struct mach_member */
		struct {
			struct list_head	object;	/* In the space, or all sessions */
			union {
				struct {
					struct file	*file;
					u64		offset;
					u64		size;
					u32		prot;	/* The most it gives */
					u32		data;	/* Its place in the page */
				} memory;
				struct {
					struct pid		*thread;
					unsigned int		suspended;
					struct darwin_stop	*stop;	/* If it is */
				};
				unsigned int	clock;
				struct file	*file;
				s32		session;
				struct {
					spinlock_t		lock;
					bool			terminated;
					int			count;
					struct list_head	waiters;
				} sem;
			};
		};
	};
};

/* That a port is in a set. It goes away with either of them. */
struct mach_member {
	struct mach_port	*port;
	struct mach_port	*set;
	struct list_head	in_port;
	struct list_head	in_set;
};

#define MACH_DEAD	((struct mach_port *)ERR_PTR(-EPIPE))

static inline bool mach_right_valid(const struct mach_right *right)
{
	return !IS_ERR_OR_NULL(right->port);
}

/*
 * What a name stands for. A process has a single name for the receive right
 * and the send rights of a port, and one for each send-once right.
 */
struct mach_entry {
	struct rb_node		node;	/* Not for send-once rights, dead names */
	struct mach_port	*port;	/* NULL for a dead name */
	u32			name;
	bool			has_index;	/* Not if its index was in use */
	u32			type;	/* MACH_PORT_TYPE_* */
	u32			urefs;	/* Send rights or dead name */
	/* A send-once right, for when the port dies or the name goes away */
	struct mach_right	notify;
	struct list_head	request;	/* In the port, if there is one */
	/* It is also for when the queue is no longer full */
	bool			send_possible;
	bool			armed;
};

/* The port names of a process, and the kernel objects it owns */
struct mach_space {
	struct hlist_node	hash;
	struct signal_struct	*key;
	struct xarray		names;
	struct rb_root		by_port;
	unsigned int		nr_names;
	/*
	 * The high bits of a name, which programs use as the index of an array:
	 * the lowest ones are used first. The low bits tell its uses apart.
	 */
	struct ida		indexes;
	struct xarray		generations;
	struct list_head	objects;
	unsigned int		nr_objects;
	struct mach_port	*task;
	struct mach_port	*task_name;	/* NULL until it is asked for */
	struct mach_right	bootstrap;
	struct mach_right	special[NR_TASK_SPECIAL_PORTS];
	/* Whom to tell that the time was set, by kind of notification */
	struct mach_right	calendar[HOST_NOTIFY_TYPE_MAX + 1];
	struct mach_right	registered[TASK_PORT_REGISTER_MAX];
};

struct mach_descriptor {
	struct mach_right	right;	/* Of a port descriptor */
	struct mach_right	*ports;	/* Of an array of ports */
	/* Copy of out-of-line memory. For an array of ports, their names. */
	void			*data;
	u64			address;	/* In user space */
	u32			size;		/* In bytes, or a number of ports */
	u32			name;
	u8			deallocate;
	u8			copy;
	u8			disposition;
	u8			type;
};

/* A right in the descriptor itself */
static inline bool mach_descriptor_is_port(const struct mach_descriptor *desc)
{
	return desc->type == MACH_MSG_PORT_DESCRIPTOR ||
	       desc->type == MACH_MSG_GUARDED_PORT_DESCRIPTOR;
}

/* The rights in a descriptor, whatever its type is */
static inline struct mach_right *mach_descriptor_rights(struct mach_descriptor *desc,
							unsigned int *count)
{
	if (mach_descriptor_is_port(desc)) {
		*count = 1;
		return &desc->right;
	}
	*count = desc->ports ? desc->size : 0;
	return desc->ports;
}

struct mach_message {
	struct list_head	node;
	struct mach_right	dest;
	struct mach_right	reply;
	struct mach_right	voucher;
	/* Sender, if not the kernel */
	struct pid		*pid;
	kuid_t			uid, euid;
	kgid_t			gid, egid;
	u32			auid;	/* For audit, as is the session */
	s32			asid;
	u32			pid_version;
	/* From the port, when it is received */
	u32			name;
	u32			seqno;
	u64			context;
	unsigned int		nr_descriptors;
	struct mach_descriptor	*descriptors;
	bool			msg2;	/* Sent by mach_msg2_trap() */
	/* What goes along with the message for programs that ask, with its header */
	struct mach_msg_aux_header *aux;
	/* Names and the size have no meaning in here */
	struct mach_msg_header	header;
	/* What follows the descriptors, which is the same for all programs */
	u32			*body;
	u32			body_size;
	/* What followed the header in user space */
	u32			data[];
};

/*
 * One lock for all spaces, ports, rights and queues. Dropping rights or a port
 * only puts the messages that go with them aside: mach_unlock() frees them, so
 * that ports queued in ports do not turn into recursion.
 *
 * It is not held across accesses to user memory or changes of mappings.
 */
void mach_lock(void);
void mach_unlock(void);
void mach_assert_locked(void);
/* mach_unlock() for a task about to sleep, when nothing can have been dropped */
void mach_unlock_to_sleep(void);

/* port.c: all with the lock held, unless noted */
int __init mach_port_init(void);
void mach_port_exit(void);
extern struct mach_port *mach_host_port;
extern struct mach_port *mach_clock_ports[2];
extern struct mach_port *mach_io_master_port;
extern struct mach_port *mach_io_power_port;
extern struct mach_port *mach_io_root_port;
extern struct mach_port *mach_voucher_port;

struct mach_port *mach_port_alloc(enum mach_port_kind kind);
struct mach_port *mach_port_get(struct mach_port *port);
void mach_port_put(struct mach_port *port);	/* Lock not needed */
struct mach_right mach_make_send(struct mach_port *port);
void mach_right_drop(struct mach_right *right);
/* For the destination of a message that is received */
void mach_right_used(struct mach_right *right);
void mach_message_drop(struct mach_message *msg);
void mach_descriptor_drop(struct mach_descriptor *desc);

struct mach_space *mach_space_current(void);
struct mach_space *mach_space_find(struct signal_struct *key);
struct mach_space *mach_space_create(struct signal_struct *key);
void mach_space_clean(struct mach_space *space);
void mach_space_free(struct mach_space *space);
struct mach_port *mach_object_create(struct mach_space *space, enum mach_port_kind kind);
void mach_object_destroy(struct mach_port *port);
struct mach_port *mach_session_port(s32 session);
void mach_thread_release(struct mach_port *port);
int mach_thread_suspend(struct mach_port *port);	/* Lock held */
struct mach_port *mach_thread_port(struct mach_space *space, struct pid *pid);

struct mach_entry *mach_entry_find(struct mach_space *space, u32 name);
bool mach_right_can_take(const struct mach_entry *entry, unsigned int disposition);
struct mach_right mach_right_take(struct mach_space *space, struct mach_entry *entry,
				  unsigned int disposition);
/* From the name and disposition of a program: no null or dead right */
int mach_right_copy_in(struct mach_space *space, u32 name, unsigned int disposition,
		       struct mach_right *right);
/* A name for one more right on a port that the kernel hands out, or null */
u32 mach_give_send(struct mach_space *space, struct mach_port *port);
/* These consume the right only on success */
int mach_right_insert(struct mach_space *space, struct mach_right *right, u32 *name);
int mach_right_insert_at(struct mach_space *space, struct mach_right *right, u32 name);

void mach_wake_receivers(struct mach_port *port);
struct mach_port *mach_set_next(struct mach_port *set);
/* For user space, without a trailer */
u32 mach_message_size(const struct mach_message *msg);
void mach_set_rotate(struct mach_port *set, struct mach_port *port);
int mach_set_find(struct mach_space *space, u32 name, struct mach_port **set);
int mach_set_insert(struct mach_space *space, u32 name, u32 set_name);
int mach_set_extract(struct mach_space *space, u32 name, u32 set_name);
int mach_set_move(struct mach_space *space, u32 name, u32 set_name);
int mach_set_members(struct mach_space *space, u32 set_name, u32 **names, u32 *count);
u32 mach_port_name(struct mach_space *space, struct mach_port *port);

int mach_port_allocate(struct mach_space *space, u32 right, u32 *name);
int mach_port_destroy(struct mach_space *space, u32 name);
int mach_port_deallocate(struct mach_space *space, u32 name);
int mach_port_type(struct mach_space *space, u32 name, u32 *type);
int mach_port_get_refs(struct mach_space *space, u32 name, u32 right, u32 *refs);
struct mach_port *mach_port_find_receive(struct mach_space *space, u32 name, int *err);
int mach_port_request_notification(struct mach_space *space, u32 name, u32 id, u32 sync,
				   struct mach_right *notify, struct mach_right *previous);
void mach_arm_send_possible(struct mach_entry *entry);
void mach_notify_send_possible(struct mach_port *port);
int mach_port_mod_refs(struct mach_space *space, u32 name, u32 right, s32 delta);
int mach_port_construct(struct mach_space *space, const struct mach_port_options *options,
			u64 context, u32 *name);
int mach_port_destruct(struct mach_space *space, u32 name, s32 srdelta, u64 guard);
void mach_port_set_guard(struct mach_port *port, u64 guard, u64 flags);
int mach_port_guard(struct mach_space *space, u32 name, u64 guard, u64 flags);
int mach_port_unguard(struct mach_space *space, u32 name, u64 guard);
int mach_port_assert_guard(struct mach_space *space, u32 name, u64 guard);
int mach_port_swap_guard(struct mach_space *space, u32 name, u64 old, u64 guard);
/* @count is the room at @info in words, and then what is used */
int mach_port_get_attributes(struct mach_space *space, u32 name, u32 flavor, u32 *info,
			     u32 *count);

/* message.c */
bool mach_is_circular(struct mach_port *port, struct mach_port *dest);
bool mach_port_is_full(const struct mach_port *port);
/* As the traps have them */
u32 mach_msg(struct mach_space *space, const unsigned long *args);
u32 mach_msg2(struct mach_space *space, const unsigned long *args);
struct mach_message *mach_message_alloc(u32 body_size, gfp_t gfp);
void mach_message_free(struct mach_message *msg);	/* Its rights are gone */
void mach_message_queue(struct mach_message *msg);	/* Lock held */

/* service.c: consumes the request */
void mach_service(struct mach_space *space, struct mach_message *request);

/* fast.c */
u32 mach_fast_trap(struct mach_space *space, unsigned int nr, const unsigned long *args);

/* main.c */
enum {
	TRAP_VM_ALLOCATE		= 10,
	TRAP_VM_PURGABLE_CONTROL	= 11,
	TRAP_VM_DEALLOCATE		= 12,
	TRAP_DYLD_NOTIFY_GET		= 13,
	TRAP_VM_PROTECT			= 14,
	TRAP_VM_MAP			= 15,
	TRAP_PORT_ALLOCATE		= 16,
	TRAP_PORT_DEALLOCATE		= 18,
	TRAP_PORT_MOD_REFS		= 19,
	TRAP_PORT_MOVE_MEMBER		= 20,
	TRAP_PORT_INSERT_RIGHT		= 21,
	TRAP_PORT_INSERT_MEMBER		= 22,
	TRAP_PORT_EXTRACT_MEMBER	= 23,
	TRAP_PORT_CONSTRUCT		= 24,
	TRAP_PORT_DESTRUCT		= 25,
	TRAP_PORT_GET_ATTRIBUTES	= 40,
	TRAP_PORT_GUARD			= 41,
	TRAP_PORT_UNGUARD		= 42,
	TRAP_GENERATE_ACTIVITY_ID	= 43,
	TRAP_THREAD_GET_SPECIAL_REPLY_PORT = 50,
	TRAP_HOST_CREATE_VOUCHER	= 70,
	TRAP_VOUCHER_EXTRACT_RECIPE	= 72,
	TRAP_PORT_TYPE			= 76,
	TRAP_PORT_REQUEST_NOTIFICATION	= 77,
	TRAP_EXCLAVES_CTL		= 88,
	TRAP_MK_TIMER_ARM_LEEWAY	= 95,
};

/* The space of the task that @name is for, or NULL. Lock held. */
struct mach_space *mach_task_space(struct mach_space *space, u32 name);
/* Hold off exec in @task, if the current process can control it */
bool mach_control_begin(struct task_struct *task);
void mach_control_end(struct task_struct *task);

/* memory.c */
/* @port is the task that has the memory */
int mach_memory_create(struct mach_space *space, struct mach_port *port, u64 *size, u64 offset,
		       u32 permission, struct mach_right *parent, struct mach_right *result);
int mach_memory_deallocate(struct mach_space *space, struct mach_port *port, u64 address, u64 size);
/* The tasks can be other processes. Without @memory, this gives zeroes. */
int mach_memory_map(struct mach_space *space, struct mach_port *task, struct mach_port *memory,
		    u64 *address, u64 size, u64 mask, u32 flags, u64 offset, bool copy,
		    u32 prot, u32 max_prot, u32 inherit);
/* What is at @from in the task @source, or a copy, also goes in the task @target */
int mach_memory_remap(struct mach_space *space, struct mach_port *target, u64 *address, u64 size,
		      u64 mask, u32 flags, struct mach_port *source, u64 from, bool copy,
		      u32 *prot, u32 *max_prot, u32 inherit);

/* info.c: @count is the room at @info in words, and then what is used */
int mach_host_statistics(u32 flavor, bool wide, u32 *info, u32 *count);
int mach_task_info(u32 flavor, u32 *info, u32 *count);
int mach_thread_info(struct mach_port *port, u32 flavor, u32 *info, u32 *count);

/* vm.c: on the current process */
int mach_vm_error(long err);
bool mach_page_range(u64 address, u64 size, unsigned long *start, unsigned long *len);
int mach_vm_purgable(u64 address, u32 control, u32 *state);
int mach_vm_allocate(u64 *address, u64 size, u32 flags);
int mach_vm_deallocate(u64 address, u64 size);
int mach_vm_copy(u64 from, u64 size, u64 to);
/* The caller frees the copy, which is NULL without a size */
int mach_vm_read(u64 address, u64 size, void **copy);
int mach_vm_msync(u64 address, u64 size, u32 flags);
/* What is at @address or after it. @count is the room at @info, and then what is used. */
int mach_vm_region(u64 *address, u64 *size, u32 flavor, u32 *info, u32 *count);
int mach_vm_inherit(u64 address, u64 size, u32 inherit);
int mach_vm_protect(u64 address, u64 size, bool set_maximum, u32 prot);
/* Zeroes if @file is NULL */
int mach_vm_map(u64 *address, u64 size, u64 mask, u32 flags, u32 prot, u32 inherit,
		struct file *file, u64 offset, bool copy);

/* timer.c */
int __init mach_timer_init(void);
void mach_timer_exit(void);
void mach_timer_stop(struct mach_timer *timer);	/* Lock held */
u32 mach_timer_create(struct mach_space *space);
int mach_timer_destroy(struct mach_space *space, u32 name);
int mach_timer_arm(struct mach_space *space, u32 name, u64 deadline);
int mach_timer_cancel(struct mach_space *space, u32 name, u64 __user *result);
int mach_wait_until(u64 deadline);

/* semaphore.c */
void mach_semaphore_init(struct mach_port *port, int count);
void mach_semaphore_terminate(struct mach_port *port);
int mach_semaphore_signal(struct mach_space *space, u32 name, bool all);
/* No timeout if @timeout is NULL, no semaphore to signal if @signal is NULL */
int mach_semaphore_wait(struct mach_space *space, u32 name, const u32 *signal,
			const ktime_t *timeout);

#endif /* _DARWIN_MACH_INTERNAL_H */
