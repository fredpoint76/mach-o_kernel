// SPDX-License-Identifier: GPL-2.0
/*
 * Requests to the kernel: messages sent to the port of a kernel object.
 *
 * The layout of requests and replies is the one that the interface generator
 * of Mach gives them, for these definitions: mach_host 200, clock 1000, iokit 2800,
 * mach_port 3200, task 3400, thread_act 3600, vm_map 3800 and mach_vm 4800. The
 * reply is on its way before the send returns.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/darwin.h>
#include <linux/cpumask.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/param.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/topology.h>

#include "internal.h"

/* The size of an array, and the largest there is */
#define MAX_RESULTS	(1 + MAX(DARWIN_THREAD_STATE_MAX, TASK_VM_INFO_REV6_COUNT))

/* The reference has 64-bit values */
#define IO_ADD_NOTIFICATION_64 2868
#define IO_ADD_INTEREST_64 2869
#define IO_GET_PROPERTY_RECURSIVELY 2855
#define IO_STRING_MAX	512
#define IO_NAME_MAX	128
#define IO_ASYNC_REF_MAX 8
#define HOST_STATISTICS_64 219
#define VM_REGION_64	3824	/* So does that of the information */
#define VM_MAP_64	3826	/* The offset has 64 bits */

struct call {
	u32			id;
	struct mach_space	*space;
	struct mach_port	*port;
	const u32		*args;
	unsigned int		nr_args;
	bool			msg2;	/* The request is from macOS 13 or later */
	/* In the request: a right, or an array of them */
	struct mach_right	*right;
	unsigned int		nr_rights;
	/* What the reply has, if there is no error */
	enum {
		REPLY_RESULTS,
		REPLY_RIGHT,	/* And the results, if there are any */
		REPLY_PORTS,	/* An array of rights, and its size */
		REPLY_RIGHTS,	/* The same rights one by one, and nothing else */
		REPLY_NAMES,	/* An array of names, and its size */
		REPLY_BYTES,	/* An array of bytes, and its size */
		REPLY_HANDLERS,	/* No port, for the exceptions in results[0] */
	}			reply;
	u32			results[MAX_RESULTS];
	unsigned int		nr_results;
	struct mach_right	result;
	struct mach_right	*ports;
	u32			*names;
	void			*bytes;
	u32			count;
};

static void set_result(struct call *call, u32 value)
{
	call->results[call->nr_results++] = value;
}

static u64 arg64(const struct call *call, unsigned int i)
{
	return call->args[i] | (u64)call->args[i + 1] << 32;
}

static void set_right(struct call *call, struct mach_port *port)
{
	call->reply = REPLY_RIGHT;
	call->result = (struct mach_right){ .type = MACH_MSG_TYPE_MOVE_SEND };
	if (port)
		call->result = mach_make_send(port);
}

/* An array of @count words is there already, for its size to come first */
static int set_info(struct call *call, u32 count, int ret)
{
	call->results[0] = count;
	call->nr_results = 1 + count;
	return ret;
}

/* Host and clock */

/* This is for the port that only the superuser has, which there is none of */
static int host_get_host_port(struct call *call)
{
	return KERN_INVALID_ARGUMENT;
}

/*
 * kind of notification. Linux does not tell when the time is set, so the message
 * never comes: what waits for a date is only late or early then.
 */
static int host_request_notification(struct call *call)
{
	if (!mach_right_valid(call->right))
		return KERN_INVALID_CAPABILITY;
	if (call->args[0] > HOST_NOTIFY_TYPE_MAX)
		return KERN_INVALID_ARGUMENT;
	if (call->right->type != MACH_MSG_TYPE_MOVE_SEND_ONCE)
		return MIG_BAD_ARGUMENTS;
	if (call->right->port->kind != MACH_PORT_QUEUE)
		return KERN_FAILURE;
	mach_lock();
	if (mach_right_valid(&call->space->calendar[call->args[0]])) {
		mach_unlock();
		return KERN_FAILURE;
	}
	swap(call->space->calendar[call->args[0]], *call->right);
	mach_unlock();
	return KERN_SUCCESS;
}

static int host_info(struct call *call)
{
	static const u32 priorities[] = { 80, 80, 64, 31, 0, 0, 0, 79 };
	unsigned int cpu, cores = 0, cpus = num_online_cpus(), i, max = call->args[1];
	u64 memory = (u64)totalram_pages() << PAGE_SHIFT;
	u32 type, subtype;

	set_result(call, 0);
	switch (call->args[0]) {
	case HOST_BASIC_INFO:
		if (max < HOST_BASIC_INFO_OLD_COUNT)
			return KERN_FAILURE;
		cpus_read_lock();
		for_each_online_cpu(cpu)
			cores += cpu == cpumask_first(topology_sibling_cpumask(cpu));
		cpus_read_unlock();
		set_result(call, num_possible_cpus());
		set_result(call, cpus);
		/* The field has 32 bits: XNU stops at 2 GB */
		set_result(call, min_t(u64, memory, SZ_2G));
		mach_cpu_type(&type, &subtype);
		set_result(call, type);
		set_result(call, subtype);
		if (max < 12)
			break;
		set_result(call, cpus > cores ? CPU_THREADTYPE_INTEL_HTT : CPU_THREADTYPE_NONE);
		set_result(call, cores);
		set_result(call, cores);
		set_result(call, cpus);
		set_result(call, num_possible_cpus());
		set_result(call, lower_32_bits(memory));
		set_result(call, upper_32_bits(memory));
		break;
	case HOST_SCHED_INFO:
		if (max < 2)
			return KERN_FAILURE;
		/* Shortest timeout and time slice, in ms */
		set_result(call, 10);
		set_result(call, 10);
		break;
	case HOST_PRIORITY_INFO:
		if (max < ARRAY_SIZE(priorities))
			return KERN_FAILURE;
		for (i = 0; i < ARRAY_SIZE(priorities); i++)
			set_result(call, priorities[i]);
		break;
	case HOST_SEMAPHORE_TRAPS:
	case HOST_MACH_MSG_TRAP:
		/* There is nothing to tell but that these traps exist */
		break;
	default:
		return KERN_INVALID_ARGUMENT;
	}
	call->results[0] = call->nr_results - 1;
	return KERN_SUCCESS;
}

/* flavor, room for the information */
static int host_statistics(struct call *call)
{
	u32 count = call->args[1];
	int ret;

	ret = mach_host_statistics(call->args[0], call->id == HOST_STATISTICS_64,
				   call->results + 1, &count);
	return set_info(call, count, ret);
}

static int host_page_size(struct call *call)
{
	set_result(call, PAGE_SIZE);
	return KERN_SUCCESS;
}

static int host_get_clock_service(struct call *call)
{
	if (call->args[0] >= ARRAY_SIZE(mach_clock_ports))
		return KERN_INVALID_ARGUMENT;
	set_right(call, mach_clock_ports[call->args[0]]);
	return KERN_SUCCESS;
}

static int clock_get_time(struct call *call)
{
	struct timespec64 now;

	if (call->port->clock == CALENDAR_CLOCK)
		ktime_get_real_ts64(&now);
	else
		ktime_get_ts64(&now);
	set_result(call, now.tv_sec);
	set_result(call, now.tv_nsec);
	return KERN_SUCCESS;
}

/* Port names */

static int port_type(struct call *call)
{
	u32 type = 0;
	int ret;

	mach_lock();
	ret = mach_port_type(call->space, call->args[0], &type);
	mach_unlock();
	set_result(call, type);
	return ret;
}

static int port_allocate(struct call *call)
{
	u32 name = MACH_PORT_NULL;
	int ret;

	mach_lock();
	ret = mach_port_allocate(call->space, call->args[0], &name);
	mach_unlock();
	set_result(call, name);
	return ret;
}

static int port_destroy(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_port_destroy(call->space, call->args[0]);
	mach_unlock();
	return ret;
}

static int port_deallocate(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_port_deallocate(call->space, call->args[0]);
	mach_unlock();
	return ret;
}

static int port_get_refs(struct call *call)
{
	u32 refs = 0;
	int ret;

	mach_lock();
	ret = mach_port_get_refs(call->space, call->args[0], call->args[1], &refs);
	mach_unlock();
	set_result(call, refs);
	return ret;
}

static int port_mod_refs(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_port_mod_refs(call->space, call->args[0], call->args[1], call->args[2]);
	mach_unlock();
	return ret;
}

/* name, flavor, room for the information */
static int port_get_attributes(struct call *call)
{
	u32 count = call->args[2];
	int ret;

	mach_lock();
	ret = mach_port_get_attributes(call->space, call->args[0], call->args[1],
				       call->results + 1, &count);
	mach_unlock();
	return set_info(call, count, ret);
}

/* name, flavor, size of the information, information */
static int port_set_attributes(struct call *call)
{
	struct mach_port *port;
	int ret;

	switch (call->args[1]) {
	case MACH_PORT_LIMITS_INFO:
		break;
	case MACH_PORT_TEMPOWNER:
	case MACH_PORT_IMPORTANCE_RECEIVER:
	case MACH_PORT_DENAP_RECEIVER:
		/* How messages change the priority of who gets them: they don't here */
		mach_lock();
		mach_port_find_receive(call->space, call->args[0], &ret);
		mach_unlock();
		return ret;
	default:
		return KERN_INVALID_ARGUMENT;
	}
	if (!call->args[2])
		return KERN_FAILURE;
	if (call->args[3] > MACH_PORT_QLIMIT_MAX)
		return KERN_INVALID_VALUE;
	mach_lock();
	port = mach_port_find_receive(call->space, call->args[0], &ret);
	if (port) {
		port->limit = call->args[3];
		/* Each one that finds room wakes the next */
		wake_up_interruptible(&port->senders);
	}
	mach_unlock();
	return ret;
}

/* Only of ports that launchd made for a service, of which there are none */
static int port_get_service_info(struct call *call)
{
	struct mach_port *port;
	int ret;

	mach_lock();
	/* For 3240, the service comes after the connection */
	port = mach_port_find_receive(call->space, call->args[call->nr_args - 1], &ret);
	mach_unlock();
	return port ? KERN_INVALID_CAPABILITY : ret;
}

/* name, flavor, size of the information, information */
static int port_assert_attributes(struct call *call)
{
	int ret;

	if (call->args[1] != MACH_PORT_GUARD_INFO)
		return KERN_INVALID_ARGUMENT;
	if (call->args[2] < MACH_PORT_GUARD_INFO_COUNT)
		return KERN_FAILURE;
	mach_lock();
	ret = mach_port_assert_guard(call->space, call->args[0], arg64(call, 3));
	mach_unlock();
	return ret;
}

static int port_get_context(struct call *call)
{
	struct mach_port *port;
	u64 context;
	int ret;

	mach_lock();
	port = mach_port_find_receive(call->space, call->args[0], &ret);
	if (port) {
		context = port->strict ? 0 : port->context;
		set_result(call, lower_32_bits(context));
		set_result(call, upper_32_bits(context));
	}
	mach_unlock();
	return ret;
}

static int port_set_context(struct call *call)
{
	struct mach_port *port;
	int ret;

	mach_lock();
	port = mach_port_find_receive(call->space, call->args[0], &ret);
	if (port && port->strict)
		ret = KERN_INVALID_ARGUMENT;
	else if (port)
		port->context = arg64(call, 1);
	mach_unlock();
	return ret;
}

/* There is no other port that depends on it: this link is never lost */
static int port_reset_link(struct call *call)
{
	int ret;

	mach_lock();
	mach_port_find_receive(call->space, call->args[0], &ret);
	mach_unlock();
	set_result(call, false);
	return ret;
}

/* name, guard, flags */
static int port_guard_with_flags(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_port_guard(call->space, call->args[0], arg64(call, 1), arg64(call, 3));
	mach_unlock();
	return ret;
}

/* name, old guard, new guard */
static int port_swap_guard(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_port_swap_guard(call->space, call->args[0], arg64(call, 1), arg64(call, 3));
	mach_unlock();
	return ret;
}

static int set_insert_member(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_set_insert(call->space, call->args[0], call->args[1]);
	mach_unlock();
	return ret;
}

static int set_extract_member(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_set_extract(call->space, call->args[0], call->args[1]);
	mach_unlock();
	return ret;
}

static int set_move_member(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_set_move(call->space, call->args[0], call->args[1]);
	mach_unlock();
	return ret;
}

static int set_get_status(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_set_members(call->space, call->args[0], &call->names, &call->count);
	mach_unlock();
	call->reply = REPLY_NAMES;
	return ret;
}

static int port_set_mscount(struct call *call)
{
	struct mach_port *port;
	int ret;

	mach_lock();
	port = mach_port_find_receive(call->space, call->args[0], &ret);
	if (port)
		port->make_send_count = call->args[1];
	mach_unlock();
	return ret;
}

/* name, how to take the right */
static int port_extract_right(struct call *call)
{
	u32 type = call->args[1];
	int ret;

	if (type < MACH_MSG_TYPE_MOVE_RECEIVE || type > MACH_MSG_TYPE_MAKE_SEND_ONCE)
		return KERN_INVALID_VALUE;
	mach_lock();
	ret = mach_right_copy_in(call->space, call->args[0], type, &call->result);
	mach_unlock();
	call->reply = REPLY_RIGHT;
	return ret;
}

static int port_insert_right(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_right_insert_at(call->space, call->right, call->args[0]);
	mach_unlock();
	return ret;
}

/* name, id of the notification, sync */
static int port_request_notification(struct call *call)
{
	int ret;

	if (call->right->port && call->right->type != MACH_MSG_TYPE_MOVE_SEND_ONCE)
		return call->right->port == MACH_DEAD ? KERN_INVALID_CAPABILITY : MIG_BAD_ARGUMENTS;
	call->result = (struct mach_right){ .type = MACH_MSG_TYPE_MOVE_SEND_ONCE };
	mach_lock();
	ret = mach_port_request_notification(call->space, call->args[0], call->args[1],
					     call->args[2], call->right, &call->result);
	mach_unlock();
	call->reply = REPLY_RIGHT;
	return ret;
}

/* Task and thread */

static int compare_ranges(const void *a, const void *b)
{
	const struct darwin_restart_range *one = a, *two = b;

	if (one->start != two->start)
		return one->start < two->start ? -1 : 1;
	return (int)one->length - two->length;
}

/* The number of ranges, then each one: where, length and recovery, flags */
static int restartable_ranges_register(struct call *call)
{
	struct darwin_restart_range *ranges __free(kfree) = NULL;
	u32 count = call->args[0], i;
	int ret;

	if (count > TASK_RESTARTABLE_MAX || call->nr_args != 1 + count * 4)
		return MIG_BAD_ARGUMENTS;
	static_assert(sizeof(*ranges) == 16);
	ranges = kmemdup(call->args + 1, count * sizeof(*ranges), GFP_KERNEL);
	if (!ranges)
		return KERN_RESOURCE_SHORTAGE;
	sort(ranges, count, sizeof(*ranges), compare_ranges, NULL);
	for (i = 0; i < count; i++) {
		if (ranges[i].length > TASK_RESTARTABLE_OFFSET_MAX ||
		    ranges[i].recovery > TASK_RESTARTABLE_OFFSET_MAX || ranges[i].flags ||
		    ranges[i].start >= TASK_SIZE)
			return KERN_INVALID_ARGUMENT;
		if (i && ranges[i - 1].start + ranges[i - 1].length > ranges[i].start)
			return KERN_INVALID_ARGUMENT;
	}
	ret = darwin_set_restart_ranges(ranges, count);
	if (ret)
		return ret == -EOPNOTSUPP ? KERN_NOT_SUPPORTED : KERN_RESOURCE_SHORTAGE;
	return KERN_SUCCESS;
}

static int restartable_ranges_synchronize(struct call *call)
{
	return darwin_restart_threads() ? KERN_RESOURCE_SHORTAGE : KERN_SUCCESS;
}

/* Send rights that a task keeps for its children */
static int register_rights(struct call *call)
{
	struct mach_right *registered = call->space->registered;
	unsigned int i;

	for (i = 0; i < call->nr_rights; i++)
		if (call->right[i].type != MACH_MSG_TYPE_MOVE_SEND)
			return KERN_INVALID_ARGUMENT;
	mach_lock();
	for (i = 0; i < TASK_PORT_REGISTER_MAX; i++) {
		mach_right_drop(&registered[i]);
		if (i < call->nr_rights && mach_right_valid(&call->right[i]))
			swap(registered[i], call->right[i]);
	}
	mach_unlock();
	return KERN_SUCCESS;
}

static int ports_register(struct call *call)
{
	if (call->args[0] != call->nr_rights || call->nr_rights > TASK_PORT_REGISTER_MAX)
		return KERN_INVALID_ARGUMENT;
	return register_rights(call);
}

/* macOS 14 has a descriptor for each port, rather than an array */
static int ports_register3(struct call *call, struct mach_message *request)
{
	struct mach_right rights[TASK_PORT_REGISTER_MAX] = {};
	unsigned int i;
	int ret;

	if (request->nr_descriptors != ARRAY_SIZE(rights) || request->body_size)
		return MIG_BAD_ARGUMENTS;
	for (i = 0; i < ARRAY_SIZE(rights); i++)
		if (request->descriptors[i].type != MACH_MSG_PORT_DESCRIPTOR)
			return MIG_BAD_ARGUMENTS;
	for (i = 0; i < ARRAY_SIZE(rights); i++)
		rights[i] = request->descriptors[i].right;
	call->right = rights;
	call->nr_rights = ARRAY_SIZE(rights);
	ret = register_rights(call);
	/* What has not been taken goes away with the request */
	for (i = 0; i < ARRAY_SIZE(rights); i++)
		request->descriptors[i].right = rights[i];
	return ret;
}

/*
 * The answer has had the same form as the request to register since macOS 14, but
 * nothing in this request tells it from that of macOS 13, whose programs do not use
 * this.
 */
static int ports_lookup(struct call *call)
{
	unsigned int i;

	call->ports = kvcalloc(TASK_PORT_REGISTER_MAX, sizeof(*call->ports), GFP_KERNEL_ACCOUNT);
	if (!call->ports)
		return KERN_RESOURCE_SHORTAGE;
	call->reply = call->msg2 ? REPLY_RIGHTS : REPLY_PORTS;
	call->count = TASK_PORT_REGISTER_MAX;
	mach_lock();
	for (i = 0; i < TASK_PORT_REGISTER_MAX; i++)
		if (mach_right_valid(&call->space->registered[i]))
			call->ports[i] = mach_make_send(call->space->registered[i].port);
	mach_unlock();
	return KERN_SUCCESS;
}

/*
 * As nothing sends exceptions, whom they would go to does not matter. This is not
 * remembered, so a program that asks finds none.
 */
static int task_set_exception_ports(struct call *call)
{
	u32 behavior = call->args[1] & ~MACH_EXCEPTION_CODES;

	if (call->args[0] & ~EXC_MASK_VALID)
		return KERN_INVALID_ARGUMENT;
	if (mach_right_valid(call->right) &&
	    (behavior < EXCEPTION_DEFAULT || behavior > EXCEPTION_STATE_IDENTITY))
		return KERN_INVALID_ARGUMENT;
	return KERN_SUCCESS;
}

/* The threads that end meanwhile have a port too, which is of no use */
static int task_threads(struct call *call)
{
	unsigned int count = 0, max = READ_ONCE(current->signal->nr_threads) + 8, i;
	struct task_struct *thread;
	struct mach_port *port;
	struct pid **pids;
	int ret = KERN_SUCCESS;

	pids = kvcalloc(max, sizeof(*pids), GFP_KERNEL_ACCOUNT);
	call->ports = kvcalloc(max, sizeof(*call->ports), GFP_KERNEL_ACCOUNT);
	if (!pids || !call->ports) {
		kvfree(pids);
		kvfree(call->ports);
		return KERN_RESOURCE_SHORTAGE;
	}
	rcu_read_lock();
	for_each_thread(current, thread)
		if (count < max && !(READ_ONCE(thread->flags) & PF_EXITING))
			pids[count++] = get_pid(task_pid(thread));
	rcu_read_unlock();

	mach_lock();
	for (i = 0; i < count; i++) {
		port = ret ? NULL : mach_thread_port(call->space, pids[i]);
		if (port)
			call->ports[i] = mach_make_send(port);
		else
			ret = KERN_RESOURCE_SHORTAGE;
	}
	if (ret)
		for (i = 0; i < count; i++)
			mach_right_drop(&call->ports[i]);
	mach_unlock();
	for (i = 0; i < count; i++)
		put_pid(pids[i]);
	kvfree(pids);
	if (ret) {
		kvfree(call->ports);
		return ret;
	}
	call->reply = REPLY_PORTS;
	call->count = count;
	return KERN_SUCCESS;
}

/* There are none: nothing sends exceptions, and they become signals at once */
static int task_get_exception_ports(struct call *call)
{
	if (call->args[0] & ~EXC_MASK_VALID)
		return KERN_INVALID_ARGUMENT;
	set_result(call, call->args[0]);
	call->reply = REPLY_HANDLERS;
	return KERN_SUCCESS;
}

/* The reply is sent, even if it is about the current thread */
static int thread_terminate(struct call *call)
{
	int ret = darwin_thread_terminate(call->port->thread);

	mach_lock();
	mach_thread_release(call->port);
	mach_unlock();
	return ret ? KERN_RESOURCE_SHORTAGE : KERN_SUCCESS;
}

/* Lock held, for the port of a thread */
int mach_thread_suspend(struct mach_port *port)
{
	struct darwin_stop *stop;

	if (port->dead)
		return KERN_TERMINATED;
	if (port->suspended == INT_MAX)
		return KERN_FAILURE;
	if (!port->suspended) {
		stop = darwin_thread_stop(port->thread);
		if (IS_ERR(stop))
			return KERN_RESOURCE_SHORTAGE;
		if (!stop)
			return KERN_TERMINATED;
		port->stop = stop;
	}
	port->suspended++;
	return KERN_SUCCESS;
}

/* The current thread stops too, once it has sent the reply and received it */
static int thread_suspend(struct call *call)
{
	struct mach_port *port = call->port;
	int ret;

	mach_lock();
	ret = mach_thread_suspend(port);
	mach_unlock();
	if (!ret && port->thread != task_pid(current))
		darwin_thread_wait_stop(port->thread);
	return ret;
}

static int thread_resume(struct call *call)
{
	struct mach_port *port = call->port;
	int ret = KERN_SUCCESS;

	mach_lock();
	if (!port->suspended)
		ret = port->dead ? KERN_TERMINATED : KERN_FAILURE;
	else if (!--port->suspended)
		mach_thread_release(port);
	mach_unlock();
	return ret;
}

static int thread_get_state(struct call *call)
{
	struct pid *thread = call->port->thread;
	struct darwin_stop *stop = NULL;
	u32 count = min_t(u32, call->args[1], DARWIN_THREAD_STATE_MAX);
	int ret;

	/* It may not be suspended, or be resumed by another thread meanwhile */
	if (thread != task_pid(current)) {
		stop = darwin_thread_stop(thread);
		if (IS_ERR(stop))
			return KERN_RESOURCE_SHORTAGE;
		if (!stop)
			return KERN_TERMINATED;
		darwin_thread_wait_stop(thread);
	}
	ret = darwin_thread_state(thread, call->args[0], call->results + 1, &count);
	if (stop)
		darwin_thread_continue(stop);
	if (ret)
		return ret == -ESRCH ? KERN_TERMINATED : KERN_INVALID_ARGUMENT;
	call->results[0] = count;
	call->nr_results = 1 + count;
	return KERN_SUCCESS;
}

/* flavor, room for the information */
static int thread_info(struct call *call)
{
	u32 count = call->args[1];
	int ret;

	ret = mach_thread_info(call->port, call->args[0], call->results + 1, &count);
	return set_info(call, count, ret);
}

static int task_info(struct call *call)
{
	u32 count = call->args[1];
	int ret;

	ret = mach_task_info(call->args[0], call->results + 1, &count);
	return set_info(call, count, ret);
}

/*
 * policy, number of parameters, parameters, whether they are a limit. This is
 * only a hint about scheduling: it is checked, then left to Linux.
 */
static int thread_policy(struct call *call)
{
	unsigned int count;

	switch (call->args[0]) {
	case POLICY_TIMESHARE:
	case POLICY_FIFO:
		count = 1;	/* Priority */
		break;
	case POLICY_RR:
		count = 2;	/* And time slice */
		break;
	default:
		return KERN_INVALID_POLICY;
	}
	return call->args[1] == count ? KERN_SUCCESS : KERN_INVALID_ARGUMENT;
}

/* flavor, number of parameters, parameters: checked and left to Linux as well */
static int thread_policy_set(struct call *call)
{
	unsigned int count = 1;

	switch (call->args[0]) {
	case THREAD_EXTENDED_POLICY:
		count = 0;	/* It has a default */
		break;
	case THREAD_TIME_CONSTRAINT_POLICY:
		/* period, computation, constraint, whether it is preemptible */
		count = 4;
		if (call->args[1] >= count && call->args[4] < call->args[3])
			return KERN_INVALID_ARGUMENT;
		break;
	case THREAD_PRECEDENCE_POLICY:
	case THREAD_AFFINITY_POLICY:
		break;
	default:
		return KERN_INVALID_ARGUMENT;
	}
	return call->args[1] >= count ? KERN_SUCCESS : KERN_INVALID_ARGUMENT;
}

/* The parameter is what the program is for: in front, behind... */
static int task_policy_set(struct call *call)
{
	return call->args[0] == TASK_CATEGORY_POLICY && call->args[1] ?
		KERN_SUCCESS : KERN_INVALID_ARGUMENT;
}

static struct mach_right *special_port(struct mach_space *space, u32 which)
{
	switch (which) {
	case TASK_BOOTSTRAP_PORT:
		return &space->bootstrap;
	case TASK_ACCESS_PORT ... TASK_RESOURCE_NOTIFY_PORT:
		return &space->special[which - TASK_ACCESS_PORT];
	}
	return NULL;
}

static int task_get_special_port(struct call *call)
{
	struct mach_right *special;
	int ret = KERN_SUCCESS;

	mach_lock();
	switch (call->args[0]) {
	case TASK_KERNEL_PORT:
		set_right(call, call->space->task);
		break;
	case TASK_HOST_PORT:
		set_right(call, mach_host_port);
		break;
	default:
		special = special_port(call->space, call->args[0]);
		if (special)
			set_right(call, special->port);
		else
			ret = KERN_INVALID_ARGUMENT;
	}
	mach_unlock();
	return ret;
}

static int task_set_special_port(struct call *call)
{
	/* The others are those of the kernel */
	struct mach_right *special = special_port(call->space, call->args[0]);

	if (!special || (call->right->port && call->right->type != MACH_MSG_TYPE_MOVE_SEND))
		return KERN_INVALID_ARGUMENT;
	mach_lock();
	mach_right_drop(special);
	/* A dead port is like none */
	if (mach_right_valid(call->right))
		swap(*special, *call->right);
	mach_unlock();
	return KERN_SUCCESS;
}

/* Of its own port or name, or of those of another process */
static int task_is_self(struct call *call)
{
	set_result(call, READ_ONCE(call->port->space) == call->space);
	return KERN_SUCCESS;
}

/*
 * A process gives this port to a service, for which the port that names the
 * process is enough: it can't be used to control it.
 */
static int task_create_identity_token(struct call *call)
{
	struct mach_space *space;
	int ret = KERN_SUCCESS;

	mach_lock();
	space = call->port->space;
	if (space && !space->task_name)
		space->task_name = mach_object_create(space, MACH_PORT_TASK_NAME);
	if (space && space->task_name)
		set_right(call, space->task_name);
	else
		ret = space ? KERN_RESOURCE_SHORTAGE : KERN_INVALID_ARGUMENT;
	mach_unlock();
	return ret;
}

/*
 * The port that controls the process is only for whoever could get it with
 * task_for_pid(). There are no ports with less power.
 */
static int task_identity_token_get_task_port(struct call *call)
{
	struct task_struct *task = NULL;
	u32 flavor = call->args[0];
	int ret = KERN_SUCCESS;

	if (flavor > TASK_FLAVOR_NAME)
		return KERN_INVALID_ARGUMENT;
	if (flavor == TASK_FLAVOR_NAME) {
		mach_lock();
		set_right(call, call->port);
		mach_unlock();
		return KERN_SUCCESS;
	}

	mach_lock();
	if (call->port->space)
		task = get_pid_task(call->port->space->key->pids[PIDTYPE_TGID], PIDTYPE_TGID);
	mach_unlock();
	if (!task)
		return KERN_INVALID_ARGUMENT;
	if (!mach_control_begin(task)) {
		put_task_struct(task);
		return KERN_DENIED;
	}
	mach_lock();
	/* Another program in the process has other ports */
	if (call->port->space)
		set_right(call, call->port->space->task);
	else
		ret = KERN_INVALID_ARGUMENT;
	mach_unlock();
	mach_control_end(task);
	put_task_struct(task);
	return ret;
}

static int semaphore_create(struct call *call)
{
	struct mach_port *port;
	int policy = call->args[0], count = call->args[1];

	/* Whatever the policy, the order is that of arrival */
	if (count < 0 || policy > SYNC_POLICY_MAX)
		return KERN_INVALID_ARGUMENT;
	mach_lock();
	port = mach_object_create(call->space, MACH_PORT_SEMAPHORE);
	if (port) {
		mach_semaphore_init(port, count);
		set_right(call, port);
	}
	mach_unlock();
	return port ? KERN_SUCCESS : KERN_RESOURCE_SHORTAGE;
}

static int semaphore_destroy(struct call *call)
{
	struct mach_port *port = call->right->port;
	int ret = KERN_INVALID_ARGUMENT;

	mach_lock();
	if (mach_right_valid(call->right) && port->kind == MACH_PORT_SEMAPHORE &&
	    port->space == call->space) {
		mach_object_destroy(port);
		ret = KERN_SUCCESS;
	}
	mach_unlock();
	return ret;
}

/*
 * Memory. The vm_map requests have 32-bit addresses and are for 32-bit programs,
 * the mach_vm ones have 64-bit addresses and are for all.
 */

static void set_result64(struct call *call, u64 value)
{
	set_result(call, lower_32_bits(value));
	set_result(call, upper_32_bits(value));
}

static int vm_allocate(struct call *call)
{
	u64 address = call->args[0];
	int ret;

	if (mach_is_64bit())
		return KERN_INVALID_ARGUMENT;
	ret = mach_vm_allocate(&address, call->args[1], call->args[2]);
	set_result(call, address);
	return ret;
}

static int vm_allocate64(struct call *call)
{
	u64 address = arg64(call, 0);
	int ret;

	ret = mach_vm_allocate(&address, arg64(call, 2), call->args[4]);
	set_result64(call, address);
	return ret;
}

static int vm_deallocate(struct call *call)
{
	return mach_memory_deallocate(call->space, call->port, call->args[0], call->args[1]);
}

static int vm_inherit(struct call *call)
{
	return mach_vm_inherit(call->args[0], call->args[1], call->args[2]);
}

static int vm_inherit64(struct call *call)
{
	return mach_vm_inherit(arg64(call, 0), arg64(call, 2), call->args[4]);
}

/* source, size, destination */
static int vm_copy(struct call *call)
{
	return mach_vm_copy(call->args[0], call->args[1], call->args[2]);
}

static int vm_copy64(struct call *call)
{
	return mach_vm_copy(arg64(call, 0), arg64(call, 2), arg64(call, 4));
}

/* The same in a single process, with the size that was read */
static int vm_read_overwrite(struct call *call)
{
	set_result(call, call->args[1]);
	return vm_copy(call);
}

static int vm_read_overwrite64(struct call *call)
{
	set_result64(call, arg64(call, 2));
	return vm_copy64(call);
}

/* The copy goes in the reply */
static int read_memory(struct call *call, u64 address, u64 size)
{
	int ret = mach_vm_read(address, size, &call->bytes);

	call->reply = REPLY_BYTES;
	call->count = size;
	return ret;
}

static int vm_read(struct call *call)
{
	return read_memory(call, call->args[0], call->args[1]);
}

static int vm_read64(struct call *call)
{
	return read_memory(call, arg64(call, 0), arg64(call, 2));
}

static int vm_msync(struct call *call)
{
	return mach_vm_msync(call->args[0], call->args[1], call->args[2]);
}

static int vm_msync64(struct call *call)
{
	return mach_vm_msync(arg64(call, 0), arg64(call, 2), call->args[4]);
}

/* The object, which has no name, comes before the results in the reply */
static int region(struct call *call, u64 address, u32 flavor, u32 count, bool wide)
{
	u32 *info = call->results + (wide ? 5 : 3);
	u64 size;
	int ret;

	ret = mach_vm_region(&address, &size, flavor, info, &count);
	if (ret)
		return ret;
	if (wide) {
		set_result64(call, address);
		set_result64(call, size);
	} else {
		set_result(call, address);
		set_result(call, size);
	}
	set_result(call, count);
	call->nr_results += count;
	set_right(call, NULL);
	return KERN_SUCCESS;
}

/* address, flavor, room for the information */
static int vm_region(struct call *call)
{
	u32 flavor = call->args[1];

	if (mach_is_64bit())
		return KERN_INVALID_ARGUMENT;
	if (call->id == VM_REGION_64 && flavor == VM_REGION_BASIC_INFO)
		flavor = VM_REGION_BASIC_INFO_64;
	return region(call, call->args[0], flavor, call->args[2], false);
}

static int vm_region64(struct call *call)
{
	u32 flavor = call->args[2];

	if (flavor == VM_REGION_BASIC_INFO)
		flavor = VM_REGION_BASIC_INFO_64;
	return region(call, arg64(call, 0), flavor, call->args[3], true);
}

static int vm_deallocate64(struct call *call)
{
	return mach_memory_deallocate(call->space, call->port, arg64(call, 0), arg64(call, 2));
}

static int vm_protect(struct call *call)
{
	const u32 *args = call->args;

	return mach_vm_protect(args[0], args[1], args[2], args[3]);
}

static int vm_protect64(struct call *call)
{
	return mach_vm_protect(arg64(call, 0), arg64(call, 2), call->args[4], call->args[5]);
}

/* Arguments of vm_map after the first ones, @i is the index of the offset */
static int map(struct call *call, u64 *address, u64 size, u64 mask, u32 flags, unsigned int i,
	       bool offset64)
{
	const u32 *args = call->args + i + 1 + offset64;
	u64 offset = offset64 ? arg64(call, i) : call->args[i];

	return mach_memory_map(call->space, call->port, call->right->port, address, size, mask,
			       flags, offset, args[0], args[1], args[2], args[3]);
}

static int vm_map(struct call *call)
{
	const u32 *args = call->args;
	u64 address = args[0];
	int ret;

	if (mach_is_64bit())
		return KERN_INVALID_ARGUMENT;
	ret = map(call, &address, args[1], args[2], args[3], 4, call->id == VM_MAP_64);
	set_result(call, address);
	return ret;
}

/* The same. Addresses, size, mask and offset take two words. */
static int vm_map64(struct call *call)
{
	u64 address = arg64(call, 0);
	int ret;

	ret = map(call, &address, arg64(call, 2), arg64(call, 4), call->args[6], 7, true);
	set_result64(call, address);
	return ret;
}

static int vm_remap(struct call *call)
{
	const u32 *args = call->args;
	u32 prot = 0, max_prot = 0;
	u64 address = args[0];
	int ret;

	if (mach_is_64bit())
		return KERN_INVALID_ARGUMENT;
	ret = mach_memory_remap(call->space, call->port, &address, args[1], args[2], args[3],
				call->right->port, args[4], args[5], &prot, &max_prot, args[6]);
	set_result(call, address);
	set_result(call, prot);
	set_result(call, max_prot);
	return ret;
}

/* These have two more arguments: the protections, which are not those of the source */
static bool valid_protections(u32 prot, u32 max_prot)
{
	return !(max_prot & ~VM_PROT_ALL) && !(prot & ~max_prot);
}

static int vm_remap_new(struct call *call)
{
	const u32 *args = call->args;
	u32 prot = args[6], max_prot = args[7];
	u64 address = args[0];
	int ret;

	if (mach_is_64bit() || !valid_protections(prot, max_prot))
		return KERN_INVALID_ARGUMENT;
	if ((max_prot & VM_PROT_WX) == VM_PROT_WX)
		return KERN_PROTECTION_FAILURE;
	ret = mach_memory_remap(call->space, call->port, &address, args[1], args[2],
				args[3] | VM_FLAGS_RETURN_DATA_ADDR, call->right->port, args[4],
				args[5], &prot, &max_prot, args[8]);
	set_result(call, address);
	set_result(call, prot);
	set_result(call, max_prot);
	return ret;
}

static int vm_remap_new64(struct call *call)
{
	const u32 *args = call->args;
	u32 prot = args[10], max_prot = args[11];
	u64 address = arg64(call, 0);
	int ret;

	if (!valid_protections(prot, max_prot))
		return KERN_INVALID_ARGUMENT;
	if ((max_prot & VM_PROT_WX) == VM_PROT_WX)
		return KERN_PROTECTION_FAILURE;
	ret = mach_memory_remap(call->space, call->port, &address, arg64(call, 2),
				arg64(call, 4), args[6] | VM_FLAGS_RETURN_DATA_ADDR,
				call->right->port, arg64(call, 7), args[9], &prot, &max_prot,
				args[12]);
	set_result64(call, address);
	set_result(call, prot);
	set_result(call, max_prot);
	return ret;
}

static int vm_remap64(struct call *call)
{
	const u32 *args = call->args;
	u32 prot = 0, max_prot = 0;
	u64 address = arg64(call, 0);
	int ret;

	ret = mach_memory_remap(call->space, call->port, &address, arg64(call, 2),
				arg64(call, 4), args[6], call->right->port, arg64(call, 7),
				args[9], &prot, &max_prot, args[10]);
	set_result64(call, address);
	set_result(call, prot);
	set_result(call, max_prot);
	return ret;
}

/* The object comes before the size in the reply */
static int make_memory_entry(struct call *call)
{
	u64 size = call->args[0];
	int ret;

	if (mach_is_64bit())
		return KERN_INVALID_ARGUMENT;
	ret = mach_memory_create(call->space, call->port, &size, call->args[1], call->args[2],
				 call->right, &call->result);
	call->reply = REPLY_RIGHT;
	set_result(call, size);
	return ret;
}

static int make_memory_entry64(struct call *call)
{
	u64 size = arg64(call, 0);
	int ret;

	ret = mach_memory_create(call->space, call->port, &size, arg64(call, 2), call->args[4],
				 call->right, &call->result);
	call->reply = REPLY_RIGHT;
	set_result64(call, size);
	return ret;
}

static int purgable(struct call *call, u64 address, const u32 *args)
{
	u32 state = args[1];
	int ret = mach_vm_purgable(address, args[0], &state);

	set_result(call, state);
	return ret;
}

static int vm_purgable(struct call *call)
{
	return purgable(call, call->args[0], call->args + 1);
}

static int vm_purgable64(struct call *call)
{
	return purgable(call, arg64(call, 0), call->args + 2);
}

/*
 * IOKit, for programs that want to know when the computer goes to sleep. They
 * find the root of power management, open it and ask for notifications, but none
 * is ever sent. There is nothing else, so no search finds a service, and there is
 * no driver.
 *
 * The definitions have alternatives that depend on what they are for. The numbers
 * are those with the ones of the kernel, where each request counts only once.
 */

static int host_get_io_master(struct call *call)
{
	set_right(call, mach_io_master_port);
	return KERN_SUCCESS;
}

/*
 * A string is in the message with an offset, which is not used, and its size. It
 * takes whole words, from @start on. Returns where the next argument is, or 0.
 */
static unsigned int get_string(const struct call *call, unsigned int start, u32 max,
			       const char **string)
{
	unsigned int words;
	u32 size;

	if (call->nr_args < start + 2)
		return 0;
	size = call->args[start + 1];
	words = DIV_ROUND_UP(size, sizeof(u32));
	if (!size || size > max || call->nr_args - start - 2 < words)
		return 0;
	*string = (const char *)(call->args + start + 2);
	if (strnlen(*string, size) == size)
		return 0;
	return start + 2 + words;
}

/* Something for the program itself is last, after its size: values of @width words */
static bool is_reference(const struct call *call, unsigned int start, unsigned int width)
{
	return start < call->nr_args && call->args[start] <= IO_ASYNC_REF_MAX &&
	       call->nr_args - start - 1 == call->args[start] * width;
}

/* It is not an error if there is no such entry */
static int io_registry_entry_from_path(struct call *call)
{
	const char *path;

	if (get_string(call, 0, IO_STRING_MAX, &path) != call->nr_args)
		return MIG_BAD_ARGUMENTS;
	set_right(call, strcmp(path, "IOPower:/IOPowerConnection/IOPMrootDomain") ?
			NULL : mach_io_power_port);
	return KERN_SUCCESS;
}

static int io_registry_get_root_entry(struct call *call)
{
	set_right(call, mach_io_root_port);
	return KERN_SUCCESS;
}

/* The name of the property, after that of a plane to look in for the second one */
static int io_registry_entry_get_property(struct call *call)
{
	bool recursively = call->id == IO_GET_PROPERTY_RECURSIVELY;
	unsigned int words = 0;
	const char *name;

	if (recursively) {
		words = get_string(call, 0, IO_NAME_MAX, &name);
		if (!words)
			return MIG_BAD_ARGUMENTS;
	}
	words = get_string(call, words, IO_NAME_MAX, &name);
	if (!words || words + recursively != call->nr_args)
		return MIG_BAD_ARGUMENTS;
	return IO_RETURN_NOT_FOUND;
}

/* It goes away with the last right */
static int new_io_object(struct call *call, enum mach_port_kind kind)
{
	struct mach_port *port;

	mach_lock();
	port = mach_port_alloc(kind);
	if (port) {
		set_right(call, port);
		mach_port_put(port);
	}
	mach_unlock();
	return port ? KERN_SUCCESS : KERN_RESOURCE_SHORTAGE;
}

static int io_service_add_interest_notification(struct call *call)
{
	static const char * const interests[] = {
		"IOGeneralInterest", "IOBusyInterest", "IOAppPowerStateInterest",
		"IOPriorityPowerStateInterest",
	};
	const char *interest;
	unsigned int words;

	words = get_string(call, 0, IO_NAME_MAX, &interest);
	if (!words || !is_reference(call, words, call->id == IO_ADD_INTEREST_64 ? 2 : 1))
		return MIG_BAD_ARGUMENTS;
	if (match_string(interests, ARRAY_SIZE(interests), interest) < 0)
		return IO_RETURN_UNSUPPORTED;
	return new_io_object(call, MACH_PORT_IO_NOTIFY);
}

static int io_service_get_matching_services(struct call *call)
{
	const char *matching;

	if (get_string(call, 0, IO_STRING_MAX, &matching) != call->nr_args)
		return MIG_BAD_ARGUMENTS;
	return new_io_object(call, MACH_PORT_IO_ITERATOR);
}

/* This is for services to come, and gives those that are there already */
static int io_service_add_notification(struct call *call)
{
	const char *type, *matching;
	unsigned int words;

	words = get_string(call, 0, IO_NAME_MAX, &type);
	if (words)
		words = get_string(call, words, IO_STRING_MAX, &matching);
	if (!words || !is_reference(call, words, call->id == IO_ADD_NOTIFICATION_64 ? 2 : 1))
		return MIG_BAD_ARGUMENTS;
	return new_io_object(call, MACH_PORT_IO_ITERATOR);
}

static int io_iterator_next(struct call *call)
{
	return IO_RETURN_NO_DEVICE;
}

static int io_iterator_reset(struct call *call)
{
	return KERN_SUCCESS;
}

static int io_iterator_is_valid(struct call *call)
{
	set_result(call, true);
	return KERN_SUCCESS;
}

static int io_service_open(struct call *call)
{
	if (!mach_right_valid(call->right) || call->right->port->kind != MACH_PORT_TASK)
		return IO_RETURN_BAD_ARGUMENT;
	return new_io_object(call, MACH_PORT_IO_CONNECT);
}

/* The result is apart from whether the request worked */
static int io_service_open_extended(struct call *call)
{
	int ret = io_service_open(call);

	if (ret)
		set_right(call, NULL);
	set_result(call, ret);
	return KERN_SUCCESS;
}

static int io_service_close(struct call *call)
{
	return KERN_SUCCESS;
}

struct service {
	u32			id;
	enum mach_port_kind	kind;
	enum {
		NO_RIGHT,
		ONE_RIGHT,	/* A port descriptor */
		RIGHTS,		/* A descriptor of an array */
		RIGHT_AND_MEMORY, /* A port descriptor, then memory which is not used */
	}			rights;
	u8			nr_args;	/* 32-bit words */
	/* If not 0, this argument is the size of an array that comes after it */
	u8			array;
	u8			array_max;
	int			(*handler)(struct call *call);
	/* Whether it checks by itself that it can act on another process */
	bool			remote;
	/* There can be more words, whose number it checks by itself */
	bool			variable;
};

static const struct service services[] = {
	{ 200,	MACH_PORT_HOST,		NO_RIGHT,	2, .handler = host_info },
	{ 202,	MACH_PORT_HOST,		NO_RIGHT,	0, .handler = host_page_size },
	{ 205,	MACH_PORT_HOST,		NO_RIGHT,	0, .handler = host_get_io_master },
	{ 206,	MACH_PORT_HOST,		NO_RIGHT,	1, .handler = host_get_clock_service },
	{ 216,	MACH_PORT_HOST,		NO_RIGHT,	2, .handler = host_statistics },
	{ 217,	MACH_PORT_HOST,		ONE_RIGHT,	1, .handler = host_request_notification },
	{ HOST_STATISTICS_64, MACH_PORT_HOST, NO_RIGHT,	2, .handler = host_statistics },
	{ 400,	MACH_PORT_HOST,		NO_RIGHT,	0, .handler = host_get_host_port },
	{ 1000,	MACH_PORT_CLOCK,	NO_RIGHT,	0, .handler = clock_get_time },
	{ 2802,	MACH_PORT_IO_ITERATOR,	NO_RIGHT,	0, .handler = io_iterator_next },
	{ 2803,	MACH_PORT_IO_ITERATOR,	NO_RIGHT,	0, .handler = io_iterator_reset },
	{ 2804,	MACH_PORT_IO_MASTER,	NO_RIGHT,	2, .variable = true,
	  .handler = io_service_get_matching_services },
	{ 2805,	MACH_PORT_IO_POWER,	NO_RIGHT,	2, .variable = true,
	  .handler = io_registry_entry_get_property },
	{ 2805,	MACH_PORT_IO_ROOT,	NO_RIGHT,	2, .variable = true,
	  .handler = io_registry_entry_get_property },
	{ 2809,	MACH_PORT_IO_MASTER,	NO_RIGHT,	2, .variable = true,
	  .handler = io_registry_entry_from_path },
	{ 2815,	MACH_PORT_IO_POWER,	ONE_RIGHT,	1, .handler = io_service_open },
	{ 2816,	MACH_PORT_IO_CONNECT,	NO_RIGHT,	0, .handler = io_service_close },
	{ 2827,	MACH_PORT_IO_MASTER,	NO_RIGHT,	0, .handler = io_registry_get_root_entry },
	{ 2834,	MACH_PORT_IO_ITERATOR,	NO_RIGHT,	0, .handler = io_iterator_is_valid },
	{ 2849,	MACH_PORT_IO_MASTER,	ONE_RIGHT,	5, .variable = true,
	  .handler = io_service_add_notification },
	{ 2850,	MACH_PORT_IO_POWER,	ONE_RIGHT,	3, .variable = true,
	  .handler = io_service_add_interest_notification },
	{ IO_GET_PROPERTY_RECURSIVELY, MACH_PORT_IO_POWER, NO_RIGHT, 5, .variable = true,
	  .handler = io_registry_entry_get_property },
	{ IO_GET_PROPERTY_RECURSIVELY, MACH_PORT_IO_ROOT, NO_RIGHT, 5, .variable = true,
	  .handler = io_registry_entry_get_property },
	{ 2862,	MACH_PORT_IO_POWER,	RIGHT_AND_MEMORY, 4, .handler = io_service_open_extended },
	{ IO_ADD_NOTIFICATION_64, MACH_PORT_IO_MASTER, ONE_RIGHT, 5, .variable = true,
	  .handler = io_service_add_notification },
	{ IO_ADD_INTEREST_64, MACH_PORT_IO_POWER, ONE_RIGHT, 3, .variable = true,
	  .handler = io_service_add_interest_notification },
	{ 3201,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_type },
	{ 3204,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_allocate },
	{ 3205,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_destroy },
	{ 3206,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_deallocate },
	{ 3207,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = port_get_refs },
	{ 3208,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = port_mod_refs },
	{ 3210,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = port_set_mscount },
	{ 3211,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = set_get_status },
	{ 3212,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = set_move_member },
	{ 3213,	MACH_PORT_TASK,		ONE_RIGHT,	3, .handler = port_request_notification },
	{ 3214,	MACH_PORT_TASK,		ONE_RIGHT,	1, .handler = port_insert_right },
	{ 3215,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = port_extract_right },
	{ 3217,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = port_get_attributes },
	{ 3218,	MACH_PORT_TASK,		NO_RIGHT,	3, 2, 10, port_set_attributes },
	{ 3226,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = set_insert_member },
	{ 3227,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = set_extract_member },
	{ 3228,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_get_context },
	{ 3229,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = port_set_context },
	{ 3236,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_reset_link },
	{ 3237,	MACH_PORT_TASK,		NO_RIGHT,	5, .handler = port_guard_with_flags },
	{ 3238,	MACH_PORT_TASK,		NO_RIGHT,	5, .handler = port_swap_guard },
	{ 3240,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = port_get_service_info },
	{ 3241,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_get_service_info },
	{ 3242,	MACH_PORT_TASK,		NO_RIGHT,	3, 2, 17, port_assert_attributes },
	{ 3402,	MACH_PORT_TASK,		NO_RIGHT,	0, .handler = task_threads },
	{ 3403,	MACH_PORT_TASK,		RIGHTS,		1, .handler = ports_register },
	{ 3404,	MACH_PORT_TASK,		NO_RIGHT,	0, .handler = ports_lookup },
	{ 3405,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = task_info },
	{ 3409,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = task_get_special_port },
	{ 3410,	MACH_PORT_TASK,		ONE_RIGHT,	1, .handler = task_set_special_port },
	{ 3413,	MACH_PORT_TASK,		ONE_RIGHT,	3, .handler = task_set_exception_ports },
	{ 3414,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = task_get_exception_ports },
	{ 3418,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = semaphore_create },
	{ 3419,	MACH_PORT_TASK,		ONE_RIGHT,	0, .handler = semaphore_destroy },
	{ 3420,	MACH_PORT_TASK,		NO_RIGHT,	2, 1, 16, task_policy_set },
	{ 3455,	MACH_PORT_TASK,		NO_RIGHT,	0,
	  .handler = task_is_self, .remote = true },
	{ 3455,	MACH_PORT_TASK_NAME,	NO_RIGHT,	0,
	  .handler = task_is_self, .remote = true },
	{ 3457,	MACH_PORT_TASK,		NO_RIGHT,	0,
	  .handler = task_create_identity_token, .remote = true },
	{ 3458,	MACH_PORT_TASK_NAME,	NO_RIGHT,	1,
	  .handler = task_identity_token_get_task_port, .remote = true },
	{ 3600,	MACH_PORT_THREAD,	NO_RIGHT,	0, .handler = thread_terminate },
	{ 3603,	MACH_PORT_THREAD,	NO_RIGHT,	2, .handler = thread_get_state },
	{ 3605,	MACH_PORT_THREAD,	NO_RIGHT,	0, .handler = thread_suspend },
	{ 3606,	MACH_PORT_THREAD,	NO_RIGHT,	0, .handler = thread_resume },
	{ 3612,	MACH_PORT_THREAD,	NO_RIGHT,	2, .handler = thread_info },
	{ 3616,	MACH_PORT_THREAD,	NO_RIGHT,	3, 1, 5, thread_policy },
	{ 3617,	MACH_PORT_THREAD,	NO_RIGHT,	2, 1, 16, thread_policy_set },
	{ 3800,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_region },
	{ 3801,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_allocate },
	{ 3802,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = vm_deallocate, .remote = true },
	{ 3803,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_protect },
	{ 3804,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_inherit },
	{ 3805,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = vm_read },
	{ 3808,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_copy },
	{ 3809,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_read_overwrite },
	{ 3810,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_msync },
	{ 3812,	MACH_PORT_TASK,		ONE_RIGHT,	9, .handler = vm_map, .remote = true },
	{ 3814,	MACH_PORT_TASK,		ONE_RIGHT,	7, .handler = vm_remap, .remote = true },
	{ 3816,	MACH_PORT_TASK,		ONE_RIGHT,	3, .handler = make_memory_entry, .remote = true },
	{ VM_REGION_64, MACH_PORT_TASK,	NO_RIGHT,	3, .handler = vm_region },
	{ 3825,	MACH_PORT_TASK,		ONE_RIGHT,	5, .handler = make_memory_entry64, .remote = true },
	{ VM_MAP_64, MACH_PORT_TASK,	ONE_RIGHT,	10, .handler = vm_map, .remote = true },
	{ 3830,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_purgable },
	{ 3832,	MACH_PORT_TASK,		ONE_RIGHT,	9,
	  .handler = vm_remap_new, .remote = true },
	{ 4800,	MACH_PORT_TASK,		NO_RIGHT,	5, .handler = vm_allocate64 },
	{ 4801,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_deallocate64, .remote = true },
	{ 4802,	MACH_PORT_TASK,		NO_RIGHT,	6, .handler = vm_protect64 },
	{ 4803,	MACH_PORT_TASK,		NO_RIGHT,	5, .handler = vm_inherit64 },
	{ 4804,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_read64 },
	{ 4807,	MACH_PORT_TASK,		NO_RIGHT,	6, .handler = vm_copy64 },
	{ 4808,	MACH_PORT_TASK,		NO_RIGHT,	6, .handler = vm_read_overwrite64 },
	{ 4809,	MACH_PORT_TASK,		NO_RIGHT,	5, .handler = vm_msync64 },
	{ 4811,	MACH_PORT_TASK,		ONE_RIGHT,	13, .handler = vm_map64, .remote = true },
	{ 4813,	MACH_PORT_TASK,		ONE_RIGHT,	11, .handler = vm_remap64, .remote = true },
	{ 4816,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_region64 },
	{ 4817,	MACH_PORT_TASK,		ONE_RIGHT,	5, .handler = make_memory_entry64, .remote = true },
	{ 4818,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_purgable64 },
	{ 4821,	MACH_PORT_TASK,		ONE_RIGHT,	13,
	  .handler = vm_remap_new64, .remote = true },
	{ 8000,	MACH_PORT_TASK,		NO_RIGHT,	1, .variable = true,
	  .handler = restartable_ranges_register },
	{ 8001,	MACH_PORT_TASK,		NO_RIGHT,	0,
	  .handler = restartable_ranges_synchronize },
};

#define NDR_WORDS	(sizeof(struct mig_ndr_record) / sizeof(u32))

static int check_object(const struct call *call, const struct service *service)
{
	if (call->port->kind != service->kind)
		return KERN_INVALID_ARGUMENT;
	/* Other than for a few requests, no process can act on another one */
	if (!service->remote &&
	    (service->kind == MACH_PORT_TASK || service->kind == MACH_PORT_THREAD) &&
	    READ_ONCE(call->port->space) != call->space)
		return KERN_FAILURE;
	return KERN_SUCCESS;
}

static int do_call(struct call *call, struct mach_message *request)
{
	const struct service *service = NULL;
	unsigned int i, words = 0, size = request->body_size / sizeof(u32);
	unsigned int nr_args, nr_descriptors;

	/* Some are for several kinds of objects */
	for (i = 0; i < ARRAY_SIZE(services); i++)
		if (services[i].id == request->header.id &&
		    (!service || services[i].kind == call->port->kind))
			service = &services[i];
	if (!service) {
		pr_info_ratelimited("%s[%d]: request %u is not implemented\n",
				    current->comm, task_pid_nr(current), request->header.id);
		return MIG_BAD_ID;
	}

	if (service->rights == RIGHTS && request->nr_descriptors != 1)
		return check_object(call, service) ?: ports_register3(call, request);

	nr_descriptors = service->rights == RIGHT_AND_MEMORY ? 2 : service->rights != NO_RIGHT;
	nr_args = service->nr_args;
	if (nr_args)
		words += NDR_WORDS;
	call->args = request->body + words;
	if (service->array) {
		if (size < words + nr_args || call->args[service->array] > service->array_max)
			return MIG_BAD_ARGUMENTS;
		nr_args += call->args[service->array];
	}
	if (size < words + nr_args || (size != words + nr_args && !service->variable) ||
	    request->nr_descriptors != nr_descriptors ||
	    !!(request->header.bits & MACH_MSGH_BITS_COMPLEX) != !!nr_descriptors)
		return MIG_BAD_ARGUMENTS;
	if (service->rights != NO_RIGHT) {
		if (request->descriptors[0].type !=
		    (service->rights == RIGHTS ? MACH_MSG_OOL_PORTS_DESCRIPTOR :
						 MACH_MSG_PORT_DESCRIPTOR))
			return MIG_BAD_ARGUMENTS;
		if (nr_descriptors == 2 && request->descriptors[1].type != MACH_MSG_OOL_DESCRIPTOR)
			return MIG_BAD_ARGUMENTS;
		call->right = mach_descriptor_rights(&request->descriptors[0], &call->nr_rights);
	}

	call->nr_args = size - words;

	return check_object(call, service) ?: service->handler(call);
}

static struct mach_message *make_reply(struct call *call, u32 id, int ret)
{
	static const struct mig_ndr_record ndr = { .int_rep = 1 };
	struct mach_descriptor *desc = NULL;
	struct mach_message *reply;
	unsigned int words, i, nr_descs = 1;
	u32 *data;

	if (ret) {
		call->nr_results = 0;
		call->reply = REPLY_RESULTS;
	}
	if (call->reply == REPLY_RIGHTS)
		words = 0;
	else if (call->reply == REPLY_RIGHT)
		words = call->nr_results ? NDR_WORDS + call->nr_results : 0;
	else if (call->reply == REPLY_RESULTS)
		words = NDR_WORDS + 1 + call->nr_results;
	else if (call->reply == REPLY_HANDLERS)
		words = NDR_WORDS + 1 + (call->results[0] ? 3 : 0);
	else
		words = NDR_WORDS + 1;

	reply = mach_message_alloc(words * sizeof(u32), GFP_KERNEL | __GFP_NOFAIL);
	reply->header.id = id;
	data = reply->body;
	if (call->reply != REPLY_RESULTS) {
		if (call->reply == REPLY_HANDLERS)
			nr_descs = EXC_TYPES_MAX;
		else if (call->reply == REPLY_RIGHTS)
			nr_descs = call->count;
		desc = kvcalloc(nr_descs, sizeof(*desc), GFP_KERNEL_ACCOUNT | __GFP_NOFAIL);
		reply->descriptors = desc;
		reply->nr_descriptors = nr_descs;
		reply->header.bits = MACH_MSGH_BITS_COMPLEX;
	}
	if (call->reply == REPLY_RIGHTS) {
		for (i = 0; i < nr_descs; i++) {
			desc[i].right = call->ports[i];
			desc[i].right.type = MACH_MSG_TYPE_MOVE_SEND;
			desc[i].type = MACH_MSG_PORT_DESCRIPTOR;
		}
		kvfree(call->ports);
		return reply;
	}
	if (call->reply == REPLY_RIGHT) {
		desc->right = call->result;
		desc->type = MACH_MSG_PORT_DESCRIPTOR;
		if (call->nr_results) {
			memcpy(data, &ndr, sizeof(ndr));
			memcpy(data + NDR_WORDS, call->results, call->nr_results * sizeof(u32));
		}
		return reply;
	}

	memcpy(data, &ndr, sizeof(ndr));
	data += NDR_WORDS;
	if (call->reply == REPLY_PORTS) {
		desc->ports = call->ports;
		desc->data = kvcalloc(call->count, sizeof(u32),
				      GFP_KERNEL_ACCOUNT | __GFP_NOFAIL);
		desc->type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
		desc->disposition = MACH_MSG_TYPE_MOVE_SEND;
		desc->size = call->count;
		*data = call->count;
		return reply;
	}
	if (call->reply == REPLY_NAMES || call->reply == REPLY_BYTES) {
		desc->data = call->reply == REPLY_NAMES ? call->names : call->bytes;
		desc->type = MACH_MSG_OOL_DESCRIPTOR;
		desc->size = call->count;
		if (call->reply == REPLY_NAMES)
			desc->size *= sizeof(u32);
		*data = call->count;
		return reply;
	}
	if (call->reply == REPLY_HANDLERS) {
		/* The descriptors are always all there */
		for (i = 0; i < nr_descs; i++) {
			desc[i].right.type = MACH_MSG_TYPE_MOVE_SEND;
			desc[i].type = MACH_MSG_PORT_DESCRIPTOR;
		}
		/* Exceptions with the same handler share an entry */
		if (call->results[0]) {
			*data++ = 1;
			*data = call->results[0];
			/* And a behavior and a flavor, both 0 */
		}
		return reply;
	}
	*data++ = ret;
	memcpy(data, call->results, call->nr_results * sizeof(u32));
	return reply;
}

void mach_service(struct mach_space *space, struct mach_message *request)
{
	struct call call = {
		.id = request->header.id, .space = space, .port = request->dest.port,
		.msg2 = request->msg2,
	};
	struct mach_message *reply;
	int ret;

	ret = do_call(&call, request);
	reply = make_reply(&call, request->header.id + 100, ret);

	mach_lock();
	/* The right to reply goes to the reply, which uses it */
	swap(reply->dest, request->reply);
	if (mach_right_valid(&reply->dest) && reply->dest.port->kind == MACH_PORT_QUEUE)
		mach_message_queue(reply);
	else
		mach_message_drop(reply);
	mach_message_drop(request);
	mach_unlock();
}
