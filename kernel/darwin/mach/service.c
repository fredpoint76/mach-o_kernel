// SPDX-License-Identifier: GPL-2.0
/*
 * Requests to the kernel: messages sent to the port of a kernel object.
 *
 * The layout of requests and replies is the one that the interface generator
 * of Mach gives them, for these definitions: mach_host 200, clock 1000,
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
#include <linux/timekeeping.h>
#include <linux/topology.h>

#include "internal.h"

#define MAX_RESULTS	(1 + DARWIN_THREAD_STATE_MAX)

#define VM_MAP_64	3826	/* The offset has 64 bits */

struct call {
	u32			id;
	struct mach_space	*space;
	struct mach_port	*port;
	const u32		*args;
	/* In the request: a right, or an array of them */
	struct mach_right	*right;
	unsigned int		nr_rights;
	/* What the reply has, if there is no error */
	enum {
		REPLY_RESULTS,
		REPLY_RIGHT,	/* And the results, if there are any */
		REPLY_PORTS,	/* An array of rights, and its size */
		REPLY_NAMES,	/* An array of names, and its size */
		REPLY_HANDLERS,	/* No port, for the exceptions in results[0] */
	}			reply;
	u32			results[MAX_RESULTS];
	unsigned int		nr_results;
	struct mach_right	result;
	struct mach_right	*ports;
	u32			*names;
	u32			count;
};

static void set_result(struct call *call, u32 value)
{
	call->results[call->nr_results++] = value;
}

static void set_right(struct call *call, struct mach_port *port)
{
	call->reply = REPLY_RIGHT;
	call->result = (struct mach_right){ .type = MACH_MSG_TYPE_MOVE_SEND };
	if (port)
		call->result = mach_make_send(port);
}

/* Host and clock */

static int host_info(struct call *call)
{
	static const u32 priorities[] = { 80, 80, 64, 31, 0, 0, 0, 79 };
	unsigned int cpu, cores = 0, cpus = num_online_cpus(), i, max = call->args[1];
	u64 memory = (u64)totalram_pages() << PAGE_SHIFT;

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
		set_result(call, CPU_TYPE_I386);
		set_result(call, CPU_SUBTYPE_X86_ARCH1);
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
	struct mach_port *port;
	unsigned int count;
	int ret;

	switch (call->args[1]) {
	case MACH_PORT_LIMITS_INFO:
		count = 1;
		break;
	case MACH_PORT_RECEIVE_STATUS:
		count = MACH_PORT_RECEIVE_STATUS_COUNT;
		break;
	default:
		return KERN_INVALID_ARGUMENT;
	}
	if (call->args[2] < count)
		return KERN_FAILURE;
	mach_lock();
	port = mach_port_find_receive(call->space, call->args[0], &ret);
	if (port) {
		set_result(call, count);
		if (count == 1) {
			set_result(call, port->limit);
		} else {
			set_result(call, list_count_nodes(&port->sets));
			set_result(call, port->seqno);
			set_result(call, port->make_send_count);
			set_result(call, port->limit);
			set_result(call, port->nr_messages);
			set_result(call, port->nr_send_once);
			set_result(call, port->nr_send > 0);
			set_result(call, mach_right_valid(&port->destroyed));
			set_result(call, mach_right_valid(&port->no_senders));
			set_result(call, 0);	/* Flags */
		}
	}
	mach_unlock();
	return ret;
}

/* name, flavor, size of the information, information */
static int port_set_attributes(struct call *call)
{
	struct mach_port *port;
	int ret;

	if (call->args[1] != MACH_PORT_LIMITS_INFO)
		return KERN_INVALID_ARGUMENT;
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

static int port_get_context(struct call *call)
{
	struct mach_port *port;
	int ret;

	mach_lock();
	port = mach_port_find_receive(call->space, call->args[0], &ret);
	if (port) {
		set_result(call, lower_32_bits(port->context));
		set_result(call, upper_32_bits(port->context));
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
	if (port)
		port->context = call->args[1] | (u64)call->args[2] << 32;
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

/* Send rights that a task keeps for its children */
static int ports_register(struct call *call)
{
	struct mach_right *registered = call->space->registered;
	unsigned int i;

	if (call->args[0] != call->nr_rights || call->nr_rights > TASK_PORT_REGISTER_MAX)
		return KERN_INVALID_ARGUMENT;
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

static int ports_lookup(struct call *call)
{
	unsigned int i;

	call->ports = kvcalloc(TASK_PORT_REGISTER_MAX, sizeof(*call->ports), GFP_KERNEL_ACCOUNT);
	if (!call->ports)
		return KERN_RESOURCE_SHORTAGE;
	call->reply = REPLY_PORTS;
	call->count = TASK_PORT_REGISTER_MAX;
	mach_lock();
	for (i = 0; i < TASK_PORT_REGISTER_MAX; i++)
		if (mach_right_valid(&call->space->registered[i]))
			call->ports[i] = mach_make_send(call->space->registered[i].port);
	mach_unlock();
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

/* The current thread stops too, once it has sent the reply and received it */
static int thread_suspend(struct call *call)
{
	struct mach_port *port = call->port;
	struct darwin_stop *stop;
	int ret = KERN_SUCCESS;

	mach_lock();
	if (port->dead) {
		ret = KERN_TERMINATED;
	} else if (port->suspended == INT_MAX) {
		ret = KERN_FAILURE;
	} else if (!port->suspended) {
		stop = darwin_thread_stop(port->thread);
		if (IS_ERR(stop))
			ret = KERN_RESOURCE_SHORTAGE;
		else if (!stop)
			ret = KERN_TERMINATED;
		else
			port->stop = stop;
	}
	if (!ret)
		port->suspended++;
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

static int task_get_special_port(struct call *call)
{
	int ret = KERN_SUCCESS;

	mach_lock();
	switch (call->args[0]) {
	case TASK_KERNEL_PORT:
		set_right(call, call->space->task);
		break;
	case TASK_HOST_PORT:
		set_right(call, mach_host_port);
		break;
	case TASK_BOOTSTRAP_PORT:
		set_right(call, call->space->bootstrap.port);
		break;
	default:
		ret = KERN_INVALID_ARGUMENT;
	}
	mach_unlock();
	return ret;
}

static int task_set_special_port(struct call *call)
{
	int ret = KERN_INVALID_ARGUMENT;

	mach_lock();
	/* The others are those of the kernel. A dead port is like none. */
	if (call->args[0] == TASK_BOOTSTRAP_PORT &&
	    (!call->right->port || call->right->type == MACH_MSG_TYPE_MOVE_SEND)) {
		mach_right_drop(&call->space->bootstrap);
		if (mach_right_valid(call->right))
			swap(call->space->bootstrap, *call->right);
		ret = KERN_SUCCESS;
	}
	mach_unlock();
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

static u64 arg64(const struct call *call, unsigned int i)
{
	return call->args[i] | (u64)call->args[i + 1] << 32;
}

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

static int vm_deallocate64(struct call *call)
{
	return mach_memory_deallocate(call->space, call->port, arg64(call, 0), arg64(call, 2));
}

static int protect(u64 address, u64 size, bool set_maximum, u32 prot)
{
	/* Lowering the maximum: accepted, although nothing enforces it */
	if (set_maximum)
		return prot & ~VM_PROT_ALL ? KERN_INVALID_ARGUMENT : KERN_SUCCESS;
	return mach_vm_protect(address, size, prot);
}

static int vm_protect(struct call *call)
{
	const u32 *args = call->args;

	return protect(args[0], args[1], args[2], args[3]);
}

static int vm_protect64(struct call *call)
{
	return protect(arg64(call, 0), arg64(call, 2), call->args[4], call->args[5]);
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

struct service {
	u32			id;
	enum mach_port_kind	kind;
	enum {
		NO_RIGHT,
		ONE_RIGHT,	/* A port descriptor */
		RIGHTS,		/* A descriptor of an array */
	}			rights;
	u8			nr_args;	/* 32-bit words */
	/* If not 0, this argument is the size of an array that comes after it */
	u8			array;
	u8			array_max;
	int			(*handler)(struct call *call);
	/* Whether it checks by itself that it can act on another process */
	bool			remote;
};

static const struct service services[] = {
	{ 200,	MACH_PORT_HOST,		NO_RIGHT,	2, .handler = host_info },
	{ 202,	MACH_PORT_HOST,		NO_RIGHT,	0, .handler = host_page_size },
	{ 206,	MACH_PORT_HOST,		NO_RIGHT,	1, .handler = host_get_clock_service },
	{ 1000,	MACH_PORT_CLOCK,	NO_RIGHT,	0, .handler = clock_get_time },
	{ 3201,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_type },
	{ 3204,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_allocate },
	{ 3205,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_destroy },
	{ 3206,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_deallocate },
	{ 3207,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = port_get_refs },
	{ 3208,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = port_mod_refs },
	{ 3211,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = set_get_status },
	{ 3212,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = set_move_member },
	{ 3213,	MACH_PORT_TASK,		ONE_RIGHT,	3, .handler = port_request_notification },
	{ 3214,	MACH_PORT_TASK,		ONE_RIGHT,	1, .handler = port_insert_right },
	{ 3217,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = port_get_attributes },
	{ 3218,	MACH_PORT_TASK,		NO_RIGHT,	3, 2, 10, port_set_attributes },
	{ 3226,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = set_insert_member },
	{ 3227,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = set_extract_member },
	{ 3228,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = port_get_context },
	{ 3229,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = port_set_context },
	{ 3402,	MACH_PORT_TASK,		NO_RIGHT,	0, .handler = task_threads },
	{ 3403,	MACH_PORT_TASK,		RIGHTS,		1, .handler = ports_register },
	{ 3404,	MACH_PORT_TASK,		NO_RIGHT,	0, .handler = ports_lookup },
	{ 3409,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = task_get_special_port },
	{ 3410,	MACH_PORT_TASK,		ONE_RIGHT,	1, .handler = task_set_special_port },
	{ 3414,	MACH_PORT_TASK,		NO_RIGHT,	1, .handler = task_get_exception_ports },
	{ 3418,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = semaphore_create },
	{ 3419,	MACH_PORT_TASK,		ONE_RIGHT,	0, .handler = semaphore_destroy },
	{ 3600,	MACH_PORT_THREAD,	NO_RIGHT,	0, .handler = thread_terminate },
	{ 3603,	MACH_PORT_THREAD,	NO_RIGHT,	2, .handler = thread_get_state },
	{ 3605,	MACH_PORT_THREAD,	NO_RIGHT,	0, .handler = thread_suspend },
	{ 3606,	MACH_PORT_THREAD,	NO_RIGHT,	0, .handler = thread_resume },
	{ 3616,	MACH_PORT_THREAD,	NO_RIGHT,	3, 1, 5, thread_policy },
	{ 3801,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_allocate },
	{ 3802,	MACH_PORT_TASK,		NO_RIGHT,	2, .handler = vm_deallocate, .remote = true },
	{ 3803,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_protect },
	{ 3804,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_inherit },
	{ 3808,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_copy },
	{ 3809,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_read_overwrite },
	{ 3812,	MACH_PORT_TASK,		ONE_RIGHT,	9, .handler = vm_map, .remote = true },
	{ 3814,	MACH_PORT_TASK,		ONE_RIGHT,	7, .handler = vm_remap, .remote = true },
	{ 3816,	MACH_PORT_TASK,		ONE_RIGHT,	3, .handler = make_memory_entry, .remote = true },
	{ 3825,	MACH_PORT_TASK,		ONE_RIGHT,	5, .handler = make_memory_entry64, .remote = true },
	{ VM_MAP_64, MACH_PORT_TASK,	ONE_RIGHT,	10, .handler = vm_map, .remote = true },
	{ 3830,	MACH_PORT_TASK,		NO_RIGHT,	3, .handler = vm_purgable },
	{ 4800,	MACH_PORT_TASK,		NO_RIGHT,	5, .handler = vm_allocate64 },
	{ 4801,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_deallocate64, .remote = true },
	{ 4802,	MACH_PORT_TASK,		NO_RIGHT,	6, .handler = vm_protect64 },
	{ 4803,	MACH_PORT_TASK,		NO_RIGHT,	5, .handler = vm_inherit64 },
	{ 4807,	MACH_PORT_TASK,		NO_RIGHT,	6, .handler = vm_copy64 },
	{ 4808,	MACH_PORT_TASK,		NO_RIGHT,	6, .handler = vm_read_overwrite64 },
	{ 4811,	MACH_PORT_TASK,		ONE_RIGHT,	13, .handler = vm_map64, .remote = true },
	{ 4813,	MACH_PORT_TASK,		ONE_RIGHT,	11, .handler = vm_remap64, .remote = true },
	{ 4817,	MACH_PORT_TASK,		ONE_RIGHT,	5, .handler = make_memory_entry64, .remote = true },
	{ 4818,	MACH_PORT_TASK,		NO_RIGHT,	4, .handler = vm_purgable64 },
};

#define NDR_WORDS	(sizeof(struct mig_ndr_record) / sizeof(u32))

static int do_call(struct call *call, struct mach_message *request)
{
	const struct service *service = NULL;
	unsigned int i, words = 0, size = request->body_size / sizeof(u32);
	unsigned int nr_args;

	for (i = 0; i < ARRAY_SIZE(services); i++)
		if (services[i].id == request->header.id)
			service = &services[i];
	if (!service) {
		pr_info_ratelimited("%s[%d]: request %u is not implemented\n",
				    current->comm, task_pid_nr(current), request->header.id);
		return MIG_BAD_ID;
	}

	nr_args = service->nr_args;
	if (nr_args)
		words += NDR_WORDS;
	call->args = request->body + words;
	if (service->array) {
		if (size < words + nr_args || call->args[service->array] > service->array_max)
			return MIG_BAD_ARGUMENTS;
		nr_args += call->args[service->array];
	}
	if (size != words + nr_args ||
	    request->nr_descriptors != (service->rights != NO_RIGHT) ||
	    !!(request->header.bits & MACH_MSGH_BITS_COMPLEX) != request->nr_descriptors)
		return MIG_BAD_ARGUMENTS;
	if (service->rights != NO_RIGHT) {
		if (request->descriptors[0].type !=
		    (service->rights == ONE_RIGHT ? MACH_MSG_PORT_DESCRIPTOR :
						    MACH_MSG_OOL_PORTS_DESCRIPTOR))
			return MIG_BAD_ARGUMENTS;
		call->right = mach_descriptor_rights(&request->descriptors[0], &call->nr_rights);
	}

	if (call->port->kind != service->kind)
		return KERN_INVALID_ARGUMENT;
	/* Other than for a few requests, no process can act on another one */
	if (!service->remote &&
	    (service->kind == MACH_PORT_TASK || service->kind == MACH_PORT_THREAD) &&
	    READ_ONCE(call->port->space) != call->space)
		return KERN_FAILURE;
	return service->handler(call);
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
	if (call->reply == REPLY_RIGHT)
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
		desc = kvcalloc(nr_descs, sizeof(*desc), GFP_KERNEL_ACCOUNT | __GFP_NOFAIL);
		reply->descriptors = desc;
		reply->nr_descriptors = nr_descs;
		reply->header.bits = MACH_MSGH_BITS_COMPLEX;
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
	if (call->reply == REPLY_NAMES) {
		desc->data = call->names;
		desc->type = MACH_MSG_OOL_DESCRIPTOR;
		desc->size = call->count * sizeof(u32);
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
