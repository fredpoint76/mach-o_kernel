// SPDX-License-Identifier: GPL-2.0
/*
 * Requests to the kernel: messages sent to the port of a kernel object.
 *
 * The layout of requests and replies is the one that the interface generator
 * of Mach gives them, for these definitions: mach_host 200, clock 1000,
 * mach_port 3200, task 3400 and vm_map 3800. The reply is on its way before
 * the send returns.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/cpumask.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/param.h>
#include <linux/timekeeping.h>
#include <linux/topology.h>

#include "internal.h"

#define MAX_RESULTS	16

struct call {
	struct mach_space	*space;
	struct mach_port	*port;
	const u32		*args;
	struct mach_right	*right;		/* In the request */
	/* The reply has either results or a right */
	u32			results[MAX_RESULTS];
	unsigned int		nr_results;
	bool			has_right;
	struct mach_right	result;
};

static void set_result(struct call *call, u32 value)
{
	call->results[call->nr_results++] = value;
}

static void set_right(struct call *call, struct mach_port *port)
{
	call->has_right = true;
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

static int port_insert_right(struct call *call)
{
	int ret;

	mach_lock();
	ret = mach_right_insert_at(call->space, call->right, call->args[0]);
	mach_unlock();
	return ret;
}

/* Task */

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

/* Memory */

static int vm_allocate(struct call *call)
{
	u32 address = call->args[0];
	int ret;

	ret = mach_vm_allocate(&address, call->args[1], call->args[2]);
	set_result(call, address);
	return ret;
}

static int vm_deallocate(struct call *call)
{
	return mach_vm_deallocate(call->args[0], call->args[1]);
}

static int vm_protect(struct call *call)
{
	/* Lowering the maximum: accepted, although nothing enforces it */
	if (call->args[2])
		return call->args[3] & ~VM_PROT_ALL ? KERN_INVALID_ARGUMENT : KERN_SUCCESS;
	return mach_vm_protect(call->args[0], call->args[1], call->args[3]);
}

/* address, size, mask, flags, offset, copy, protection, its maximum, inheritance */
static int vm_map(struct call *call)
{
	const u32 *args = call->args;
	u32 address = args[0];
	int ret;

	/* There are no memory objects yet, only zeroes */
	if (call->right->port)
		return KERN_INVALID_ARGUMENT;
	ret = mach_vm_map(&address, args[1], args[2], args[3], args[6], args[8]);
	set_result(call, address);
	return ret;
}

struct service {
	u32			id;
	enum mach_port_kind	kind;
	bool			has_right;	/* One port descriptor */
	u8			nr_args;	/* 32-bit words */
	int			(*handler)(struct call *call);
};

static const struct service services[] = {
	{ 200,	MACH_PORT_HOST,		false,	2, host_info },
	{ 202,	MACH_PORT_HOST,		false,	0, host_page_size },
	{ 206,	MACH_PORT_HOST,		false,	1, host_get_clock_service },
	{ 1000,	MACH_PORT_CLOCK,	false,	0, clock_get_time },
	{ 3201,	MACH_PORT_TASK,		false,	1, port_type },
	{ 3204,	MACH_PORT_TASK,		false,	1, port_allocate },
	{ 3205,	MACH_PORT_TASK,		false,	1, port_destroy },
	{ 3206,	MACH_PORT_TASK,		false,	1, port_deallocate },
	{ 3207,	MACH_PORT_TASK,		false,	2, port_get_refs },
	{ 3208,	MACH_PORT_TASK,		false,	3, port_mod_refs },
	{ 3214,	MACH_PORT_TASK,		true,	1, port_insert_right },
	{ 3409,	MACH_PORT_TASK,		false,	1, task_get_special_port },
	{ 3410,	MACH_PORT_TASK,		true,	1, task_set_special_port },
	{ 3418,	MACH_PORT_TASK,		false,	2, semaphore_create },
	{ 3419,	MACH_PORT_TASK,		true,	0, semaphore_destroy },
	{ 3801,	MACH_PORT_TASK,		false,	3, vm_allocate },
	{ 3802,	MACH_PORT_TASK,		false,	2, vm_deallocate },
	{ 3803,	MACH_PORT_TASK,		false,	4, vm_protect },
	{ 3812,	MACH_PORT_TASK,		true,	9, vm_map },
};

#define HEADER_WORDS	(sizeof(struct mach_msg_header) / sizeof(u32))
#define NDR_WORDS	(sizeof(struct mig_ndr_record) / sizeof(u32))
/* The number of descriptors, and one */
#define RIGHT_WORDS	(1 + sizeof(struct mach_msg_descriptor) / sizeof(u32))

static int do_call(struct call *call, struct mach_message *request)
{
	const struct service *service = NULL;
	unsigned int i, words = HEADER_WORDS;

	for (i = 0; i < ARRAY_SIZE(services); i++)
		if (services[i].id == request->header.id)
			service = &services[i];
	if (!service) {
		pr_info_ratelimited("%s[%d]: request %u is not implemented\n",
				    current->comm, task_pid_nr(current), request->header.id);
		return MIG_BAD_ID;
	}

	if (service->has_right)
		words += RIGHT_WORDS;
	if (service->nr_args)
		words += NDR_WORDS;
	call->args = request->data + words;
	words += service->nr_args;
	if (request->size != words * sizeof(u32) ||
	    request->nr_descriptors != service->has_right ||
	    !!(request->header.bits & MACH_MSGH_BITS_COMPLEX) != service->has_right)
		return MIG_BAD_ARGUMENTS;
	if (service->has_right) {
		if (request->descriptors[0].user.type != MACH_MSG_PORT_DESCRIPTOR)
			return MIG_BAD_ARGUMENTS;
		call->right = &request->descriptors[0].right;
	}

	if (call->port->kind != service->kind)
		return KERN_INVALID_ARGUMENT;
	/* No process can act on another one */
	if (service->kind == MACH_PORT_TASK && call->port != call->space->task)
		return KERN_FAILURE;
	return service->handler(call);
}

static struct mach_message *make_reply(struct call *call, u32 id, int ret)
{
	static const struct mig_ndr_record ndr = { .int_rep = 1 };
	unsigned int words = HEADER_WORDS;
	struct mach_message *reply;

	if (ret) {
		call->nr_results = 0;
		call->has_right = false;
	}
	if (call->has_right)
		words += RIGHT_WORDS;
	else
		words += NDR_WORDS + 1 + call->nr_results;

	reply = mach_message_alloc(words * sizeof(u32), GFP_KERNEL | __GFP_NOFAIL);
	reply->header.id = id;
	if (call->has_right) {
		reply->descriptors = kvcalloc(1, sizeof(*reply->descriptors),
					      GFP_KERNEL_ACCOUNT | __GFP_NOFAIL);
		reply->nr_descriptors = 1;
		reply->descriptors[0].right = call->result;
		reply->descriptors[0].user.type = MACH_MSG_PORT_DESCRIPTOR;
		reply->header.bits = MACH_MSGH_BITS_COMPLEX;
		reply->data[HEADER_WORDS] = 1;
	} else {
		memcpy(&reply->data[HEADER_WORDS], &ndr, sizeof(ndr));
		reply->data[HEADER_WORDS + NDR_WORDS] = ret;
		memcpy(&reply->data[HEADER_WORDS + NDR_WORDS + 1], call->results,
		       call->nr_results * sizeof(u32));
	}
	return reply;
}

void mach_service(struct mach_space *space, struct mach_message *request)
{
	struct call call = { .space = space, .port = request->dest.port };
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
