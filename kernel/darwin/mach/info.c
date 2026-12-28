// SPDX-License-Identifier: GPL-2.0
/*
 * What the kernel tells about the computer, a process and its threads: times,
 * memory, load.
 *
 * Each function gets the size of @info in 32-bit words and sets how many it
 * has written. The caller has room for what is written here.
 */
#include <linux/cpumask.h>
#include <linux/darwin.h>
#include <linux/kernel_stat.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/sched/cputime.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/vmstat.h>

#include "internal.h"

/* The unit of processor time, which does not depend on HZ */
#define TICK_NS		(10 * NSEC_PER_MSEC)

static void put_time(u32 *to, u64 ns)
{
	u32 rest;

	to[0] = div_u64_rem(ns, NSEC_PER_SEC, &rest);
	to[1] = rest / NSEC_PER_USEC;
}

static void put64(u32 *to, u64 value)
{
	to[0] = lower_32_bits(value);
	to[1] = upper_32_bits(value);
}

/* The whole computer */

struct memory_counts {
	/* Pages now: free, active, inactive, others */
	u64 now[4];
	/*
	 * Pages since the start: filled with zeroes, active again, read, written
	 * to get memory back, faults, copies on write, lookups in the cache and
	 * those that found something. Linux does not count all of this.
	 */
	u64 past[8];
};

static int count_memory(struct memory_counts *counts)
{
	unsigned long *events;
	u64 known;

	events = kcalloc(NR_VM_EVENT_ITEMS, sizeof(*events), GFP_KERNEL);
	if (!events)
		return KERN_RESOURCE_SHORTAGE;
	*counts = (struct memory_counts){};
	counts->now[0] = global_zone_page_state(NR_FREE_PAGES);
	counts->now[1] = global_node_page_state(NR_ACTIVE_ANON) +
			 global_node_page_state(NR_ACTIVE_FILE);
	counts->now[2] = global_node_page_state(NR_INACTIVE_ANON) +
			 global_node_page_state(NR_INACTIVE_FILE);
	known = counts->now[0] + counts->now[1] + counts->now[2];
	if (totalram_pages() > known)
		counts->now[3] = totalram_pages() - known;
#ifdef CONFIG_VM_EVENT_COUNTERS
	all_vm_events(events);
	counts->past[1] = events[PGACTIVATE];
	/* In sectors */
	counts->past[2] = events[PGPGIN] >> (PAGE_SHIFT - 9);
#ifdef CONFIG_SWAP
	counts->past[3] = events[PSWPOUT];
#endif
	counts->past[4] = events[PGFAULT];
#endif
	kfree(events);
	return KERN_SUCCESS;
}

/* The end of both layouts is about memory that can be thrown away: there is none */
static int memory_info(u32 *info, u32 *count)
{
	struct memory_counts counts;
	unsigned int i, size = HOST_VM_INFO_COUNT;
	int ret;

	if (*count < HOST_VM_INFO_REV0_COUNT)
		return KERN_FAILURE;
	ret = count_memory(&counts);
	if (ret)
		return ret;
	/* Two revisions added to it */
	if (*count < HOST_VM_INFO_COUNT)
		size = *count < HOST_VM_INFO_REV1_COUNT ? HOST_VM_INFO_REV0_COUNT :
							  HOST_VM_INFO_REV1_COUNT;
	memset(info, 0, size * sizeof(*info));
	for (i = 0; i < ARRAY_SIZE(counts.now); i++)
		*info++ = min_t(u64, counts.now[i], U32_MAX);
	for (i = 0; i < ARRAY_SIZE(counts.past); i++)
		*info++ = min_t(u64, counts.past[i], U32_MAX);
	*count = size;
	return KERN_SUCCESS;
}

static int memory_info64(u32 *info, u32 *count)
{
	struct memory_counts counts;
	unsigned int i;
	int ret;

	if (*count < HOST_VM_INFO64_COUNT)
		return KERN_FAILURE;
	ret = count_memory(&counts);
	if (ret)
		return ret;
	*count = HOST_VM_INFO64_COUNT;
	memset(info, 0, HOST_VM_INFO64_COUNT * sizeof(*info));
	for (i = 0; i < ARRAY_SIZE(counts.now); i++)
		*info++ = min_t(u64, counts.now[i], U32_MAX);
	for (i = 0; i < ARRAY_SIZE(counts.past); i++, info += 2)
		put64(info, counts.past[i]);
	return KERN_SUCCESS;
}

/* Averages of how many threads want to run, and how much of the processors is left */
static int load_info(u32 *info, u32 *count)
{
	u32 load, cpus = num_online_cpus() * LOAD_SCALE;
	unsigned int i;

	if (*count < HOST_LOAD_INFO_COUNT)
		return KERN_FAILURE;
	for (i = 0; i < 3; i++) {
		load = (u64)READ_ONCE(avenrun[i]) * LOAD_SCALE >> FSHIFT;
		info[i] = load;
		info[3 + i] = load < cpus ? cpus - load :
					    (u64)cpus * LOAD_SCALE / (load + LOAD_SCALE);
	}
	*count = HOST_LOAD_INFO_COUNT;
	return KERN_SUCCESS;
}

/* User, system, idle and nice. These are 32-bit counters that wrap. */
static int processor_info(u32 *info, u32 *count)
{
	struct kernel_cpustat stat;
	u64 ns[4] = {};
	unsigned int i;

	if (*count < ARRAY_SIZE(ns))
		return KERN_FAILURE;
	for_each_possible_cpu(i) {
		kcpustat_cpu_fetch(&stat, i);
		ns[0] += stat.cpustat[CPUTIME_USER];
		ns[1] += stat.cpustat[CPUTIME_SYSTEM] + stat.cpustat[CPUTIME_IRQ] +
			 stat.cpustat[CPUTIME_SOFTIRQ] + stat.cpustat[CPUTIME_STEAL];
		ns[2] += kcpustat_field_idle(i) + kcpustat_field_iowait(i);
		ns[3] += stat.cpustat[CPUTIME_NICE];
	}
	for (i = 0; i < ARRAY_SIZE(ns); i++)
		info[i] = div_u64(ns[i], TICK_NS);
	*count = ARRAY_SIZE(ns);
	return KERN_SUCCESS;
}

/* @wide for the request that has 64-bit counters too */
int mach_host_statistics(u32 flavor, bool wide, u32 *info, u32 *count)
{
	switch (flavor) {
	case HOST_LOAD_INFO:
		return load_info(info, count);
	case HOST_VM_INFO:
		return memory_info(info, count);
	case HOST_CPU_LOAD_INFO:
		return processor_info(info, count);
	case HOST_VM_INFO64:
		if (wide)
			return memory_info64(info, count);
		break;
	}
	return KERN_INVALID_ARGUMENT;
}

/* The current process */

struct usage {
	/* Of the threads that there are, and of those that have ended */
	u64 user, system, past_user, past_system;
	unsigned long faults, major, switches;
};

static void get_usage(struct usage *usage)
{
	struct signal_struct *signal = current->signal;
	struct task_struct *thread;
	u64 user, system;

	*usage = (struct usage){};
	rcu_read_lock();
	for_each_thread(current, thread) {
		task_cputime_adjusted(thread, &user, &system);
		usage->user += user;
		usage->system += system;
		usage->faults += thread->min_flt + thread->maj_flt;
		usage->major += thread->maj_flt;
		usage->switches += thread->nvcsw + thread->nivcsw;
	}
	rcu_read_unlock();
	read_seqlock_excl(&signal->stats_lock);
	usage->past_user = signal->utime;
	usage->past_system = signal->stime;
	usage->faults += signal->min_flt + signal->maj_flt;
	usage->major += signal->maj_flt;
	usage->switches += signal->nvcsw + signal->nivcsw;
	read_sequnlock_excl(&signal->stats_lock);
}

/* Exact: the usual count can be 0 for a small process */
static u64 resident_size(void)
{
	return (u64)get_mm_rss_sum(current->mm) << PAGE_SHIFT;
}

/* Suspensions, memory, times of the threads that have ended, policy */
static void basic_info(u32 *info, bool wide, u64 resident)
{
	u64 size = (u64)current->mm->total_vm << PAGE_SHIFT;
	struct usage usage;

	get_usage(&usage);
	*info++ = 0;
	if (wide) {
		put64(info, size);
		put64(info + 2, resident);
		info += 4;
	} else {
		*info++ = min_t(u64, size, U32_MAX);
		*info++ = min_t(u64, resident, U32_MAX);
	}
	put_time(info, usage.past_user);
	put_time(info + 2, usage.past_system);
	info[4] = POLICY_TIMESHARE;
}

static void task_basic_info(u32 *info)
{
	u64 size = (u64)current->mm->total_vm << PAGE_SHIFT, resident = resident_size();
	struct usage usage;

	get_usage(&usage);
	put64(info, size);
	put64(info + 2, resident);
	put64(info + 4, max(resident, (u64)get_mm_hiwater_rss(current->mm) << PAGE_SHIFT));
	put_time(info + 6, usage.past_user);
	put_time(info + 8, usage.past_system);
	info[10] = POLICY_TIMESHARE;
	info[11] = 0;	/* Not suspended */
}

static u64 memory_of_kind(int kind)
{
	return (u64)get_mm_counter_sum(current->mm, kind) << PAGE_SHIFT;
}

/*
 * What is in memory, by where it goes when memory is short: "internal" to swap,
 * "external" back to its file. Swap takes the place of the compressor. Linux
 * only keeps the peak of the total, so the others are what there is now.
 *
 * XNU has added to the end several times. It fills the largest version that
 * there is room for, and says which with the size.
 */
static int task_vm_info(u32 *info, u32 *count)
{
	static const u8 revisions[] = {
		TASK_VM_INFO_REV6_COUNT, TASK_VM_INFO_REV5_COUNT, TASK_VM_INFO_REV4_COUNT,
		TASK_VM_INFO_REV3_COUNT, TASK_VM_INFO_REV2_COUNT, TASK_VM_INFO_REV1_COUNT,
		TASK_VM_INFO_REV0_COUNT,
	};
	u64 internal = memory_of_kind(MM_ANONPAGES) + memory_of_kind(MM_SHMEMPAGES);
	u64 external = memory_of_kind(MM_FILEPAGES), swapped = memory_of_kind(MM_SWAPENTS);
	struct mm_struct *mm = current->mm;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(revisions) && *count < revisions[i]; i++)
		;
	if (i == ARRAY_SIZE(revisions))
		return KERN_INVALID_ARGUMENT;
	*count = revisions[i];

	/* No device, nothing reusable or volatile, no other account, no limit */
	memset(info, 0, *count * sizeof(*info));
	put64(info, (u64)mm->total_vm << PAGE_SHIFT);
	info[2] = READ_ONCE(mm->map_count);
	info[3] = PAGE_SIZE;
	put64(info + 4, internal + external);
	put64(info + 6, max(internal + external, (u64)get_mm_hiwater_rss(mm) << PAGE_SHIFT));
	put64(info + 12, internal);
	put64(info + 14, internal);
	put64(info + 16, external);
	put64(info + 18, external);
	put64(info + 30, swapped);
	put64(info + 32, swapped);
	put64(info + 34, swapped);
	if (*count >= TASK_VM_INFO_REV1_COUNT)
		put64(info + 36, internal + swapped);
	if (*count >= TASK_VM_INFO_REV2_COUNT)
		put64(info + 40, TASK_SIZE);
	if (*count >= TASK_VM_INFO_REV3_COUNT)
		put64(info + 42, internal + swapped);
	return KERN_SUCCESS;
}

/* The same as in the trailer of a message that it sends */
static void audit_token(u32 *info)
{
	struct user_namespace *ns = current_user_ns();
	const struct cred *cred = current_cred();

	darwin_audit_ids(&info[0], (s32 *)&info[6]);
	info[1] = from_kuid_munged(ns, cred->euid);
	info[2] = from_kgid_munged(ns, cred->egid);
	info[3] = from_kuid_munged(ns, cred->uid);
	info[4] = from_kgid_munged(ns, cred->gid);
	info[5] = task_tgid_vnr(current);
	info[7] = darwin_pid_version(current);
}

int mach_task_info(u32 flavor, u32 *info, u32 *count)
{
	static const u8 counts[] = {
		[TASK_ABSOLUTETIME_INFO] = 8,
		[TASK_EVENTS_INFO] = 8,
		[TASK_THREAD_TIMES_INFO] = 4,
		[TASK_BASIC_INFO_32] = 8,
		[TASK_BASIC_INFO_64] = 10,
		[TASK_BASIC2_INFO_32] = 8,
		[TASK_SECURITY_TOKEN] = 2,
		[TASK_AUDIT_TOKEN] = 8,
		[MACH_TASK_BASIC_INFO] = 12,
		[TASK_FLAGS_INFO] = 1,
	};
	struct usage usage;
	u64 most;

	if (flavor == TASK_DYLD_INFO) {
		/* At first there was no word to tell if the list is 64-bit */
		if (*count < 4)
			return KERN_INVALID_ARGUMENT;
		put64(info, current->mm->darwin_dyld_info);
		put64(info + 2, current->mm->darwin_dyld_info_size);
		if (*count > 4)
			info[4] = mach_is_64bit();
		*count = min(*count, 5U);
		return KERN_SUCCESS;
	}
	if (flavor == TASK_VM_INFO || flavor == TASK_VM_INFO_PURGEABLE)
		return task_vm_info(info, count);

	/* On arm64, the older number is for 32 bits and there is another */
	if (IS_ENABLED(CONFIG_ARM64) && flavor == TASK_BASIC_INFO_64)
		flavor = TASK_BASIC_INFO_32;
	else if (IS_ENABLED(CONFIG_ARM64) && flavor == TASK_BASIC_INFO_64_2)
		flavor = TASK_BASIC_INFO_64;
	else if (flavor == TASK_BASIC_INFO_64_2)
		return KERN_INVALID_ARGUMENT;

	if (flavor >= ARRAY_SIZE(counts) || !counts[flavor] || *count < counts[flavor])
		return KERN_INVALID_ARGUMENT;
	*count = counts[flavor];

	switch (flavor) {
	case TASK_BASIC_INFO_32:
	case TASK_BASIC_INFO_64:
		basic_info(info, flavor == TASK_BASIC_INFO_64, resident_size());
		return KERN_SUCCESS;
	case TASK_BASIC2_INFO_32:
		/* The most that it was */
		most = (u64)get_mm_hiwater_rss(current->mm) << PAGE_SHIFT;
		basic_info(info, false, max(most, resident_size()));
		return KERN_SUCCESS;
	case MACH_TASK_BASIC_INFO:
		task_basic_info(info);
		return KERN_SUCCESS;
	case TASK_SECURITY_TOKEN:
		info[0] = from_kuid_munged(current_user_ns(), current_euid());
		info[1] = from_kgid_munged(current_user_ns(), current_egid());
		return KERN_SUCCESS;
	case TASK_AUDIT_TOKEN:
		audit_token(info);
		return KERN_SUCCESS;
	case TASK_FLAGS_INFO:
		info[0] = mach_is_64bit() ? TF_LP64 | TF_64B_DATA : 0;
		return KERN_SUCCESS;
	}
	get_usage(&usage);
	switch (flavor) {
	case TASK_ABSOLUTETIME_INFO:
		put64(info, usage.user + usage.past_user);
		put64(info + 2, usage.system + usage.past_system);
		put64(info + 4, usage.user);
		put64(info + 6, usage.system);
		break;
	case TASK_THREAD_TIMES_INFO:
		put_time(info, usage.user);
		put_time(info + 2, usage.system);
		break;
	case TASK_EVENTS_INFO:
		/* Copies on write, messages and system calls are not counted */
		memset(info, 0, 8 * sizeof(*info));
		info[0] = usage.faults;
		info[1] = usage.major;
		info[7] = usage.switches;
		break;
	}
	return KERN_SUCCESS;
}

/* A thread of the current process */

static void thread_basic_info(struct task_struct *task, u32 suspended, u32 *info)
{
	u32 state = READ_ONCE(task->__state), usage = 0;
	u64 user, system;

	if (task == current || state == TASK_RUNNING) {
		state = TH_STATE_RUNNING;
		usage = min_t(u32, TH_USAGE_SCALE, READ_ONCE(task->se.avg.util_avg) *
						   TH_USAGE_SCALE / SCHED_CAPACITY_SCALE);
	} else if (suspended) {
		state = TH_STATE_STOPPED;
	} else {
		state = state & TASK_UNINTERRUPTIBLE ? TH_STATE_UNINTERRUPTIBLE : TH_STATE_WAITING;
	}
	task_cputime_adjusted(task, &user, &system);
	put_time(info, user);
	put_time(info + 2, system);
	info[4] = usage;
	info[5] = POLICY_TIMESHARE;
	info[6] = state;
	info[7] = 0;	/* Flags */
	info[8] = suspended;
	info[9] = 0;	/* How long it has slept: never told by XNU */
}

/*
 * All threads share the processors, with the priorities that XNU gives them at
 * first: the highest, the base, the current one, and no lowered one.
 */
static void thread_priorities(u32 *info)
{
	info[0] = 63;
	info[1] = 31;
	info[2] = 31;
	info[3] = false;
	info[4] = -1;
}

/* Times in ns, what the basic information has, priorities and the name */
static void thread_extended_info(struct task_struct *task, u32 suspended, u32 *info)
{
	u32 basic[THREAD_BASIC_INFO_COUNT], priorities[THREAD_SCHED_TIMESHARE_INFO_COUNT];
	char name[TASK_COMM_LEN], process[TASK_COMM_LEN];
	u64 user, system;

	thread_basic_info(task, suspended, basic);
	thread_priorities(priorities);
	task_cputime_adjusted(task, &user, &system);
	put64(info, user);
	put64(info + 2, system);
	info[4] = basic[4];
	info[5] = basic[5];
	info[6] = basic[6];
	info[7] = basic[7];
	info[8] = basic[9];
	info[9] = priorities[2];
	info[10] = priorities[1];
	info[11] = priorities[0];

	/* Linux gives a new thread the name of its creator, and Darwin none */
	memset(info + 12, 0, 64);
	get_task_comm(name, task);
	rcu_read_lock();
	get_task_comm(process, READ_ONCE(task->group_leader));
	rcu_read_unlock();
	if (strcmp(name, process))
		strscpy((char *)(info + 12), name, 64);
}

int mach_thread_info(struct mach_port *port, u32 flavor, u32 *info, u32 *count)
{
	struct task_struct *task;
	int ret = KERN_SUCCESS;
	u64 handle, queue;
	u32 suspended;

	task = get_pid_task(port->thread, PIDTYPE_PID);
	if (!task)
		return KERN_TERMINATED;
	if (READ_ONCE(task->flags) & PF_EXITING) {
		put_task_struct(task);
		return KERN_TERMINATED;
	}

	switch (flavor) {
	case THREAD_BASIC_INFO:
		if (*count < THREAD_BASIC_INFO_COUNT)
			goto invalid;
		mach_lock();
		suspended = port->suspended;
		mach_unlock();
		thread_basic_info(task, suspended, info);
		*count = THREAD_BASIC_INFO_COUNT;
		break;
	case THREAD_EXTENDED_INFO:
		if (*count < THREAD_EXTENDED_INFO_COUNT)
			goto invalid;
		mach_lock();
		suspended = port->suspended;
		mach_unlock();
		thread_extended_info(task, suspended, info);
		*count = THREAD_EXTENDED_INFO_COUNT;
		break;
	case THREAD_IDENTIFIER_INFO:
		if (*count < THREAD_IDENTIFIER_INFO_COUNT)
			goto invalid;
		darwin_thread_handles(task, &handle, &queue);
		/* The same as thread_selfid() gives */
		put64(info, pid_vnr(port->thread));
		put64(info + 2, handle);
		put64(info + 4, queue);
		*count = THREAD_IDENTIFIER_INFO_COUNT;
		break;
	case THREAD_SCHED_TIMESHARE_INFO:
		if (*count < THREAD_SCHED_TIMESHARE_INFO_COUNT)
			goto invalid;
		thread_priorities(info);
		*count = THREAD_SCHED_TIMESHARE_INFO_COUNT;
		break;
	case THREAD_SCHED_RR_INFO:
	case THREAD_SCHED_FIFO_INFO:
		ret = KERN_INVALID_POLICY;
		break;
	default:
		goto invalid;
	}
	put_task_struct(task);
	return ret;
invalid:
	put_task_struct(task);
	return KERN_INVALID_ARGUMENT;
}
