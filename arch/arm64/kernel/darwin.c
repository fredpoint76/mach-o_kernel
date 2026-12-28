// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin system call convention on arm64.
 *
 * number	X16, whatever the immediate of the SVC instruction is
 * arguments	X0 to X8
 * result	X0, with a second one in X1
 * error	carry set, positive errno in X0
 *
 * Only the low half of X16 counts. Positive numbers are BSD system calls and
 * negative ones are Mach traps, except for a few that have their own meaning.
 */
#include <linux/cpufeature.h>
#include <linux/darwin.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/personality.h>
#include <linux/prctl.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/syscalls.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>

#include <asm/cacheflush.h>
#include <asm/darwin.h>
#include <asm/pointer_auth.h>
#include <asm/syscall.h>
#include <asm/syscall_wrapper.h>
#include <asm/tlbflush.h>

#include "../../../kernel/darwin/internal.h"

#define TRAP_ABSOLUTE_TIME	(-3)
#define TRAP_CONTINUOUS_TIME	(-4)
#define TRAP_PLATFORM		S32_MIN

/* What TRAP_PLATFORM does, in X3 */
#define PLATFORM_FLUSH_ICACHE	0
#define PLATFORM_FLUSH_DCACHE	1
#define PLATFORM_SET_CTHREAD	2
#define PLATFORM_GET_CTHREAD	3

#define OLD_SYSCALLS(X)							\
	X(access) X(chmod) X(chown) X(dup2) X(lchown) X(link) X(mkdir)	\
	X(mknod) X(poll) X(readlink) X(rename) X(rmdir) X(symlink)	\
	X(unlink)

#define DECLARE_OLD(name)	asmlinkage long __arm64_sys_##name(const struct pt_regs *regs);
#define OLD_ENTRY(name)		[__NR_##name - DARWIN_NR_OLD] = __arm64_sys_##name,

OLD_SYSCALLS(DECLARE_OLD)

static const syscall_fn_t old_syscalls[] = { OLD_SYSCALLS(OLD_ENTRY) };

/* Run a Linux system call with arguments that were already converted. */
s64 darwin_linux_syscall(bool abi32, unsigned int nr, const u64 *args)
{
	struct pt_regs regs = {};

	/* This is where the first argument is taken from */
	regs.orig_x0 = args[0];
	for (int i = 0; i < 6; i++)
		regs.regs[i] = args[i];

	if (nr < __NR_syscalls)
		return sys_call_table[array_index_nospec(nr, __NR_syscalls)](&regs);

	nr -= DARWIN_NR_OLD;
	if (nr < ARRAY_SIZE(old_syscalls))
		return old_syscalls[array_index_nospec(nr, ARRAY_SIZE(old_syscalls))](&regs);

	return -ENOSYS;
}

/*
 * The child is told apart by a second return value of 1. It gets 0 as the first
 * one, where XNU gives its own pid, which the libSystem stub overwrites.
 *
 * With @vfork, it has the memory of its parent, which waits for it to run another
 * program or to exit.
 */
s64 darwin_arch_fork(bool vfork)
{
	struct kernel_clone_args args = {
		.flags		= vfork ? CLONE_VFORK | CLONE_VM : 0,
		.exit_signal	= SIGCHLD,
	};
	struct pt_regs *regs = current_pt_regs();
	u64 x1 = regs->regs[1], pstate = regs->pstate;
	pid_t pid;

	regs->regs[1] = 1;
	regs->pstate &= ~PSR_C_BIT;
	pid = kernel_clone(&args);
	regs->regs[1] = x1;
	regs->pstate = pstate;

	return pid;
}

/* Set up what the address space of a Darwin process has besides its program. */
int darwin_arch_setup_mm(void)
{
	return darwin_map_commpage();
}

static void set_thread_data(u64 data)
{
	if (data & DARWIN_CPU_MASK)
		return;
	/* As on XNU, an invalid address counts as 0 */
	current->thread.uw.tp2_value = data < TASK_SIZE ? data : 0;
}

static void set_thread_start(struct pt_regs *regs, u64 pc, u64 sp)
{
	start_thread_common(regs, pc, PSR_MODE_EL0t | (regs->pstate & PSR_SSBS_BIT));
	regs->sp = round_down(sp, 16);
	/* There is no system call to restart */
	forget_syscall(regs);
}

/* The current thread goes to a function of Libc. The registers are the ABI. */
void darwin_arch_start_thread(const struct darwin_thread_regs *start, bool abi32)
{
	struct pt_regs *regs = current_pt_regs();

	set_thread_start(regs, start->ip, start->sp);
	for (int i = 0; i < ARRAY_SIZE(start->args); i++)
		regs->regs[i] = start->args[i];
	if (start->data)
		set_thread_data(start->data);
}

/* A new thread, which has not run yet, starts with darwin_workq_start() */
void darwin_arch_start_workq(struct task_struct *task, bool abi32)
{
	struct pt_regs *regs = task_pt_regs(task);

	set_thread_start(regs, DARWIN_COMMPAGE_TEXT, regs->sp);
}

/* Layouts of the registers. The first one is the other one after its header. */
#define ARM_THREAD_STATE		1
#define ARM_THREAD_STATE64		6
#define ARM_THREAD_STATE_COUNT		70
#define ARM_THREAD_STATE64_COUNT	68

static_assert(ARM_THREAD_STATE_COUNT <= DARWIN_THREAD_STATE_MAX);

int darwin_arch_thread_state(struct task_struct *task, u32 flavor, u32 *state, u32 *count)
{
	const struct pt_regs *regs = task_pt_regs(task);
	u32 size = ARM_THREAD_STATE64_COUNT;

	if (flavor == ARM_THREAD_STATE)
		size = ARM_THREAD_STATE_COUNT;
	else if (flavor != ARM_THREAD_STATE64)
		return -EINVAL;
	if (*count < size)
		return -EINVAL;
	*count = size;

	if (flavor == ARM_THREAD_STATE) {
		*state++ = ARM_THREAD_STATE64;
		*state++ = ARM_THREAD_STATE64_COUNT;
	}
	/* X0 to X30, SP, PC, then two fields of 32 bits */
	memcpy(state, regs->regs, sizeof(regs->regs));
	memcpy(state + 62, &regs->sp, sizeof(regs->sp));
	memcpy(state + 64, &regs->pc, sizeof(regs->pc));
	state[66] = regs->pstate;
	state[67] = 0;
	return 0;
}

/* What the thread gave last, or 0 */
u64 darwin_arch_thread_data(struct task_struct *task)
{
	return task->thread.uw.tp2_value;
}

/*
 * Make what a program has written visible to the instruction fetch. For XNU, the
 * call for data writes it back to memory, which only matters to devices: do the
 * same as for instructions.
 */
static void flush_cache(unsigned long start, unsigned long size)
{
	unsigned long end = start + size;

	if (end < start || !access_ok((const void __user *)start, size))
		return;

	while (start < end && !fatal_signal_pending(current)) {
		unsigned long next = min(end, PAGE_ALIGN_DOWN(start) + PAGE_SIZE);

		if (cpus_have_final_cap(ARM64_WORKAROUND_1542419)) {
			/* As for 32-bit programs, with an ASID that is not used */
			__tlbi(aside1is, 0UL);
			__tlbi_sync_s1ish(current->mm);
		}
		if (caches_clean_inval_user_pou(start, next))
			return;
		start = next;
		cond_resched();
	}
}

/* These calls have no way to fail */
static void platform_call(struct pt_regs *regs)
{
	switch ((u32)regs->regs[3]) {
	case PLATFORM_FLUSH_ICACHE:
	case PLATFORM_FLUSH_DCACHE:
		flush_cache(regs->regs[0], regs->regs[1]);
		break;
	case PLATFORM_SET_CTHREAD:
		set_thread_data(regs->regs[0]);
		break;
	case PLATFORM_GET_CTHREAD:
		regs->regs[0] = current->thread.uw.tp2_value;
		break;
	}
}

static void set_return(struct pt_regs *regs, struct darwin_call *call, s64 ret)
{
	if (call->keep_regs)
		return;

	switch (ret) {
	case -ERESTARTSYS:
	case -ERESTARTNOINTR:
	case -ERESTARTNOHAND:
		/* Left as is for arch_do_signal_or_restart() */
		regs->regs[0] = ret;
		return;
	case -ERESTART_RESTARTBLOCK:
		/* The restart uses a Linux system call number */
		ret = -EINTR;
		break;
	}

	/* The value is final, even if it looks like one that asks for a restart */
	forget_syscall(regs);

	if (ret < 0 && ret >= -MAX_ERRNO) {
		regs->regs[0] = darwin_errno(-ret) | call->error_flags;
		regs->regs[1] = 0;
		regs->pstate |= PSR_C_BIT;
		return;
	}

	regs->regs[0] = ret;
	regs->regs[1] = call->rval2;
	regs->pstate &= ~PSR_C_BIT;
}

void darwin_syscall_enter(struct pt_regs *regs)
{
	struct darwin_call call = {};
	const struct darwin_sysent *ent;
	int nr = regs->syscallno;
	bool indirect;
	s64 ret;

	if (nr < 0) {
		/* None of these is restarted, nor has an error in the carry */
		forget_syscall(regs);
		switch (nr) {
		case TRAP_ABSOLUTE_TIME:
			/* The unit is what mach_timebase_info() says: nanoseconds */
			regs->regs[0] = ktime_get_ns();
			break;
		case TRAP_CONTINUOUS_TIME:
			/* Goes on while the system sleeps */
			regs->regs[0] = ktime_get_boottime_ns();
			break;
		case TRAP_PLATFORM:
			platform_call(regs);
			break;
		default:
			regs->regs[0] = darwin_mach_trap(-nr, regs);
		}
		return;
	}

	if (nr == DARWIN_COMMPAGE_WORKQ) {
		set_return(regs, &call, darwin_workq_start(&call));
		return;
	}

	/* syscall(): the number is the first argument */
	indirect = nr == 0;
	call.nr = indirect ? regs->regs[0] & 0xffff : nr & 0xffff;

	ent = darwin_sysent_lookup(call.nr);
	if (!ent) {
		pr_debug_ratelimited("%s[%d]: Darwin system call %u is missing\n",
				     current->comm, task_pid_nr(current), call.nr);
		set_return(regs, &call, -ENOSYS);
		return;
	}

	static_assert(DARWIN_MAX_ARGS < ARRAY_SIZE(regs->regs));
	for (int i = 0; ent->args[i]; i++) {
		call.args[i] = regs->regs[i + indirect];
		if (ent->args[i] == 'i')
			call.args[i] = (s64)(s32)call.args[i];
	}

	if (ent->fn)
		ret = ent->fn(&call);
	else
		ret = darwin_linux_syscall(false, ent->linux64, call.args);
	set_return(regs, &call, ret);
}

/*
 * With a key that is off, the instructions to sign and check pointers leave them
 * as they are, and calls to a signed pointer accept one that is not.
 */
void darwin_disable_pointer_auth(void)
{
#ifdef CONFIG_ARM64_PTR_AUTH
	if (system_supports_address_auth())
		ptrauth_set_enabled_keys(current, PR_PAC_APIAKEY |
					 PR_PAC_APDAKEY | PR_PAC_APDBKEY, 0);
#endif
}
EXPORT_SYMBOL_GPL(darwin_disable_pointer_auth);

void darwin_randomize_exec(void)
{
	if (!(current->personality & ADDR_NO_RANDOMIZE) &&
	    READ_ONCE(randomize_va_space))
		current->flags |= PF_RANDOMIZE;
}
EXPORT_SYMBOL_GPL(darwin_randomize_exec);
