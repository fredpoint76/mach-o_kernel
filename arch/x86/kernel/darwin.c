// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin system call convention on x86.
 *
 *		number	arguments		error
 * i386		EAX	stack, after a slot	carry set, positive errno in EAX
 * x86_64	RAX	registers, as on Linux	carry set, positive errno in RAX
 *
 * The number also selects the kind of call. On i386, negative numbers are Mach
 * traps. On x86_64 the high byte holds a class.
 */
#include <linux/darwin.h>
#include <linux/errno.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/uaccess.h>

#include <asm/darwin.h>
#include <asm/syscall.h>

#include "../../../kernel/darwin/internal.h"

#define SYSCALL_CLASS(nr)	(((nr) >> 24) & 0xff)
#define SYSCALL_CLASS_MACH	1
#define SYSCALL_CLASS_UNIX	2
#define SYSCALL_NUMBER(nr)	((nr) & 0xffffff)

/* Run a Linux system call with arguments that were already converted. */
s64 darwin_linux_syscall(bool abi32, unsigned int nr, const u64 *args)
{
	struct pt_regs regs = {};

	if (abi32) {
		regs.bx = args[0];
		regs.cx = args[1];
		regs.dx = args[2];
		regs.si = args[3];
		regs.di = args[4];
		regs.bp = args[5];
#if defined(CONFIG_X86_32) || defined(CONFIG_IA32_EMULATION)
		return darwin_ia32_syscall(&regs, nr);
#endif
	}
#ifdef CONFIG_X86_64
	regs.di = args[0];
	regs.si = args[1];
	regs.dx = args[2];
	regs.r10 = args[3];
	regs.r8 = args[4];
	regs.r9 = args[5];
	return darwin_x64_syscall(&regs, nr);
#else
	return -ENOSYS;
#endif
}

/*
 * The child is told apart by a second return value of 1. It gets 0 as the first
 * one, where XNU gives its own pid, which the libSystem stub overwrites.
 */
s64 darwin_arch_fork(void)
{
	struct kernel_clone_args args = { .exit_signal = SIGCHLD };
	struct pt_regs *regs = current_pt_regs();
	unsigned long dx = regs->dx, flags = regs->flags;
	pid_t pid;

	regs->dx = 1;
	regs->flags &= ~X86_EFLAGS_CF;
	pid = kernel_clone(&args);
	regs->dx = dx;
	regs->flags = flags;

	return pid;
}

static int fetch_args32(struct pt_regs *regs, const char *types, u64 *args,
			bool indirect)
{
	/* The first slot is the return address of the libSystem stub */
	u32 __user *sp = (u32 __user *)(unsigned long)(u32)regs->sp + 1;

	if (indirect)
		sp++;

	for (int i = 0; types[i]; i++) {
		u32 lo, hi;

		if (get_user(lo, sp++))
			return -EFAULT;
		args[i] = types[i] == 'i' ? (s64)(s32)lo : lo;
		if (types[i] == 'q') {
			if (get_user(hi, sp++))
				return -EFAULT;
			args[i] |= (u64)hi << 32;
		}
	}
	return 0;
}

#ifdef CONFIG_X86_64
static void fetch_args64(struct pt_regs *regs, const char *types, u64 *args,
			 bool indirect)
{
	const u64 in[] = {
		regs->di, regs->si, regs->dx, regs->r10, regs->r8, regs->r9, 0
	};

	for (int i = 0; types[i]; i++) {
		args[i] = in[i + indirect];
		if (types[i] == 'i')
			args[i] = (s64)(s32)args[i];
	}
}
#endif

static void set_return(struct pt_regs *regs, struct darwin_call *call, s64 ret)
{
	if (call->keep_regs)
		return;

	switch (ret) {
	case -ERESTARTSYS:
	case -ERESTARTNOINTR:
	case -ERESTARTNOHAND:
		/*
		 * Left as is for arch_do_signal_or_restart(), which restarts
		 * the call as long as there is no handler to run. Darwin
		 * processes cannot install handlers yet.
		 */
		regs->ax = ret;
		return;
	case -ERESTART_RESTARTBLOCK:
		/* The restart uses a Linux system call number */
		ret = -EINTR;
		break;
	}

	if (ret < 0 && ret >= -MAX_ERRNO) {
		regs->ax = darwin_errno(-ret);
		regs->flags |= X86_EFLAGS_CF;
		return;
	}

	regs->flags &= ~X86_EFLAGS_CF;
	if (call->abi32) {
		regs->ax = (u32)ret;
		regs->dx = call->rval2 ?: upper_32_bits(ret);
	} else {
		regs->ax = ret;
		regs->dx = call->rval2;
	}
}

/*
 * The i386 libSystem of Mac OS X 10.4 does Mach traps with INT $0x81, with the
 * same registers and stack as for INT $0x80. Linux has no gate for it that user
 * space may use, so that it raises #GP. Handle it from there: this does not
 * take the vector away from devices, nor change anything for other processes.
 *
 * Called with interrupts enabled. Mach traps do not use system call restarting.
 */
bool darwin_emulate_int81(struct pt_regs *regs, long error_code)
{
	/* Vector, and the bit saying that this is about the IDT */
	const long int81_error = (0x81 << 3) | 2;
	u16 insn;

	if (!darwin_abi_enabled() || error_code != int81_error || user_64bit_mode(regs))
		return false;
	if (get_user(insn, (u16 __user *)regs->ip) || insn != 0x81cd)
		return false;

	regs->ip += sizeof(insn);
	regs->flags &= ~X86_EFLAGS_RF;
#ifdef CONFIG_IA32_EMULATION
	/* For in_ia32_syscall(), cleared on the way back to user space */
	current_thread_info()->status |= TS_COMPAT;
#endif
	regs->ax = (u32)darwin_mach_trap(-(u32)regs->ax, regs);
	return true;
}

void darwin_syscall_enter(struct pt_regs *regs)
{
	struct darwin_call call = { .abi32 = in_ia32_syscall() };
	const struct darwin_sysent *ent;
	bool indirect;
	s64 ret = 0;

	if (call.abi32) {
		int nr = regs->orig_ax;

		if (nr < 0) {
			regs->ax = (u32)darwin_mach_trap(-(u32)nr, regs);
			return;
		}
		call.nr = nr & 0xffff;
	} else {
		unsigned int nr = regs->orig_ax;

		if (SYSCALL_CLASS(nr) == SYSCALL_CLASS_MACH) {
			regs->ax = darwin_mach_trap(SYSCALL_NUMBER(nr), regs);
			return;
		}
		if (SYSCALL_CLASS(nr) != SYSCALL_CLASS_UNIX) {
			set_return(regs, &call, -ENOSYS);
			return;
		}
		call.nr = SYSCALL_NUMBER(nr);
	}

	/* syscall(): the number is the first argument */
	indirect = call.nr == 0;
	if (indirect) {
#ifdef CONFIG_X86_64
		if (!call.abi32)
			call.nr = regs->di;
#endif
		if (call.abi32)
			ret = fetch_args32(regs, "i", call.args, false);
		if (ret) {
			set_return(regs, &call, ret);
			return;
		}
		if (call.abi32)
			call.nr = call.args[0];
	}

	ent = darwin_sysent_lookup(call.nr);
	if (!ent) {
		pr_debug_ratelimited("%s[%d]: Darwin system call %u is missing\n",
				     current->comm, task_pid_nr(current), call.nr);
		set_return(regs, &call, -ENOSYS);
		return;
	}

#ifdef CONFIG_X86_64
	if (!call.abi32)
		fetch_args64(regs, ent->args, call.args, indirect);
#endif
	if (call.abi32)
		ret = fetch_args32(regs, ent->args, call.args, indirect);
	if (!ret) {
		if (ent->fn)
			ret = ent->fn(&call);
		else
			ret = darwin_linux_syscall(call.abi32,
						   call.abi32 ? ent->linux32 : ent->linux64,
						   call.args);
	}
	set_return(regs, &call, ret);
}
