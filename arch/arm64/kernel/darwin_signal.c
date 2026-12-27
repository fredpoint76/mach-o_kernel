// SPDX-License-Identifier: GPL-2.0
/*
 * Signal delivery to Darwin processes on arm64.
 *
 * The kernel does not call the handler but a trampoline of libSystem, which was
 * given to sigaction() and gets the handler as an argument. The trampoline then
 * calls sigreturn() with the address of the context.
 *
 * Arguments of the trampoline, from X0: handler, style, signal, siginfo, context
 * and a token to give back to sigreturn().
 */
#include <linux/darwin.h>
#include <linux/errno.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>
#include <linux/signal.h>
#include <linux/uaccess.h>

#include <asm/darwin.h>
#include <asm/fpsimd.h>

#include "../../../kernel/darwin/internal.h"

/* Second argument of the trampoline, and of sigreturn() */
#define UC_TRAD			1
#define UC_FLAVOR		30	/* the handler wants a siginfo */
#define UC_SET_ALT_STACK	0x40000000U
#define UC_RESET_ALT_STACK	0x80000000U

#define REDZONE_SIZE		128

struct darwin_mcontext {
	/* What the last fault was */
	u64		far;
	u32		esr;
	u32		exception;
	/* X0 to X30: the last two are the frame pointer and the link register */
	u64		regs[31];
	u64		sp;
	u64		pc;
	u32		cpsr;
	u32		pad;
	__uint128_t	vregs[32];
	u32		fpsr;
	u32		fpcr;
	u32		pad2[2];
};
static_assert(sizeof(struct darwin_mcontext) == 816);

struct darwin_ucontext {
	u32	onstack;
	u32	sigmask;
	u64	stack_sp;
	u64	stack_size;
	u32	stack_flags;
	u32	pad;
	u64	link;
	u64	mcsize;
	u64	mcontext;
};

struct darwin_sigframe {
	struct darwin_siginfo64	info;
	struct darwin_ucontext	uctx;
	struct darwin_mcontext	mctx;
};
static_assert(offsetof(struct darwin_sigframe, uctx) == 104);
static_assert(offsetof(struct darwin_sigframe, mctx) == 160);

/* The way to say that a signal has interrupted a system call */
void darwin_interrupt_syscall(struct pt_regs *regs)
{
	regs->regs[0] = darwin_errno(EINTR);
	regs->regs[1] = 0;
	regs->pstate |= PSR_C_BIT;
}

static void save_context(struct darwin_mcontext *mctx, const struct pt_regs *regs)
{
	const struct user_fpsimd_state *fpsimd = &current->thread.uw.fpsimd_state;

	mctx->far = current->thread.fault_address;
	mctx->esr = current->thread.fault_code;
	memcpy(mctx->regs, regs->regs, sizeof(mctx->regs));
	mctx->sp = regs->sp;
	mctx->pc = regs->pc;
	mctx->cpsr = regs->pstate;

	fpsimd_save_and_flush_current_state();
	fpsimd_sync_from_effective_state(current);
	memcpy(mctx->vregs, fpsimd->vregs, sizeof(mctx->vregs));
	mctx->fpsr = fpsimd->fpsr;
	mctx->fpcr = fpsimd->fpcr;
}

int darwin_setup_frame(struct ksignal *ksig, struct pt_regs *regs)
{
	struct darwin_sigframe *frame __free(kfree) = kzalloc_obj(*frame);
	unsigned long sp = regs->sp;
	size_t stack_size = 0;
	struct darwin_sigframe __user *uframe;
	union darwin_siginfo info;

	if (!frame)
		return -ENOMEM;

	if ((ksig->ka.sa.sa_flags & SA_ONSTACK) && sas_ss_flags(sp) == 0) {
		sp = current->sas_ss_sp + current->sas_ss_size;
		stack_size = current->sas_ss_size;
	}
	sp = round_down(sp - REDZONE_SIZE - sizeof(*frame), 16);
	/* Do not write below an alternate stack */
	if ((stack_size || on_sig_stack(regs->sp)) && !__on_sig_stack(sp))
		return -EFAULT;
	uframe = (struct darwin_sigframe __user *)sp;

	darwin_fill_siginfo(&info, &ksig->info, false, regs->sp, regs->pc);
	frame->info = info.si64;
	save_context(&frame->mctx, regs);
	frame->uctx = (struct darwin_ucontext) {
		.onstack	= on_sig_stack(regs->sp),
		.sigmask	= linux_to_darwin_sigset(sigmask_to_save()),
		.stack_sp	= sp,
		.stack_size	= stack_size,
		.stack_flags	= on_sig_stack(regs->sp) ? DARWIN_SS_ONSTACK : 0,
		.mcsize		= sizeof(frame->mctx),
		.mcontext	= (unsigned long)&uframe->mctx,
	};
	if (copy_to_user(uframe, frame, sizeof(*frame)))
		return -EFAULT;

	regs->regs[0] = (unsigned long)ksig->ka.sa.sa_handler;
	regs->regs[1] = ksig->ka.sa.sa_flags & SA_SIGINFO ? UC_FLAVOR : UC_TRAD;
	regs->regs[2] = linux_to_darwin_signal(ksig->sig);
	regs->regs[3] = (unsigned long)&uframe->info;
	regs->regs[4] = (unsigned long)&uframe->uctx;
	/* XNU mixes a secret with this. Here sigreturn() does not look at it. */
	regs->regs[5] = (unsigned long)&uframe->uctx;
	regs->pc = (unsigned long)ksig->ka.sa.sa_restorer;
	regs->sp = sp;
	regs->pstate = PSR_MODE_EL0t | (regs->pstate & PSR_SSBS_BIT);
	return 0;
}

s64 darwin_sys_sigreturn(struct darwin_call *call)
{
	struct darwin_mcontext *mctx __free(kfree) = NULL;
	struct pt_regs *regs = current_pt_regs();
	struct user_fpsimd_state *fpsimd;
	struct darwin_ucontext uctx;
	u32 style = call->args[1];
	u64 pstate = regs->pstate;
	sigset_t set;

	/*
	 * longjmp() tells whether it leaves the alternate stack. Nothing to do,
	 * as Linux looks at the stack pointer.
	 */
	if (style == UC_SET_ALT_STACK || style == UC_RESET_ALT_STACK)
		return 0;

	mctx = kmalloc_obj(*mctx);
	if (!mctx)
		return -ENOMEM;
	if (copy_from_user(&uctx, (void __user *)call->args[0], sizeof(uctx)) ||
	    copy_from_user(mctx, (void __user *)uctx.mcontext, sizeof(*mctx)))
		return -EFAULT;

	/* Same layout as what the Linux state starts with */
	static_assert(offsetof(struct user_fpsimd_state, fpsr) == sizeof(mctx->vregs));
	static_assert(sizeof(*fpsimd) == sizeof(*mctx) - offsetof(typeof(*mctx), vregs));
	fpsimd = (struct user_fpsimd_state *)mctx->vregs;
	fpsimd_save_and_flush_current_state();
	clear_thread_flag(TIF_SVE);
	current->thread.svcr &= ~SVCR_SM_MASK;
	current->thread.fp_type = FP_STATE_FPSIMD;
	fpsimd_update_current_state(fpsimd);

	memcpy(regs->regs, mctx->regs, sizeof(mctx->regs));
	regs->sp = mctx->sp;
	regs->pc = mctx->pc;
	darwin_restart_range(regs);
	/* Only the flags are for user space to choose */
	regs->pstate = (pstate & ~(u64)PSR_f) | (mctx->cpsr & PSR_f);

	darwin_to_linux_sigset(&set, uctx.sigmask);
	set_current_blocked(&set);

	/* No system call to restart, and no result to set */
	forget_syscall(regs);
	call->keep_regs = true;
	return 0;
}
