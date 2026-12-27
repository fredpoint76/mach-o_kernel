// SPDX-License-Identifier: GPL-2.0
/*
 * Signal delivery to Darwin processes on x86.
 *
 * The kernel does not call the handler but a trampoline of libSystem, which was
 * given to sigaction() and gets the handler as an argument. The trampoline then
 * calls sigreturn() with the address of the context.
 *
 *		arguments of the trampoline
 * i386		stack: handler, style, signal, siginfo, context
 * x86_64	RDI, RSI, RDX, RCX, R8, same order
 */
#include <linux/darwin.h>
#include <linux/errno.h>
#include <linux/ptrace.h>
#include <linux/regset.h>
#include <linux/sched/signal.h>
#include <linux/signal.h>
#include <linux/uaccess.h>

#include <asm/darwin.h>
#include <asm/fpu/regset.h>
#include <asm/fpu/signal.h>
#include <asm/segment.h>
#include <asm/sighandling.h>
#include <asm/syscall.h>

#include "../../../kernel/darwin/internal.h"

/* Second argument of the trampoline, and of sigreturn() */
#define UC_TRAD			1
#define UC_FLAVOR		30	/* the handler wants a siginfo */
#define UC_SET_ALT_STACK	0x40000000U
#define UC_RESET_ALT_STACK	0x80000000U

#define REDZONE_SIZE		128

/* FXSAVE image between reserved fields, same for both ABIs */
struct darwin_fpstate {
	u32			reserved[2];
	struct fxregs_state	fx;
	u32			reserved1;
} __packed __aligned(4);

struct darwin_mcontext32 {
	u32	trapno;
	u32	err;
	u32	faultvaddr;
	u32	ax, bx, cx, dx, di, si, bp, sp;
	u32	ss, flags, ip, cs, ds, es, fs, gs;
	struct darwin_fpstate fp;
};
static_assert(sizeof(struct darwin_mcontext32) == 600);

struct darwin_ucontext32 {
	u32	onstack;
	u32	sigmask;
	u32	stack_sp;
	u32	stack_size;
	u32	stack_flags;
	u32	link;
	u32	mcsize;
	u32	mcontext;
};
static_assert(sizeof(struct darwin_ucontext32) == 32);

struct darwin_sigframe32 {
	u32	retaddr;
	u32	handler;
	u32	style;
	u32	sig;
	u32	info;
	u32	uctx;
};

#ifdef CONFIG_X86_64
struct darwin_mcontext64 {
	u32	trapno;
	u32	err;
	u64	faultvaddr;
	u64	ax, bx, cx, dx, di, si, bp, sp;
	u64	r8, r9, r10, r11, r12, r13, r14, r15;
	u64	ip, flags, cs, fs, gs;
	struct darwin_fpstate fp;
};
static_assert(sizeof(struct darwin_mcontext64) == 712);

struct darwin_ucontext64 {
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
static_assert(sizeof(struct darwin_ucontext64) == 56);
#endif

#define get_user_seg(seg)	({ unsigned int v; savesegment(seg, v); v; })

/*
 * A signal interrupts a system call. Same as for Linux, except for the way to
 * return an error.
 */
void darwin_interrupt_syscall(struct ksignal *ksig, struct pt_regs *regs)
{
	switch (syscall_get_error(current, regs)) {
	case -ERESTARTSYS:
		if (!(ksig->ka.sa.sa_flags & SA_RESTART))
			break;
		fallthrough;
	case -ERESTARTNOINTR:
		regs->ax = regs->orig_ax;
		regs->ip -= 2;
		return;
	case -ERESTARTNOHAND:
		break;
	default:
		return;
	}

	regs->ax = darwin_errno(EINTR);
	regs->flags |= X86_EFLAGS_CF;
	/* Undo what darwin_sysenter() did in case there would be a restart */
	if (current_thread_info()->status & TS_DARWIN_SYSENTER)
		regs->ip += DARWIN_SYSENTER_RESTART;
}

/* Returns 0 if there is not enough room on the alternate stack */
static unsigned long frame_top(struct ksignal *ksig, struct pt_regs *regs,
			       size_t size, size_t *stack_size)
{
	unsigned long sp = regs->sp;

	*stack_size = 0;
	if ((ksig->ka.sa.sa_flags & SA_ONSTACK) && sas_ss_flags(sp) == 0) {
		sp = current->sas_ss_sp + current->sas_ss_size;
		*stack_size = current->sas_ss_size;
	}
	if (user_64bit_mode(regs))
		sp -= REDZONE_SIZE;

	/* Do not write below an alternate stack */
	if ((*stack_size || on_sig_stack(regs->sp)) && !__on_sig_stack(sp - size))
		return 0;
	return sp;
}

static int save_fpstate(struct darwin_fpstate *fp)
{
	return xfpregs_get(current, NULL,
			   (struct membuf){ .p = &fp->fx, .left = sizeof(fp->fx) });
}

/* Enough for the alignment of the frame */
#define FRAME_PADDING	32

static int setup_frame32(struct ksignal *ksig, struct pt_regs *regs, u32 mask)
{
	unsigned long sp, uinfo, umctx, uframe;
	struct darwin_sigframe32 frame = {};
	struct darwin_ucontext32 uctx = {};
	struct darwin_mcontext32 mctx = {};
	union darwin_siginfo info;
	size_t info_size, stack_size;

	info_size = darwin_fill_siginfo(&info, &ksig->info, true, regs->sp, regs->ip);
	sp = frame_top(ksig, regs, sizeof(frame) + sizeof(uctx) + sizeof(mctx) +
		       info_size + FRAME_PADDING, &stack_size);
	if (!sp)
		return -EFAULT;

	mctx.trapno = current->thread.trap_nr;
	mctx.err = current->thread.error_code;
	mctx.faultvaddr = current->thread.cr2;
	mctx.ax = regs->ax;
	mctx.bx = regs->bx;
	mctx.cx = regs->cx;
	mctx.dx = regs->dx;
	mctx.di = regs->di;
	mctx.si = regs->si;
	mctx.bp = regs->bp;
	mctx.sp = regs->sp;
	mctx.ss = regs->ss;
	mctx.flags = regs->flags;
	mctx.ip = regs->ip;
	mctx.cs = regs->cs;
	mctx.gs = get_user_seg(gs);
#ifdef CONFIG_X86_64
	mctx.ds = get_user_seg(ds);
	mctx.es = get_user_seg(es);
	mctx.fs = get_user_seg(fs);
#else
	mctx.ds = regs->ds;
	mctx.es = regs->es;
	mctx.fs = regs->fs;
#endif
	if (save_fpstate(&mctx.fp))
		return -EFAULT;

	sp -= sizeof(uctx);
	frame.uctx = sp;
	sp -= info_size;
	uinfo = sp;
	sp -= sizeof(mctx);
	umctx = sp;
	/* The arguments, after the return address, are aligned */
	uframe = round_down(sp - sizeof(frame), 16) - sizeof(frame.retaddr);

	uctx.onstack = on_sig_stack(regs->sp);
	uctx.sigmask = mask;
	uctx.stack_sp = uframe;
	uctx.stack_size = stack_size;
	uctx.stack_flags = uctx.onstack ? DARWIN_SS_ONSTACK : 0;
	uctx.mcsize = sizeof(mctx);
	uctx.mcontext = umctx;

	frame.retaddr = -1;
	frame.handler = (unsigned long)ksig->ka.sa.sa_handler;
	frame.style = ksig->ka.sa.sa_flags & SA_SIGINFO ? UC_FLAVOR : UC_TRAD;
	frame.sig = linux_to_darwin_signal(ksig->sig);
	frame.info = uinfo;

	if (copy_to_user((void __user *)(unsigned long)frame.uctx, &uctx, sizeof(uctx)) ||
	    copy_to_user((void __user *)uinfo, &info, info_size) ||
	    copy_to_user((void __user *)umctx, &mctx, sizeof(mctx)) ||
	    copy_to_user((void __user *)uframe, &frame, sizeof(frame)))
		return -EFAULT;

	regs->ip = (unsigned long)ksig->ka.sa.sa_restorer;
	regs->sp = uframe;
	return 0;
}

#ifdef CONFIG_X86_64
static int setup_frame64(struct ksignal *ksig, struct pt_regs *regs, u32 mask)
{
	unsigned long sp, uuctx, uinfo, umctx, uframe;
	struct darwin_ucontext64 uctx = {};
	struct darwin_mcontext64 mctx = {};
	union darwin_siginfo info;
	size_t info_size, stack_size;

	info_size = darwin_fill_siginfo(&info, &ksig->info, false, regs->sp, regs->ip);
	sp = frame_top(ksig, regs, sizeof(uctx) + sizeof(mctx) + info_size +
		       FRAME_PADDING, &stack_size);
	if (!sp)
		return -EFAULT;

	mctx.trapno = current->thread.trap_nr;
	mctx.err = current->thread.error_code;
	mctx.faultvaddr = current->thread.cr2;
	mctx.ax = regs->ax;
	mctx.bx = regs->bx;
	mctx.cx = regs->cx;
	mctx.dx = regs->dx;
	mctx.di = regs->di;
	mctx.si = regs->si;
	mctx.bp = regs->bp;
	mctx.sp = regs->sp;
	mctx.r8 = regs->r8;
	mctx.r9 = regs->r9;
	mctx.r10 = regs->r10;
	mctx.r11 = regs->r11;
	mctx.r12 = regs->r12;
	mctx.r13 = regs->r13;
	mctx.r14 = regs->r14;
	mctx.r15 = regs->r15;
	mctx.ip = regs->ip;
	mctx.flags = regs->flags;
	mctx.cs = regs->cs;
	mctx.fs = get_user_seg(fs);
	mctx.gs = get_user_seg(gs);
	if (save_fpstate(&mctx.fp))
		return -EFAULT;

	sp = round_down(sp - sizeof(uctx), 8);
	uuctx = sp;
	sp -= info_size;
	uinfo = sp;
	sp -= sizeof(mctx);
	umctx = sp;
	/* As after a CALL */
	uframe = round_down(sp, 16) - sizeof(u64);

	uctx.onstack = on_sig_stack(regs->sp);
	uctx.sigmask = mask;
	uctx.stack_sp = uframe;
	uctx.stack_size = stack_size;
	uctx.stack_flags = uctx.onstack ? DARWIN_SS_ONSTACK : 0;
	uctx.mcsize = sizeof(mctx);
	uctx.mcontext = umctx;

	if (copy_to_user((void __user *)uuctx, &uctx, sizeof(uctx)) ||
	    copy_to_user((void __user *)uinfo, &info, info_size) ||
	    copy_to_user((void __user *)umctx, &mctx, sizeof(mctx)) ||
	    put_user(0UL, (unsigned long __user *)uframe))
		return -EFAULT;

	regs->di = (unsigned long)ksig->ka.sa.sa_handler;
	regs->si = ksig->ka.sa.sa_flags & SA_SIGINFO ? UC_FLAVOR : UC_TRAD;
	regs->dx = linux_to_darwin_signal(ksig->sig);
	regs->cx = uinfo;
	regs->r8 = uuctx;
	regs->ax = 0;
	regs->ip = (unsigned long)ksig->ka.sa.sa_restorer;
	regs->sp = uframe;
	return 0;
}
#endif

/* The caller clears the direction flag and resets the FPU */
int darwin_setup_frame(struct ksignal *ksig, struct pt_regs *regs)
{
	u32 mask = linux_to_darwin_sigset(sigmask_to_save());

#ifdef CONFIG_X86_64
	if (user_64bit_mode(regs))
		return setup_frame64(ksig, regs, mask);
#endif
	return setup_frame32(ksig, regs, mask);
}

static void restore_flags(struct pt_regs *regs, unsigned long flags)
{
	regs->flags = (regs->flags & ~FIX_EFLAGS) | (flags & FIX_EFLAGS);
}

/*
 * The segments are left alone: programs use the same flat ones everywhere, and
 * GS for the data of the thread.
 */
static int sigreturn32(struct pt_regs *regs, u64 uaddr, u32 *mask)
{
	struct darwin_ucontext32 uctx;
	struct darwin_mcontext32 mctx;

	if (copy_from_user(&uctx, (void __user *)(unsigned long)uaddr, sizeof(uctx)) ||
	    copy_from_user(&mctx, (void __user *)(unsigned long)uctx.mcontext, sizeof(mctx)))
		return -EFAULT;
	if (!fpu_restore_fxregs(&mctx.fp.fx))
		return -EINVAL;

	regs->ax = mctx.ax;
	regs->bx = mctx.bx;
	regs->cx = mctx.cx;
	regs->dx = mctx.dx;
	regs->di = mctx.di;
	regs->si = mctx.si;
	regs->bp = mctx.bp;
	regs->sp = mctx.sp;
	regs->ip = mctx.ip;
	restore_flags(regs, mctx.flags);
	*mask = uctx.sigmask;
	return 0;
}

#ifdef CONFIG_X86_64
static int sigreturn64(struct pt_regs *regs, u64 uaddr, u32 *mask)
{
	struct darwin_ucontext64 uctx;
	struct darwin_mcontext64 mctx;

	if (copy_from_user(&uctx, (void __user *)uaddr, sizeof(uctx)) ||
	    copy_from_user(&mctx, (void __user *)uctx.mcontext, sizeof(mctx)))
		return -EFAULT;
	if (!fpu_restore_fxregs(&mctx.fp.fx))
		return -EINVAL;

	regs->ax = mctx.ax;
	regs->bx = mctx.bx;
	regs->cx = mctx.cx;
	regs->dx = mctx.dx;
	regs->di = mctx.di;
	regs->si = mctx.si;
	regs->bp = mctx.bp;
	regs->sp = mctx.sp;
	regs->r8 = mctx.r8;
	regs->r9 = mctx.r9;
	regs->r10 = mctx.r10;
	regs->r11 = mctx.r11;
	regs->r12 = mctx.r12;
	regs->r13 = mctx.r13;
	regs->r14 = mctx.r14;
	regs->r15 = mctx.r15;
	regs->ip = mctx.ip;
	restore_flags(regs, mctx.flags);
	*mask = uctx.sigmask;
	return 0;
}
#endif

s64 darwin_sys_sigreturn(struct darwin_call *call)
{
	struct pt_regs *regs = current_pt_regs();
	u32 style = call->args[1], mask;
	sigset_t set;
	int ret;

	/*
	 * longjmp() tells whether it leaves the alternate stack. Nothing to do,
	 * as Linux looks at the stack pointer.
	 */
	if (style == UC_SET_ALT_STACK || style == UC_RESET_ALT_STACK)
		return 0;

	prevent_single_step_upon_eretu(regs);

#ifdef CONFIG_X86_64
	if (!call->abi32)
		ret = sigreturn64(regs, call->args[0], &mask);
	else
#endif
		ret = sigreturn32(regs, call->args[0], &mask);
	if (ret)
		return ret;
	darwin_restart_range(regs);

	darwin_to_linux_sigset(&set, mask);
	set_current_blocked(&set);

	/* No system call to restart, and no result to set */
	regs->orig_ax = -1;
	call->keep_regs = true;
	return 0;
}
