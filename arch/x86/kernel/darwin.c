// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin system call convention on x86.
 *
 *		number	arguments		error
 * i386		EAX	stack, after a slot	carry set, positive errno in EAX
 * x86_64	RAX	registers, as on Linux	carry set, positive errno in RAX
 *
 * The number also selects the kind of call. On i386, negative numbers are Mach
 * traps. On x86_64 the high byte holds a class. See also darwin_emulate_int().
 */
#include <linux/darwin.h>
#include <linux/errno.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>

#include <asm/darwin.h>
#include <asm/desc.h>
#include <asm/gsseg.h>
#include <asm/ldt.h>
#include <asm/prctl.h>
#include <asm/proto.h>
#include <asm/syscall.h>

#include "../../../kernel/darwin/internal.h"

#define SYSCALL_CLASS(nr)	(((nr) >> 24) & 0xff)
#define SYSCALL_CLASS_MACH	1
#define SYSCALL_CLASS_UNIX	2
#define SYSCALL_CLASS_MACHDEP	3
#define SYSCALL_NUMBER(nr)	((nr) & 0xffffff)

/* On i386, the kinds of calls also have their own interrupts */
#define MACH_VECTOR		0x81
#define MACHDEP_VECTOR		0x82

#define MACHDEP_SET_CTHREAD_SELF	3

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
	unsigned long dx = regs->dx, flags = regs->flags;
	pid_t pid;

	regs->dx = 1;
	regs->flags &= ~X86_EFLAGS_CF;
	pid = kernel_clone(&args);
	regs->dx = dx;
	regs->flags = flags;

	return pid;
}

bool darwin_task_is_64bit(struct task_struct *task)
{
	return IS_ENABLED(CONFIG_X86_64) && !test_tsk_thread_flag(task, TIF_ADDR32);
}

/*
 * Look for free memory of i386 programs from the bottom, as XNU does. Some of
 * them take an address for a positive number: with garbage collection, that of an
 * object is its retainCount. This keeps addresses below 2 GB while there is room.
 *
 * Start from 256 to 512 MB, which is above most programs. Linux has already
 * chosen a base, with a random part: keep what is not a multiple of 256 MB.
 */
static unsigned long base32(unsigned long legacy_base)
{
	return SZ_256M + (legacy_base & (SZ_256M - 1));
}

static void set_layout32(struct mm_struct *mm)
{
#ifdef CONFIG_HAVE_ARCH_COMPAT_MMAP_BASES
	mm->mmap_compat_legacy_base = base32(mm->mmap_compat_legacy_base);
	mm->mmap_compat_base = mm->mmap_compat_legacy_base;
#else
	mm->mmap_legacy_base = base32(mm->mmap_legacy_base);
	mm->mmap_base = mm->mmap_legacy_base;
#endif
	mm_flags_clear(MMF_TOPDOWN, mm);
}

/*
 * Set up what the address space of a Darwin process has besides its program.
 *
 * On a 32-bit kernel, the kernel itself is where the common page should be:
 * only programs that do without it can run there.
 */
int darwin_arch_setup_mm(void)
{
	if (!darwin_task_is_64bit(current))
		set_layout32(current->mm);
	return IS_ENABLED(CONFIG_X86_64) ? darwin_map_commpage() : 0;
}

static void set_thread_start(struct pt_regs *regs, u64 ip, u64 sp, bool abi32)
{
	regs->ip = ip;
	/* Room for what a function may expect above or below its stack pointer */
	regs->sp = sp - (abi32 ? 16 : 128);
	regs->bp = 0;
	regs->flags &= ~(X86_EFLAGS_CF | X86_EFLAGS_DF);
	/* There is no system call to restart */
	regs->orig_ax = -1;
}

/* The current thread goes to a function of Libc. The registers are the ABI. */
void darwin_arch_start_thread(const struct darwin_thread_regs *start, bool abi32)
{
	struct pt_regs *regs = current_pt_regs();

	set_thread_start(regs, start->ip, start->sp, abi32);
	if (abi32) {
		regs->ax = start->args[0];
		regs->bx = start->args[1];
		regs->cx = start->args[2];
		regs->dx = start->args[3];
		regs->di = start->args[4];
		regs->si = start->args[5];
	}
#ifdef CONFIG_X86_64
	if (!abi32) {
		regs->ax = 0;
		regs->di = start->args[0];
		regs->si = start->args[1];
		regs->dx = start->args[2];
		regs->cx = start->args[3];
		regs->r8 = start->args[4];
		regs->r9 = start->args[5];
	}
#endif
}

/* A new thread, which has not run yet, starts with darwin_workq_start() */
void darwin_arch_start_workq(struct task_struct *task, bool abi32)
{
	struct pt_regs *regs = task_pt_regs(task);

	set_thread_start(regs, (abi32 ? DARWIN_COMMPAGE32 : DARWIN_COMMPAGE64) +
			 DARWIN_COMMPAGE_WORKQ_START, regs->sp, abi32);
}

/* Layouts of the registers. The last one is either of them, after its header. */
#define X86_THREAD_STATE32		1
#define X86_THREAD_STATE64		4
#define X86_THREAD_STATE		7
#define X86_THREAD_STATE32_COUNT	16
#define X86_THREAD_STATE64_COUNT	42
#define X86_THREAD_STATE_COUNT		44

static_assert(X86_THREAD_STATE_COUNT <= DARWIN_THREAD_STATE_MAX);

static void get_state32(struct task_struct *task, const struct pt_regs *regs, u32 *state)
{
	u16 ds, es, fs, gs;

#ifdef CONFIG_X86_64
	if (task == current) {
		savesegment(ds, ds);
		savesegment(es, es);
		savesegment(fs, fs);
		savesegment(gs, gs);
	} else {
		ds = task->thread.ds;
		es = task->thread.es;
		fs = task->thread.fsindex;
		gs = task->thread.gsindex;
	}
#else
	ds = regs->ds;
	es = regs->es;
	fs = regs->fs;
	if (task == current)
		savesegment(gs, gs);
	else
		gs = task->thread.gs;
#endif
	*state++ = regs->ax;
	*state++ = regs->bx;
	*state++ = regs->cx;
	*state++ = regs->dx;
	*state++ = regs->di;
	*state++ = regs->si;
	*state++ = regs->bp;
	*state++ = regs->sp;
	*state++ = (u16)regs->ss;
	*state++ = regs->flags;
	*state++ = regs->ip;
	*state++ = (u16)regs->cs;
	*state++ = ds;
	*state++ = es;
	*state++ = fs;
	*state = gs;
}

#ifdef CONFIG_X86_64
static void get_state64(struct task_struct *task, const struct pt_regs *regs, u32 *state)
{
	u64 regs64[21] = {
		regs->ax, regs->bx, regs->cx, regs->dx, regs->di, regs->si, regs->bp, regs->sp,
		regs->r8, regs->r9, regs->r10, regs->r11, regs->r12, regs->r13, regs->r14,
		regs->r15, regs->ip, regs->flags,
	};
	u16 fs, gs;

	static_assert(sizeof(regs64) == X86_THREAD_STATE64_COUNT * sizeof(u32));

	if (task == current) {
		savesegment(fs, fs);
		savesegment(gs, gs);
	} else {
		fs = task->thread.fsindex;
		gs = task->thread.gsindex;
	}
	regs64[18] = (u16)regs->cs;
	regs64[19] = fs;
	regs64[20] = gs;
	memcpy(state, regs64, sizeof(regs64));
}
#endif

int darwin_arch_thread_state(struct task_struct *task, u32 flavor, u32 *state, u32 *count)
{
	const struct pt_regs *regs = task_pt_regs(task);
	bool is_64bit = any_64bit_mode(task_pt_regs(task));
	u32 size = is_64bit ? X86_THREAD_STATE64_COUNT : X86_THREAD_STATE32_COUNT;

	if (flavor == X86_THREAD_STATE) {
		if (*count < X86_THREAD_STATE_COUNT)
			return -EINVAL;
		*count = X86_THREAD_STATE_COUNT;
		memset(state, 0, X86_THREAD_STATE_COUNT * sizeof(u32));
		*state++ = is_64bit ? X86_THREAD_STATE64 : X86_THREAD_STATE32;
		*state++ = size;
	} else {
		if (flavor != (is_64bit ? X86_THREAD_STATE64 : X86_THREAD_STATE32) || *count < size)
			return -EINVAL;
		*count = size;
	}
#ifdef CONFIG_X86_64
	if (is_64bit) {
		get_state64(task, regs, state);
		return 0;
	}
#endif
	get_state32(task, regs, state);
	return 0;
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
static int fetch_args64(struct pt_regs *regs, const char *types, u64 *args,
			bool indirect)
{
	const u64 in[] = {
		regs->di, regs->si, regs->dx, regs->r10, regs->r8, regs->r9
	};
	/* The others are on the stack, above the return address of the stub */
	const u64 __user *sp = (const u64 __user *)regs->sp + 1;

	for (int i = 0; types[i]; i++) {
		unsigned int nr = i + indirect;

		if (nr < ARRAY_SIZE(in))
			args[i] = in[nr];
		else if (get_user(args[i], sp + nr - ARRAY_SIZE(in)))
			return -EFAULT;
		if (types[i] == 'i')
			args[i] = (s64)(s32)args[i];
	}
	return 0;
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
		 * the call or uses darwin_interrupt_syscall().
		 */
		regs->ax = ret;
		return;
	case -ERESTART_RESTARTBLOCK:
		/* The restart uses a Linux system call number */
		ret = -EINTR;
		break;
	}

	if (ret < 0 && ret >= -MAX_ERRNO) {
		regs->ax = darwin_errno(-ret) | call->error_flags;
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

/* System calls of the common page. Returns false if this is not one of them. */
static bool commpage_syscall(unsigned int nr, bool abi32, struct pt_regs *regs)
{
	static const u64 no_args[DARWIN_MAX_ARGS];
	struct darwin_call call = { .abi32 = abi32 };
	u64 now;

	switch (nr) {
	case DARWIN_COMMPAGE_TIME:
		/* The unit is what mach_timebase_info() says: nanoseconds */
		now = ktime_get_ns();
		regs->ax = abi32 ? lower_32_bits(now) : now;
		if (abi32)
			regs->dx = upper_32_bits(now);
		return true;
	case DARWIN_COMMPAGE_YIELD:
		darwin_linux_syscall(abi32, abi32 ? DARWIN_NR32(sched_yield) :
						    DARWIN_NR64(sched_yield), no_args);
		return true;
	case DARWIN_COMMPAGE_WORKQ:
		set_return(regs, &call, darwin_workq_start(&call));
		return true;
	}
	return false;
}

/*
 * Machine dependent calls. The one that matters gives the address of the data
 * of the thread, which user space reads through GS. XNU returns the selector
 * and has already loaded it, so that its value does not have to be the same.
 */
static u32 set_cthread32(u32 base)
{
	const struct user_desc info = {
		.base_addr	= base,
		.limit		= 0xfffff,
		.limit_in_pages	= 1,
		.seg_32bit	= 1,
		.useable	= 1,
	};
	struct thread_struct *t = &current->thread;
	u32 selector = GDT_ENTRY_TLS_MIN * 8 + 3;

	fill_ldt(&t->tls_array[0], &info);
	load_TLS(t, get_cpu());
	load_gs_index(selector);
	put_cpu();

	return selector;
}

/* What the thread gave last, or 0 */
u64 darwin_arch_thread_data(struct task_struct *task)
{
#ifdef CONFIG_X86_64
	if (darwin_task_is_64bit(task))
		return task->thread.gsbase;
#endif
	return get_desc_base(&task->thread.tls_array[0]);
}

static u32 machdep_call32(unsigned int nr, struct pt_regs *regs)
{
	u64 arg;

	if (nr != MACHDEP_SET_CTHREAD_SELF)
		return KERN_INVALID_ARGUMENT;
	if (fetch_args32(regs, "p", &arg, false))
		return KERN_INVALID_ADDRESS;
	return set_cthread32(arg);
}

#ifdef CONFIG_X86_64
static u32 machdep_call64(unsigned int nr, struct pt_regs *regs)
{
	if (nr != MACHDEP_SET_CTHREAD_SELF)
		return KERN_INVALID_ARGUMENT;

	/* As on XNU, an invalid address counts as 0 */
	if (do_arch_prctl_64(current, ARCH_SET_GS, regs->di))
		do_arch_prctl_64(current, ARCH_SET_GS, 0);
	return 0;
}
#endif

/*
 * i386 programs also use INT $0x81 for Mach traps, in Mac OS X 10.4, and
 * INT $0x82 for machine dependent calls. Registers and stack are the same as
 * for INT $0x80. Linux has no gate for them that user space may use, so that
 * they raise #GP. Handle them from there: this does not take the vectors away
 * from devices, nor change anything for other processes.
 *
 * Called with interrupts enabled. These calls do not use system call restarting.
 */
bool darwin_emulate_int(struct pt_regs *regs, long error_code)
{
	unsigned int vector = error_code >> 3;
	u8 insn[2];

	/* The low bits say that this is about the IDT */
	if (!darwin_abi_enabled() || (error_code & 7) != 2 || user_64bit_mode(regs))
		return false;
	if (vector != MACH_VECTOR && vector != MACHDEP_VECTOR)
		return false;
	if (copy_from_user(insn, (void __user *)regs->ip, sizeof(insn)) ||
	    insn[0] != 0xcd || insn[1] != vector)
		return false;

	regs->ip += sizeof(insn);
	regs->flags &= ~X86_EFLAGS_RF;
#ifdef CONFIG_IA32_EMULATION
	/* For in_ia32_syscall(), cleared on the way back to user space */
	current_thread_info()->status |= TS_COMPAT;
#endif
	if (vector == MACH_VECTOR)
		regs->ax = (u32)darwin_mach_trap(-(u32)regs->ax, regs);
	else
		regs->ax = machdep_call32(regs->ax, regs);
	return true;
}

void darwin_syscall_enter(struct pt_regs *regs)
{
	struct darwin_call call = { .abi32 = in_ia32_syscall() };
	const struct darwin_sysent *ent;
	bool indirect;
	s64 ret = 0;

	current_thread_info()->status &= ~TS_DARWIN_SYSENTER;

	if (call.abi32) {
		int nr = regs->orig_ax;

		if (nr < 0) {
			regs->ax = (u32)darwin_mach_trap(-(u32)nr, regs);
			return;
		}
		if (commpage_syscall(nr, true, regs))
			return;
		call.nr = nr & 0xffff;
	} else {
		unsigned int nr = regs->orig_ax;

		if (commpage_syscall(nr, false, regs))
			return;
		if (SYSCALL_CLASS(nr) == SYSCALL_CLASS_MACH) {
			regs->ax = darwin_mach_trap(SYSCALL_NUMBER(nr), regs);
			return;
		}
#ifdef CONFIG_X86_64
		if (SYSCALL_CLASS(nr) == SYSCALL_CLASS_MACHDEP) {
			regs->ax = machdep_call64(SYSCALL_NUMBER(nr), regs);
			return;
		}
#endif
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
		ret = fetch_args64(regs, ent->args, call.args, indirect);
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
