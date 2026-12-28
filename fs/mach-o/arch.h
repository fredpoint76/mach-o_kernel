/* SPDX-License-Identifier: GPL-2.0 */
#ifndef  _MACHO_ARCH_H
# define _MACHO_ARCH_H 1

/*
 * What depends on the CPU when a Mach-O program is started:
 *
 * macho_arch_thread():		 read pc and sp out of a LC_UNIXTHREAD state,
 *				 false if the state is not the general registers
 * macho_arch_set_personality(): switch the task to 32 or 64 bits
 * macho_arch_setup_exec():	 what must be done after setup_new_exec()
 * macho_arch_stack_top():	 end address of the stack
 * macho_arch_start_thread():	 set the registers of the new program
 * macho_arch_apple_strings():	 whether the program is from a Darwin that gives
 *				 more than its path after the environment
 */

# include <linux/processor.h>
# include <linux/ptrace.h>
# include <linux/sched.h>
# include "cpus.h"

/* Thread state flavors, borrowed from Darwin (mach/<arch>/thread_status.h) */
# define MACHO_X86_THREAD_STATE32	1
# define MACHO_X86_THREAD_STATE64	4
# define MACHO_ARM_THREAD_STATE64	6

/* 64-bit registers are only aligned on 32 bits in the load command */
static inline u64 macho_reg64(const u32 *state, unsigned int reg)
{
	return state[2 * reg] | (u64)state[2 * reg + 1] << 32;
}

/*
 * Darwin system calls are translated by another patch (DARWIN_SYSCALLS), and
 * this is the only link with it. Without that patch, for instance when the
 * module is built for a distribution kernel, the system calls of the program
 * are taken as Linux ones.
 */
# if defined(CONFIG_DARWIN_SYSCALLS) && __has_include(<linux/darwin.h>)
#  include <linux/darwin.h>
static inline int macho_enable_darwin_abi(void)
{
	return darwin_abi_enable();
}

static inline void macho_set_dyld_info(unsigned long addr, unsigned long size)
{
	darwin_set_dyld_info(addr, size);
}
# else
static inline void macho_set_dyld_info(unsigned long addr, unsigned long size)
{
}

static inline int macho_enable_darwin_abi(void)
{
	return 0;
}
# endif

#if defined(CONFIG_X86)

# include <asm/elf.h>
# include <asm/segment.h>

/* Darwin/i386 programs expect their stack to end here */
# define MACHO_STACK_TOP_I386	0xc0000000UL
# define MACHO_STACK_TOP_X86_64	0x7fff5fc00000UL	/* dyld is just above */

static inline bool macho_arch_thread(u32 cpu_type, u32 flavor, const u32 *state,
				     u32 count, u64 *pc, u64 *sp)
{
	if (cpu_type == MACHO_CPU_TYPE_I386 &&
	    flavor == MACHO_X86_THREAD_STATE32 && count >= 16) {
		*sp = state[7];
		*pc = state[10];
		return true;
	}
	if (cpu_type == MACHO_CPU_TYPE_X86_64 &&
	    flavor == MACHO_X86_THREAD_STATE64 && count >= 42) {
		*sp = macho_reg64(state, 7);
		*pc = macho_reg64(state, 16);
		return true;
	}
	return false;
}

/*
 * On a 64-bit kernel, set_personality_64bit() and compat_start_thread() are
 * not exported. The two functions below do the same with what is available to
 * modules, so that the loader can be built for an unpatched kernel.
 */
static inline bool macho_arch_apple_strings(void)
{
	return false;
}

static inline void macho_arch_setup_exec(void)
{
}

static inline void macho_arch_set_personality(bool is64)
{
# ifdef CONFIG_X86_64
	if (!is64) {
		set_personality_ia32(false);
		return;
	}
	clear_thread_flag(TIF_ADDR32);
	task_pt_regs(current)->orig_ax = __NR_execve;
	current_thread_info()->status &= ~TS_COMPAT;
	current->personality &= ~READ_IMPLIES_EXEC;
# endif
}

static inline unsigned long macho_arch_stack_top(bool is64)
{
# ifdef CONFIG_X86_64
	if (is64)
		return MACHO_STACK_TOP_X86_64;
# endif
	return min(STACK_TOP, MACHO_STACK_TOP_I386);
}

static inline void macho_arch_start_thread(struct pt_regs *regs,
					   unsigned long pc, unsigned long sp,
					   bool is64)
{
	regs->ax = regs->bx = regs->cx = regs->dx = 0;
	regs->si = regs->di = regs->bp = 0;
# ifdef CONFIG_X86_64
	regs->r8 = regs->r9 = regs->r10 = regs->r11 = 0;
	regs->r12 = regs->r13 = regs->r14 = regs->r15 = 0;
# endif
	start_thread(regs, pc, sp);
# ifdef CONFIG_X86_64
	if (!is64) {
		loadsegment(ds, __USER_DS);
		loadsegment(es, __USER_DS);
		regs->cs = __USER32_CS;
	}
# endif
}

#elif defined(CONFIG_ARM64)

# include <linux/random.h>
# include <asm/elf.h>

static inline bool macho_arch_apple_strings(void)
{
	return true;
}

static inline bool macho_arch_thread(u32 cpu_type, u32 flavor, const u32 *state,
				     u32 count, u64 *pc, u64 *sp)
{
	/* x0-x28, fp, lr, sp, pc, then cpsr and padding */
	if (cpu_type != MACHO_CPU_TYPE_ARM64 ||
	    flavor != MACHO_ARM_THREAD_STATE64 || count < 68)
		return false;
	*sp = macho_reg64(state, 31);
	*pc = macho_reg64(state, 32);
	return true;
}

static inline void macho_arch_set_personality(bool is64)
{
	clear_thread_flag(TIF_32BIT);
	current->personality &= ~READ_IMPLIES_EXEC;
# ifdef CONFIG_DARWIN_SYSCALLS
	darwin_randomize_exec();
# endif
}

static inline void macho_arch_setup_exec(void)
{
# ifdef CONFIG_DARWIN_SYSCALLS
	darwin_disable_pointer_auth();
# endif
}

static inline unsigned long macho_arch_stack_top(bool is64)
{
	unsigned long gap = 0;

	/* randomize_stack_top() is not for modules */
	if (current->flags & PF_RANDOMIZE)
		gap = (get_random_long() & STACK_RND_MASK) << PAGE_SHIFT;
	return STACK_TOP - gap;
}

static inline void macho_arch_start_thread(struct pt_regs *regs,
					   unsigned long pc, unsigned long sp,
					   bool is64)
{
	start_thread(regs, pc, sp);
}

#else
# error "Mach-O binaries are not supported on this architecture"
#endif

#endif /* not _MACHO_ARCH_H */
