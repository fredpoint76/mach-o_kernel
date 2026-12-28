/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ASM_DARWIN_H
#define __ASM_DARWIN_H

/*
 * The common page, where XNU has it, and one before it for code. Nothing else is
 * near: XNU keeps the gigabyte that ends there for itself.
 */
#define DARWIN_COMMPAGE			0xfffffc000
#define DARWIN_COMMPAGE_TEXT		(DARWIN_COMMPAGE - PAGE_SIZE)
#define DARWIN_COMMPAGE_RO		0xfffff4000

/* A system call for that code only, out of the range of Darwin */
#define DARWIN_COMMPAGE_WORKQ		0x7fff0002

#ifndef __ASSEMBLER__

#include <linux/thread_info.h>
#include <linux/types.h>

#include <asm/processor.h>
#include <asm/sysreg.h>
#include <asm/unistd.h>

/*
 * System calls that Linux has for older architectures only. The functions are
 * there, for 32-bit programs, but they have no number for 64-bit ones. Give them
 * numbers that only darwin_linux_syscall() knows. As these are not macros, what
 * looks for __NR_access with #ifdef still does not find it.
 */
#define DARWIN_NR_OLD			0x4000

enum {
	__NR_access = DARWIN_NR_OLD,
	__NR_chmod,
	__NR_chown,
	__NR_dup2,
	__NR_lchown,
	__NR_link,
	__NR_mkdir,
	__NR_mknod,
	__NR_poll,
	__NR_readlink,
	__NR_rename,
	__NR_rmdir,
	__NR_symlink,
	__NR_unlink,
};

/* Darwin programs only have 64 bits here */
#define DARWIN_NR32(name)		-1
#define DARWIN_NR64(name)		__NR_##name

static inline bool darwin_task_is_64bit(struct task_struct *task)
{
	return true;
}

struct ksignal;
struct pt_regs;

#ifdef CONFIG_DARWIN_SYSCALLS
void darwin_interrupt_syscall(struct pt_regs *regs);
int darwin_setup_frame(struct ksignal *ksig, struct pt_regs *regs);

/* The low bits of TPIDRRO_EL0 are not part of the address that a thread gave */
#define DARWIN_CPU_MASK			7
/* Those of TPIDR_EL0. The group of the CPU comes above, and is always 0 here. */
#define DARWIN_CPU_MASK14		0xfff

/*
 * User space finds the data of the thread in TPIDRRO_EL0. The vectors that work
 * around Meltdown and Spectre-BHB lose what it had, so set it each time. A native
 * task has 0 there and uses TPIDR_EL0. In Darwin, that is the CPU it runs on, but
 * macOS 11 still had it in TPIDRRO_EL0.
 */
static __always_inline void darwin_exit_to_user_mode(void)
{
	unsigned int cpu = raw_smp_processor_id();

	if (likely(!test_thread_flag(TIF_DARWIN_ABI)))
		return;
	if (IS_ENABLED(CONFIG_DARWIN_MACOS14)) {
		write_sysreg(current->thread.uw.tp2_value, tpidrro_el0);
		write_sysreg(cpu & DARWIN_CPU_MASK14, tpidr_el0);
	} else {
		write_sysreg(current->thread.uw.tp2_value | (cpu & DARWIN_CPU_MASK), tpidrro_el0);
	}
}
#else
static inline void darwin_interrupt_syscall(struct pt_regs *regs) { }
static inline int darwin_setup_frame(struct ksignal *ksig, struct pt_regs *regs)
{
	return -1;
}

static __always_inline void darwin_exit_to_user_mode(void) { }
#endif

int darwin_map_commpage(void);

#endif /* !__ASSEMBLER__ */
#endif /* __ASM_DARWIN_H */
