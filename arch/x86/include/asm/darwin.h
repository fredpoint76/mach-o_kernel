/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_DARWIN_H
#define _ASM_X86_DARWIN_H

#include <linux/types.h>

#include <asm/unistd.h>

/* Linux system call numbers for i386 and x86_64 callers */
#ifdef CONFIG_X86_64
# ifdef CONFIG_IA32_EMULATION
#  include <asm/unistd_32_ia32.h>
#  define DARWIN_NR32(name)	__NR_ia32_##name
# else
#  define DARWIN_NR32(name)	-1
# endif
# define DARWIN_NR64(name)	__NR_##name
#else
# define DARWIN_NR32(name)	__NR_##name
# define DARWIN_NR64(name)	-1
#endif

/*
 * System call restarting moves EIP back by two bytes, the size of INT $0x80.
 * After SYSENTER it is past the five byte CALL to the function holding it, and
 * that CALL is what has to be executed again.
 */
#define DARWIN_SYSENTER_RESTART	(5 - 2)

struct ksignal;
struct pt_regs;
long darwin_ia32_syscall(const struct pt_regs *regs, unsigned int nr);
long darwin_x64_syscall(const struct pt_regs *regs, unsigned int nr);

#ifdef CONFIG_DARWIN_SYSCALLS
void darwin_interrupt_syscall(struct ksignal *ksig, struct pt_regs *regs);
int darwin_setup_frame(struct ksignal *ksig, struct pt_regs *regs);
bool darwin_emulate_int(struct pt_regs *regs, long error_code);
#else
static inline void darwin_interrupt_syscall(struct ksignal *ksig,
					    struct pt_regs *regs) { }
static inline int darwin_setup_frame(struct ksignal *ksig, struct pt_regs *regs)
{
	return -1;
}

static inline bool darwin_emulate_int(struct pt_regs *regs, long error_code)
{
	return false;
}
#endif

#if defined(CONFIG_DARWIN_SYSCALLS) && defined(CONFIG_IA32_EMULATION)
bool darwin_emulate_sysenter(struct pt_regs *regs);
#else
static inline bool darwin_emulate_sysenter(struct pt_regs *regs)
{
	return false;
}
#endif

#endif /* _ASM_X86_DARWIN_H */
