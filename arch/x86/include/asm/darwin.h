/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_DARWIN_H
#define _ASM_X86_DARWIN_H

/*
 * Common page of i386 and x86_64 processes. The data comes first, then the
 * routines, at the same offsets in both.
 */
#define DARWIN_COMMPAGE32		0xffff0000
#define DARWIN_COMMPAGE64		0x7fffffe00000
#define DARWIN_COMMPAGE_SIZE		0x2000
#define DARWIN_COMMPAGE_DATA_SIZE	0x80

/* System calls that only the common page does, out of the range of Darwin */
#define DARWIN_COMMPAGE_TIME		0x7fff0000
#define DARWIN_COMMPAGE_YIELD		0x7fff0001
#define DARWIN_COMMPAGE_WORKQ		0x7fff0002

/* Where the threads of work queues start, at the end of what Darwin uses */
#define DARWIN_COMMPAGE_WORKQ_START	0x1f00

#ifndef __ASSEMBLER__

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

bool darwin_task_is_64bit(struct task_struct *task);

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

extern char darwin_commpage32_image[];
extern char darwin_commpage64_image[];
int darwin_map_commpage(void);

#if defined(CONFIG_DARWIN_SYSCALLS) && defined(CONFIG_IA32_EMULATION)
bool darwin_emulate_sysenter(struct pt_regs *regs);
#else
static inline bool darwin_emulate_sysenter(struct pt_regs *regs)
{
	return false;
}
#endif

#endif /* !__ASSEMBLER__ */
#endif /* _ASM_X86_DARWIN_H */
