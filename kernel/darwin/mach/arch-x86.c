// SPDX-License-Identifier: GPL-2.0
/* What i386 and x86_64 programs do in their own way */
#include <linux/compat.h>
#include <linux/kernel.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>

#include "internal.h"

/*
 * 64-bit programs have six arguments in registers, as for Linux. The others are
 * on the stack, after a return address.
 */
bool mach_trap_args(struct pt_regs *regs, unsigned long *args, unsigned int count)
{
	const unsigned long in[] = { regs->di, regs->si, regs->dx, regs->r10, regs->r8, regs->r9 };
	u32 args32[MACH_TRAP_ARGS_MAX];
	unsigned int i;

	if (!mach_is_64bit()) {
		if (copy_from_user(args32, compat_ptr((u32)regs->sp + 4), count * sizeof(u32)))
			return false;
		for (i = 0; i < count; i++)
			args[i] = args32[i];
		return true;
	}
	for (i = 0; i < min(count, ARRAY_SIZE(in)); i++)
		args[i] = in[i];
	return count <= ARRAY_SIZE(in) ||
	       !copy_from_user(args + ARRAY_SIZE(in), (void __user *)regs->sp + 8,
			       (count - ARRAY_SIZE(in)) * sizeof(*args));
}

/* The same for 64-bit programs, which find the rest in the common page */
void mach_cpu_type(u32 *type, u32 *subtype)
{
	*type = CPU_TYPE_I386;
	*subtype = CPU_SUBTYPE_X86_ARCH1;
}
