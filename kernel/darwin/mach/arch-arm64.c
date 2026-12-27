// SPDX-License-Identifier: GPL-2.0
/* What arm64 programs do in their own way */
#include <linux/ptrace.h>
#include <linux/string.h>

#include "internal.h"

/* No trap has more arguments than there are registers for them */
bool mach_trap_args(struct pt_regs *regs, unsigned long *args, unsigned int count)
{
	static_assert(MACH_TRAP_ARGS_MAX <= 8);

	memcpy(args, regs->regs, count * sizeof(*args));
	return true;
}

void mach_cpu_type(u32 *type, u32 *subtype)
{
	*type = CPU_TYPE_ARM64;
	*subtype = CPU_SUBTYPE_ARM64_ALL;
}
