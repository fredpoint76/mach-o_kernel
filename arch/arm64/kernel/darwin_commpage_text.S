/* SPDX-License-Identifier: GPL-2.0 */
/*
 * What Darwin processes have to run besides their own code, next to their common
 * page. darwin_commpage.c copies it into a page of its own.
 */
#include <linux/linkage.h>

#include <asm/darwin.h>

	.section .rodata, "a"
	.balign	8
SYM_DATA_START(darwin_commpage_text)
	/*
	 * New threads of a work queue. They ask for something to do with a system
	 * call, as it can be restarted, and go to libSystem from there.
	 */
	movz	w16, #DARWIN_COMMPAGE_WORKQ & 0xffff
	movk	w16, #DARWIN_COMMPAGE_WORKQ >> 16, lsl #16
	svc	#0x80
	brk	#1
SYM_DATA_END_LABEL(darwin_commpage_text, SYM_L_GLOBAL, darwin_commpage_text_end)
