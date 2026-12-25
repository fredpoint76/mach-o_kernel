/* SPDX-License-Identifier: GPL-2.0 */
/* A plain Linux program: getpid() must work, then exit with status 42 */
	.section .note.GNU-stack, "", @progbits
	.text
	.globl _start
_start:
	movl	$39, %eax
	syscall
	testl	%eax, %eax
	jle	1f
	movl	$42, %edi
1:	movl	$60, %eax
	syscall
