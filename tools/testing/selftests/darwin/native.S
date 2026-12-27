/* SPDX-License-Identifier: GPL-2.0 */
/* A plain Linux program: getpid() must work, then exit with status 42 */
	.section .note.GNU-stack, "", @progbits
	.text
	.globl _start
_start:
#ifdef __aarch64__
	mov	x8, #172
	svc	#0
	cmp	x0, #0
	b.le	1f
	mov	x0, #42
1:	mov	x8, #93
	svc	#0
#else
	movl	$39, %eax
	syscall
	testl	%eax, %eax
	jle	1f
	movl	$42, %edi
1:	movl	$60, %eax
	syscall
#endif
