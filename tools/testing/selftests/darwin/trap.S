/* SPDX-License-Identifier: GPL-2.0 */
/*
 * long trap(long nr, ...): do a Darwin system call the way libSystem does.
 * Leaves the second return register in trap_rval2 and the carry in trap_cf.
 * The carry is set beforehand to check that the kernel clears it.
 */
	.section .note.GNU-stack, "", @progbits
	.text
#ifdef __i386__
	/* The arguments must follow one slot: use the one holding nr */
	.globl trap_int80
trap_int80:
	movl	4(%esp), %eax
	leal	4(%esp), %esp
	stc
	int	$0x80
	leal	-4(%esp), %esp
	jmp	done

	.globl trap_int81
trap_int81:
	movl	4(%esp), %eax
	leal	4(%esp), %esp
	int	$0x81
	leal	-4(%esp), %esp
	ret

	.globl trap_int82
trap_int82:
	movl	4(%esp), %eax
	leal	4(%esp), %esp
	int	$0x82
	leal	-4(%esp), %esp
	ret

	.globl trap_sysenter
trap_sysenter:
	movl	4(%esp), %eax
	/* CALL overwrites the return address, which is just below the slot */
	popl	saved_ret
	stc
	call	sysenter_trap
	pushl	saved_ret
	jmp	done

sysenter_trap:
	popl	%edx
	movl	%esp, %ecx
	sysenter

done:
	setc	trap_cf
	movl	%edx, trap_rval2
	ret
#else
	.globl trap_syscall
trap_syscall:
	movq	%rdi, %rax
	movq	%rsi, %rdi
	movq	%rdx, %rsi
	movq	%rcx, %rdx
	movq	%r8, %r10
	movq	%r9, %r8
	movq	8(%rsp), %r9
	stc
	syscall
	setc	trap_cf(%rip)
	movq	%rdx, trap_rval2(%rip)
	ret
#endif

	.globl _start
_start:
#ifdef __i386__
	andl	$-16, %esp
	call	start_c
#else
	andq	$-16, %rsp
	call	start_c
#endif
	hlt

	.bss
	.globl trap_cf
trap_cf:
	.long	0
saved_ret:
	.long	0
	.globl trap_rval2
	.balign 8
trap_rval2:
	.quad	0
