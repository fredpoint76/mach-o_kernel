/* SPDX-License-Identifier: GPL-2.0 */
/*
 * long trap(long nr, ...): do a Darwin system call the way libSystem does.
 * Leaves the second return register in trap_rval2 and the carry in trap_cf.
 * The carry is set beforehand to check that the kernel clears it.
 */
	.section .note.GNU-stack, "", @progbits
	.text
#ifdef __i386__
	/*
	 * The arguments must follow one slot: use the one holding nr. It gets the
	 * return address, as a signal overwrites what is below the stack pointer.
	 */
	.macro ENTER_TRAP
	movl	4(%esp), %eax
	popl	(%esp)
	.endm
	.macro LEAVE_TRAP
	pushl	(%esp)
	.endm

	.globl trap_int80
trap_int80:
	ENTER_TRAP
	stc
	int	$0x80
	LEAVE_TRAP
	jmp	done

	.globl trap_int81
trap_int81:
	ENTER_TRAP
	int	$0x81
	LEAVE_TRAP
	ret

	.globl trap_int82
trap_int82:
	ENTER_TRAP
	int	$0x82
	LEAVE_TRAP
	ret

	.globl trap_sysenter
trap_sysenter:
	ENTER_TRAP
	stc
	call	sysenter_trap
	LEAVE_TRAP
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

	/*
	 * long vfork_store(int status, int *p): the child sets *p to 1 and exits
	 * with a status. It must leave the stack alone, as this is the one of its
	 * parent.
	 */
	.globl vfork_store
vfork_store:
#ifdef __i386__
	movl	8(%esp), %ecx
	movl	$66, %eax
	int	$0x80
	jc	1f
	testl	%edx, %edx
	jz	2f
	movl	$1, (%ecx)
	movl	$1, %eax
	int	$0x80
1:	negl	%eax
2:	ret
#else
	movl	$0x2000042, %eax
	syscall
	jc	1f
	testl	%edx, %edx
	jz	2f
	movl	$1, (%rsi)
	movl	$0x2000001, %eax
	syscall
1:	negq	%rax
2:	ret
#endif

	/*
	 * long thread_trap(long nr, ...): for threads, as the others use global
	 * variables. Returns the negative of the error.
	 */
	.globl thread_trap
thread_trap:
#ifdef __i386__
	ENTER_TRAP
	int	$0x80
	LEAVE_TRAP
#else
	movq	%rdi, %rax
	movq	%rsi, %rdi
	movq	%rdx, %rsi
	movq	%rcx, %rdx
	movq	%r8, %r10
	movq	%r9, %r8
	movq	8(%rsp), %r9
	/* The seventh argument is above the return address of the stub */
	addq	$8, %rsp
	syscall
	leaq	-8(%rsp), %rsp
#endif
	jnc	1f
#ifdef __i386__
	negl	%eax
#else
	negq	%rax
#endif
1:	ret

	/*
	 * Where the kernel starts threads: call a function with the registers it
	 * has set, and the stack pointer as the seventh argument.
	 */
	.macro THREAD_ENTRY name
	.globl \name\()_entry
\name\()_entry:
#ifdef __i386__
	movl	%esp, %ebp
	andl	$-16, %esp
	subl	$4, %esp
	pushl	%ebp
	pushl	%esi
	pushl	%edi
	pushl	%edx
	pushl	%ecx
	pushl	%ebx
	pushl	%eax
	call	\name\()_c
#else
	movq	%rsp, %rbp
	andq	$-16, %rsp
	pushq	$0
	pushq	%rbp
	call	\name\()_c
#endif
	hlt
	.endm

	THREAD_ENTRY thread
	THREAD_ENTRY workq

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
	.globl trap_rval2
	.balign 8
trap_rval2:
	.quad	0
