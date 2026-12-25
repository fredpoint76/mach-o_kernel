/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The common page of x86_64 Darwin processes. darwin_commpage32.S says how it
 * works; here every routine starts at its address, none is behind a pointer.
 *
 * Unless stated otherwise, a routine follows the x86_64 C convention.
 */
#include <asm/darwin.h>
#include <asm/page_types.h>
#include <asm/segment.h>

#define ENTRY_AT(offset)	.org darwin_commpage64_image + (offset), 0xcc

#define SPIN_TRIES		1000

	.section .data..ro_after_init, "aw"
	.balign PAGE_SIZE
	.globl darwin_commpage64_image
darwin_commpage64_image:

	/* The data is filled in by the kernel. No gap in it. */
	.fill DARWIN_COMMPAGE_DATA_SIZE, 1, 0

/*
 * Compare EDI with (RDX) and store ESI. Sets ZF on success, and EAX to the old
 * value. Changes no other register.
 */
ENTRY_AT(0x080)
	movl	%edi, %eax
	lock cmpxchgl %esi, (%rdx)
	ret

/* The same with 64 bits: RDI, RSI and RAX */
ENTRY_AT(0x0c0)
	movq	%rdi, %rax
	lock cmpxchgq %rsi, (%rdx)
	ret

/* Memory barrier */
ENTRY_AT(0x180)
	mfence
	ret

/* Add EDI to (RSI). Returns the old value in EDI, and keeps EAX. */
ENTRY_AT(0x1a0)
	lock xaddl %edi, (%rsi)
	ret

/* The same with 64 bits: RDI and RAX */
ENTRY_AT(0x1c0)
	lock xaddq %rdi, (%rsi)
	ret

/* int cpu_number(void) */
ENTRY_AT(0x1e0)
	movl	$__CPUNODE_SEG, %eax
	lsl	%eax, %eax
	andl	$VDSO_CPUNODE_MASK, %eax
	ret

/* uint64_t mach_absolute_time(void) */
ENTRY_AT(0x200)
	movl	$DARWIN_COMMPAGE_TIME, %eax
	syscall
	ret

/* int spin_lock_try(int *lock) */
ENTRY_AT(0x220)
	xorl	%eax, %eax
	movl	$-1, %edx
	lock cmpxchgl %edx, (%rdi)
	setz	%al
	movzbl	%al, %eax
	ret

/* void spin_lock(int *lock) */
ENTRY_AT(0x260)
1:	xorl	%eax, %eax
	orl	$-1, %edx
	lock cmpxchgl %edx, (%rdi)
	jnz	.Lspin
	ret
.Lspin:
	movl	$SPIN_TRIES, %edx
2:	pause
	cmpl	$0, (%rdi)
	je	1b
	decl	%edx
	jnz	2b
	movl	$DARWIN_COMMPAGE_YIELD, %eax
	syscall
	jmp	1b

/* void spin_unlock(int *lock) */
ENTRY_AT(0x2a0)
	movl	$0, (%rdi)
	ret

/* int gettimeofday(struct timeval *tv): failing makes Libc do the system call */
ENTRY_AT(0x2e0)
	movl	$1, %eax
	ret

/* void sys_dcache_flush(void *addr, size_t len): caches are coherent */
ENTRY_AT(0x4e0)
	mfence
	ret

/* void sys_icache_invalidate(void *addr, size_t len) */
ENTRY_AT(0x520)
	mfence
	ret

/*
 * Set (BTS) or clear (BTC) bit EDI from address RSI, the bit number being a
 * signed one. Returns the old value in CF.
 */
ENTRY_AT(0x5e0)
	lock btsl %edi, (%rsi)
	ret

ENTRY_AT(0x5f0)
	lock btrl %edi, (%rsi)
	ret

/*
 * void bzero(void *addr, size_t len): memset() relies on it returning addr, and
 * strncpy() on it keeping R8.
 */
ENTRY_AT(0x600)
	movq	%rdi, %rdx
	movq	%rsi, %rcx
	xorl	%eax, %eax
	shrq	$3, %rcx
	rep stosq
	movl	%esi, %ecx
	andl	$7, %ecx
	rep stosb
	movq	%rdx, %rax
	ret

/* void bcopy(const void *src, void *dst, size_t len) */
ENTRY_AT(0x780)
	xchgq	%rdi, %rsi
	jmp	.Lcopy

/* void *memcpy(void *dst, const void *src, size_t len), and memmove() */
ENTRY_AT(0x7a0)
.Lcopy:
	movq	%rdi, %rax
	movq	%rdi, %rcx
	subq	%rsi, %rcx
	cmpq	%rdx, %rcx
	jb	.Lbackward
	movq	%rdx, %rcx
	shrq	$3, %rcx
	rep movsq
	movl	%edx, %ecx
	andl	$7, %ecx
	rep movsb
	ret

	/* The end of the source would be overwritten */
.Lbackward:
	std
	leaq	-1(%rsi,%rdx), %rsi
	leaq	-1(%rdi,%rdx), %rdi
	movl	%edx, %ecx
	andl	$7, %ecx
	rep movsb
	subq	$7, %rsi
	subq	$7, %rdi
	movq	%rdx, %rcx
	shrq	$3, %rcx
	rep movsq
	cld
	ret

/*
 * Fill RDX bytes at RDI with the pattern of 16 bytes in XMM0. May change RAX,
 * RCX, RDX, RSI and RDI.
 */
ENTRY_AT(0x1000)
	subq	$16, %rdx
	jb	2f
1:	movups	%xmm0, (%rdi)
	addq	$16, %rdi
	subq	$16, %rdx
	jae	1b
2:	addq	$16, %rdx
	jz	3f
	/* This fits in the red zone */
	movups	%xmm0, -16(%rsp)
	leaq	-16(%rsp), %rsi
	movl	%edx, %ecx
	rep movsb
3:	ret

/* uint64_t nanotime(void), the same as mach_absolute_time() */
ENTRY_AT(0x1700)
	movl	$DARWIN_COMMPAGE_TIME, %eax
	syscall
	ret

/* Not part of Darwin: a new thread of a work queue asks for its first item */
ENTRY_AT(DARWIN_COMMPAGE_WORKQ_START)
	movl	$DARWIN_COMMPAGE_WORKQ, %eax
	syscall
	ud2

ENTRY_AT(DARWIN_COMMPAGE_SIZE)
	.section .note.GNU-stack, "", @progbits
