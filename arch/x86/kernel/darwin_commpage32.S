/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The common page of i386 Darwin processes: data and routines at fixed
 * addresses, which libSystem and dyld use without checking.
 *
 * The place of the routines and the way to call them are the ABI. The code is
 * written for Linux from the way published versions of Libc call it. Routines
 * without a known caller outside of the common page are missing: an address
 * without a routine has breakpoints.
 *
 * Unless stated otherwise, a routine follows the i386 C convention.
 */
#include <asm/darwin.h>
#include <asm/page_types.h>
#include <asm/segment.h>

#define ENTRY_AT(offset)	.org darwin_commpage32_image + (offset), 0xcc

/* Routines that take registers are called through a pointer at their address */
#define INDIRECT_ENTRY_AT(offset)					\
	ENTRY_AT(offset);						\
	.long DARWIN_COMMPAGE32 + (offset) + 4

/* Address of the thread data that pthread_self() and TSD use */
#define TSD_OFFSET		0x48

#define SPIN_TRIES		1000

	.section .data..ro_after_init, "aw"
	.balign PAGE_SIZE
	.globl darwin_commpage32_image
darwin_commpage32_image:
	.code32

	/* The data is filled in by the kernel. No gap in it. */
	.fill DARWIN_COMMPAGE_DATA_SIZE, 1, 0

/* Compare EAX with (ECX) and store EDX. Sets ZF on success. */
INDIRECT_ENTRY_AT(0x080)
	lock cmpxchgl %edx, (%ecx)
	ret

/* Compare EDX:EAX with (ESI) and store ECX:EBX. Sets ZF on success. */
INDIRECT_ENTRY_AT(0x0c0)
	lock cmpxchg8b (%esi)
	ret

/* Memory barrier */
ENTRY_AT(0x180)
	lock addl $0, (%esp)
	ret

/* Add EAX to (EDX). Returns the old value in EAX. */
INDIRECT_ENTRY_AT(0x1a0)
	lock xaddl %eax, (%edx)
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
	int	$0x80
	ret

/* int spin_lock_try(int *lock) */
ENTRY_AT(0x220)
	movl	4(%esp), %ecx
	xorl	%eax, %eax
	movl	$-1, %edx
	lock cmpxchgl %edx, (%ecx)
	setz	%al
	movzbl	%al, %eax
	ret

/* void spin_lock(int *lock) */
ENTRY_AT(0x260)
	movl	4(%esp), %ecx
1:	xorl	%eax, %eax
	orl	$-1, %edx
	lock cmpxchgl %edx, (%ecx)
	jnz	.Lspin
	ret
.Lspin:
	movl	$SPIN_TRIES, %edx
2:	pause
	cmpl	$0, (%ecx)
	je	1b
	decl	%edx
	jnz	2b
	movl	$DARWIN_COMMPAGE_YIELD, %eax
	int	$0x80
	jmp	1b

/* void spin_unlock(int *lock) */
ENTRY_AT(0x2a0)
	movl	4(%esp), %ecx
	movl	$0, (%ecx)
	ret

/* void *pthread_getspecific(pthread_key_t key) */
ENTRY_AT(0x2c0)
	movl	4(%esp), %eax
	movl	%gs:TSD_OFFSET(,%eax,4), %eax
	ret

/* int gettimeofday(struct timeval *tv): failing makes Libc do the system call */
ENTRY_AT(0x2e0)
	movl	$1, %eax
	ret

/* void sys_dcache_flush(void *addr, size_t len): caches are coherent */
ENTRY_AT(0x4e0)
	lock addl $0, (%esp)
	ret

/* void sys_icache_invalidate(void *addr, size_t len) */
ENTRY_AT(0x520)
	lock addl $0, (%esp)
	ret

/* pthread_t pthread_self(void) */
ENTRY_AT(0x580)
	movl	%gs:TSD_OFFSET, %eax
	ret

/*
 * Set (BTS) or clear (BTC) bit EAX from address EDX, the bit number being a
 * signed one. Returns the old value in CF.
 */
INDIRECT_ENTRY_AT(0x5e0)
	lock btsl %eax, (%edx)
	ret

INDIRECT_ENTRY_AT(0x5f0)
	lock btrl %eax, (%edx)
	ret

/* void bzero(void *addr, size_t len): memset() relies on it returning addr */
ENTRY_AT(0x600)
	pushl	%edi
	movl	8(%esp), %edi
	movl	12(%esp), %ecx
	xorl	%eax, %eax
	movl	%ecx, %edx
	shrl	$2, %ecx
	rep stosl
	movl	%edx, %ecx
	andl	$3, %ecx
	rep stosb
	movl	8(%esp), %eax
	popl	%edi
	ret

/* void bcopy(const void *src, void *dst, size_t len) */
ENTRY_AT(0x780)
	pushl	%edi
	pushl	%esi
	movl	12(%esp), %esi
	movl	16(%esp), %edi
	jmp	.Lcopy

/* void *memcpy(void *dst, const void *src, size_t len), and memmove() */
ENTRY_AT(0x7a0)
	pushl	%edi
	pushl	%esi
	movl	12(%esp), %edi
	movl	16(%esp), %esi
.Lcopy:
	movl	20(%esp), %ecx
	movl	%edi, %eax
	movl	%edi, %edx
	subl	%esi, %edx
	cmpl	%ecx, %edx
	jb	.Lbackward
	movl	%ecx, %edx
	shrl	$2, %ecx
	rep movsl
	movl	%edx, %ecx
	andl	$3, %ecx
	rep movsb
	popl	%esi
	popl	%edi
	ret

	/* The end of the source would be overwritten */
.Lbackward:
	std
	leal	-1(%esi,%ecx), %esi
	leal	-1(%edi,%ecx), %edi
	movl	%ecx, %edx
	andl	$3, %ecx
	rep movsb
	subl	$3, %esi
	subl	$3, %edi
	movl	%edx, %ecx
	shrl	$2, %ecx
	rep movsl
	cld
	popl	%esi
	popl	%edi
	ret

/*
 * Fill EDX bytes at EDI with the pattern of 16 bytes in XMM0. May change EAX,
 * ECX, EDX, ESI and EDI.
 */
ENTRY_AT(0x1000)
	subl	$16, %edx
	jb	2f
1:	movups	%xmm0, (%edi)
	addl	$16, %edi
	subl	$16, %edx
	jae	1b
2:	addl	$16, %edx
	jz	3f
	subl	$16, %esp
	movups	%xmm0, (%esp)
	movl	%esp, %esi
	movl	%edx, %ecx
	rep movsb
	addl	$16, %esp
3:	ret

/* uint64_t nanotime(void), the same as mach_absolute_time() */
ENTRY_AT(0x1700)
	movl	$DARWIN_COMMPAGE_TIME, %eax
	int	$0x80
	ret

/* Not part of Darwin: a new thread of a work queue asks for its first item */
ENTRY_AT(DARWIN_COMMPAGE_WORKQ_START)
	movl	$DARWIN_COMMPAGE_WORKQ, %eax
	int	$0x80
	ud2

ENTRY_AT(DARWIN_COMMPAGE_SIZE)
	.code64
	.section .note.GNU-stack, "", @progbits
