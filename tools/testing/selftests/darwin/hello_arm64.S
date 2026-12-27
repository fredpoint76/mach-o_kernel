/* SPDX-License-Identifier: GPL-2.0 */
/*
 * A static arm64 Mach-O program, headers included, for objcopy -O binary. It
 * says hello, checks what the entry of the kernel does and exits with status 7
 * if all of it is right.
 */
#define PAGE		0x4000
#define BASE		0x100000000
#define SYS_exit	1
#define SYS_write	4
#define SYS_getpid	20
#define ENOENT		2
#define EBADF		9

	.section .note.GNU-stack, "", @progbits
	.text
	/* struct mach_header_64: magic, CPU_TYPE_ARM64, all, MH_EXECUTE */
start:
	.long	0xfeedfacf, 0x0100000c, 0, 2
	.long	3, commands_end - commands, 1, 0
commands:
	/* LC_SEGMENT_64 */
	.long	0x19, 72
	.asciz	"__PAGEZERO"
	.balign	8
	.quad	0, BASE, 0, 0
	.long	0, 0, 0, 0
	.long	0x19, 72
	.ascii	"__TEXT\0\0\0\0\0\0\0\0\0\0"
	.quad	BASE, PAGE, 0, end - start
	.long	5, 5, 0, 0
	/* LC_UNIXTHREAD: ARM_THREAD_STATE64 */
	.long	5, 16 + 68 * 4, 6, 68
	.fill	32, 8, 0
	.quad	BASE + entry - start
	.quad	0
commands_end:

	.macro	call nr
	mov	x16, #\nr
	svc	#0x80
	.endm
	.macro	fail_if cond
	b.\cond	failed
	.endm

entry:
	/* The stack has argc and the arguments, and there is no carry to begin with */
	mov	x19, #2
	ldr	x0, [sp]
	cbz	x0, failed

	mov	x19, #3
	mov	x0, #1
	adr	x1, hello
	mov	x2, #hello_end - hello
	/* These two are not for the kernel to look at, nor to change */
	mov	x8, #-1
	mov	x18, #42
	cmp	x0, x0			/* sets the carry */
	call	SYS_write
	fail_if	cs
	cmp	x0, #hello_end - hello
	fail_if	ne
	cmn	x8, #1
	fail_if	ne
	cmp	x18, #42
	fail_if	ne

	/* An error is positive, with the carry */
	mov	x19, #4
	mov	x0, #-1
	adr	x1, hello
	mov	x2, #1
	cmn	xzr, xzr		/* clears the carry */
	call	SYS_write
	fail_if	cc
	cmp	x0, #EBADF
	fail_if	ne

	/* syscall(SYS_write, 1, ...) */
	mov	x19, #5
	mov	x0, #SYS_write
	mov	x1, #1
	adr	x2, hello
	mov	x3, #0
	call	0
	fail_if	cs
	cbnz	x0, failed

	/* Absolute time does not go back, and continuous time is not behind */
	mov	x19, #6
	call	-3
	mov	x20, x0
	call	-3
	cmp	x0, x20
	fail_if	cc
	mov	x20, x0
	call	-4
	cmp	x0, x20
	fail_if	cc

	/* The address of the data of the thread, then the same with the CPU */
	mov	x19, #8
	mov	x20, #0x2340
	mov	x0, x20
	mov	x3, #2
	movz	x16, #0x8000, lsl #16
	svc	#0x80
	mov	x0, #0
	mov	x3, #3
	svc	#0x80
	cmp	x0, x20
	fail_if	ne
	call	SYS_getpid
	fail_if	cs
	mrs	x0, tpidrro_el0
	and	x0, x0, #~7
	cmp	x0, x20
	fail_if	ne

	mov	x19, #7
failed:
	mov	x0, x19
	call	SYS_exit
	brk	#1

hello:
	.ascii	"Hello, world!\n"
hello_end:
	.balign	PAGE
end:
