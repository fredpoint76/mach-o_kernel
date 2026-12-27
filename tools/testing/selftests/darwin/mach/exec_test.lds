/* SPDX-License-Identifier: GPL-2.0 */
ENTRY(_start)
SECTIONS
{
	. = BASE;
	.image : {
		*(.macho)
		*(.text* .rodata* .data* .bss* COMMON)
		. = ALIGN(16384);
	}
	image_size = . - BASE;
	/DISCARD/ : { *(*) }
}
