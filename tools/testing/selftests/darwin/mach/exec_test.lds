/* SPDX-License-Identifier: GPL-2.0 */
ENTRY(_start)
SECTIONS
{
	. = BASE;
	.image : {
		*(.macho)
		*(.text* .rodata* .data* .bss* COMMON)
		. = ALIGN(4096);
	}
	image_size = . - BASE;
	/DISCARD/ : { *(*) }
}
