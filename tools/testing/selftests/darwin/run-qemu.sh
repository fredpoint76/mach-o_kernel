#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Boot a kernel in QEMU and run the Darwin system call tests in it.
#
# usage: run-qemu.sh BUILD_DIR [MACH-O PROGRAM...]
#
# BUILD_DIR is the O= directory of a kernel with DARWIN_SYSCALLS, IA32_EMULATION,
# MODULES, TMPFS_XATTR, UNIX98_PTYS, PROC_FS, BLK_DEV_INITRD and a serial
# console. The extra programs need BINFMT_MACHO; each one is run and its exit
# status shown.
# The CPU variable selects the QEMU model.
set -e

src=$(dirname "$(readlink -f "$0")")
build=$(readlink -f "$1")
shift

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/root" "$tmp/root/macho"

cflags="-O1 -Wall -ffreestanding -fno-stack-protector -fno-pic -no-pie -nostdlib -static"
gcc -m32 $cflags -o "$tmp/root/abi32" "$src/darwin_abi.c" "$src/trap.S"
gcc -m64 -mno-red-zone $cflags -o "$tmp/root/abi64" "$src/darwin_abi.c" "$src/trap.S"
gcc -nostdlib -static -o "$tmp/root/native" "$src/native.S"
gcc -O1 -Wall -static -o "$tmp/root/init" "$src/init.c"

cp -r "$src/module" "$tmp/module"
make -s -C "$build" M="$tmp/module" KBUILD_MODPOST_WARN=1 modules >"$tmp/log" 2>&1 ||
	{ cat "$tmp/log"; exit 1; }
cp "$tmp/module/darwin_test.ko" "$tmp/root"
for prog in "$@"; do
	cp "$prog" "$tmp/root/macho"
done

(cd "$tmp/root" && find . | cpio -o -H newc --quiet | gzip -1) >"$tmp/initrd"
timeout "${TIMEOUT:-180}" qemu-system-x86_64 -cpu "${CPU:-Haswell}" -m 512 -nographic -no-reboot \
	-uuid 6d2a7f10-3c55-4e0b-9a41-0f8e5b7c2d19 \
	-kernel "$build/arch/x86/boot/bzImage" -initrd "$tmp/initrd" \
	-append "console=ttyS0 rdinit=/init panic=-1" </dev/null 2>/dev/null |
	tr -d '\r' >"$tmp/out"

cat "$tmp/out"
grep -q 'tests done' "$tmp/out" && ! grep -q 'not ok' "$tmp/out"
