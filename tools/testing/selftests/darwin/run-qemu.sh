#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Boot a kernel in QEMU and run the Darwin system call tests in it.
#
# usage: run-qemu.sh BUILD_DIR [MACH-O PROGRAM...]
#
# BUILD_DIR is the O= directory of a kernel with DARWIN_SYSCALLS, IA32_EMULATION,
# MODULES, TMPFS_XATTR, UNIX98_PTYS, PROC_FS, BLK_DEV_INITRD and a serial
# console. DARWIN_MACH has to be off or a module: the test module takes its place.
# The extra programs need BINFMT_MACHO; each one is run and its exit
# status shown.
# The CPU variable selects the QEMU model. With ARCH=arm64, CROSS_COMPILE is the
# prefix of the tools, and what is about IA32_EMULATION does not matter.
set -e

src=$(dirname "$(readlink -f "$0")")
build=$(readlink -f "$1")
shift

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/root" "$tmp/root/macho"

if grep -qs '^CONFIG_DARWIN_MACH=y' "$build/.config"; then
	echo "not ok: these tests need CONFIG_DARWIN_MACH=m, or not set" >&2
	exit 1
fi

if [ "$ARCH" = arm64 ]; then
	export ARCH CROSS_COMPILE="${CROSS_COMPILE-aarch64-linux-gnu-}"
	image=arch/arm64/boot/Image
	# QEMU 8.2 has faults that do not exist when it does MOPS instructions
	console="ttyAMA0 arm64.nomops"
	qemu="qemu-system-aarch64 -M virt -cpu ${CPU:-max}"
else
	image=arch/x86/boot/bzImage
	console=ttyS0
	qemu="qemu-system-x86_64 -cpu ${CPU:-Haswell}"
fi
cc="${CROSS_COMPILE}gcc"

cflags="-O1 -Wall -ffreestanding -fno-stack-protector -fno-pic -no-pie -nostdlib -static"
if [ "$ARCH" = arm64 ]; then
	$cc $cflags -mno-outline-atomics -o "$tmp/root/abi64" "$src/darwin_abi.c" "$src/trap.S"
	$cc -c -o "$tmp/hello.o" "$src/hello_arm64.S"
	${CROSS_COMPILE}objcopy -O binary -j .text "$tmp/hello.o" "$tmp/root/hello"
	chmod +x "$tmp/root/hello"
else
	$cc -m32 $cflags -o "$tmp/root/abi32" "$src/darwin_abi.c" "$src/trap.S"
	$cc -m64 -mno-red-zone $cflags -o "$tmp/root/abi64" "$src/darwin_abi.c" "$src/trap.S"
fi
$cc -nostdlib -static -o "$tmp/root/native" "$src/native.S"
$cc -O1 -Wall -static -o "$tmp/root/init" "$src/init.c"

cp -r "$src/module" "$tmp/module"
make -s -C "$build" M="$tmp/module" KBUILD_MODPOST_WARN=1 modules >"$tmp/log" 2>&1 ||
	{ cat "$tmp/log"; exit 1; }
cp "$tmp/module/darwin_test.ko" "$tmp/root"
for prog in "$@"; do
	cp "$prog" "$tmp/root/macho"
done

(cd "$tmp/root" && find . | cpio -o -H newc --quiet | gzip -1) >"$tmp/initrd"
# With less memory, there are no transparent huge pages by default
timeout "${TIMEOUT:-180}" $qemu -m 1024 -nographic -no-reboot \
	-uuid 6d2a7f10-3c55-4e0b-9a41-0f8e5b7c2d19 \
	-kernel "$build/$image" -initrd "$tmp/initrd" \
	-append "console=$console rdinit=/init panic=-1" </dev/null 2>/dev/null |
	tr -d '\r' >"$tmp/out"

cat "$tmp/out"
grep -q 'tests done' "$tmp/out" && ! grep -q 'not ok' "$tmp/out"
