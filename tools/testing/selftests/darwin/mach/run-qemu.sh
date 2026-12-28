#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Boot a kernel in QEMU and run the test of the Mach traps in it.
#
# usage: run-qemu.sh BUILD_DIR
#
# BUILD_DIR is the O= directory of a kernel with DARWIN_MACH=m, BINFMT_MACHO and what
# ../run-qemu.sh needs. KASAN, PROVE_LOCKING, DEBUG_ATOMIC_SLEEP and
# DEBUG_KMEMLEAK make the test more useful. CPU selects the QEMU model.
# With ARCH=arm64, CROSS_COMPILE is the prefix of the tools.
set -e

src=$(dirname "$(readlink -f "$0")")
build=$(readlink -f "$1")

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/root"

if [ "$ARCH" = arm64 ]; then
	export ARCH CROSS_COMPILE="${CROSS_COMPILE-aarch64-linux-gnu-}"
	image=arch/arm64/boot/Image
	# See ../run-qemu.sh
	console="ttyAMA0 arm64.nomops"
	qemu="qemu-system-aarch64 -M virt -cpu ${CPU:-max}"
else
	image=arch/x86/boot/bzImage
	console=ttyS0
	qemu="qemu-system-x86_64 -cpu ${CPU:-Haswell}"
fi
cc="${CROSS_COMPILE}gcc"

cflags="-O1 -Wall -ffreestanding -fno-stack-protector -fno-pic -no-pie -nostdlib -static"
macho() {	# name, address, flags
	$cc $3 $cflags -Wno-unused-function -DBASE="$2" -Wl,--defsym,BASE="$2" -Wl,--build-id=none,--no-warn-rwx-segments \
		-T "$src/exec_test.lds" -o "$tmp/$1" "$src/exec_test.c" "$src/../trap.S"
	${CROSS_COMPILE}objcopy -O binary "$tmp/$1" "$tmp/root/$1"
	chmod +x "$tmp/root/$1"
}
if [ "$ARCH" = arm64 ]; then
	cflags="$cflags -mno-outline-atomics"
	$cc $cflags -o "$tmp/root/syscall" "$src/mach_test.c" "$src/../trap.S"
	$cc $cflags -DMSG2 -o "$tmp/root/msg2" "$src/mach_test.c" "$src/../trap.S"
	macho exec64 0x100000000
else
	$cc -m32 $cflags -o "$tmp/root/int81" "$src/mach_test.c" "$src/../trap.S"
	$cc -m32 $cflags -DSYSENTER -o "$tmp/root/sysenter" "$src/mach_test.c" "$src/../trap.S"
	$cc -m64 -mno-red-zone $cflags -o "$tmp/root/syscall" "$src/mach_test.c" "$src/../trap.S"
	$cc -m64 -mno-red-zone $cflags -DMSG2 -o "$tmp/root/msg2" "$src/mach_test.c" "$src/../trap.S"
	macho exec32 0x10000 -m32
	macho exec64 0x100000000 "-m64 -mno-red-zone -mcmodel=large"
fi
$cc -O1 -Wall -static -o "$tmp/root/init" "$src/init.c"

cp -r "$src/module" "$tmp/module"
make -s -C "$build" M="$tmp/module" KBUILD_MODPOST_WARN=1 modules >"$tmp/log" 2>&1 ||
	{ cat "$tmp/log"; exit 1; }
cp "$tmp/module/darwin_enable.ko" "$build/kernel/darwin/mach/mach.ko" "$tmp/root"
[ ! -e "$build/fs/mach-o/binfmt_mach-o.ko" ] || cp "$build/fs/mach-o/binfmt_mach-o.ko" "$tmp/root"

(cd "$tmp/root" && find . | cpio -o -H newc --quiet | gzip -1) >"$tmp/initrd"
timeout "${TIMEOUT:-300}" $qemu -smp 2 -m 1024 \
	-nographic -no-reboot \
	-kernel "$build/$image" -initrd "$tmp/initrd" \
	-append "console=$console rdinit=/init panic=-1" </dev/null 2>/dev/null |
	tr -d '\r' >"$tmp/out" || true

cat "$tmp/out"
grep -q 'tests done' "$tmp/out" &&
	! grep -qE 'not ok|BUG:|WARNING:|Oops|INFO: (task|possible)' "$tmp/out"
