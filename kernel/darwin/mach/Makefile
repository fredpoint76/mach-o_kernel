# SPDX-License-Identifier: GPL-2.0
obj-$(CONFIG_DARWIN_MACH) += mach.o
mach-y := main.o fast.o port.o message.o service.o info.o vm.o memory.o semaphore.o timer.o
mach-$(CONFIG_X86) += arch-x86.o
mach-$(CONFIG_ARM64) += arch-arm64.o
