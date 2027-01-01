# SPDX-License-Identifier: GPL-2.0
obj-y += syscalls.o convert.o files.o ioctl.o sysctl.o kqueue.o psynch.o threads.o \
	 login.o memory.o sem.o shm.o spawn.o attrs.o proc.o xattr.o
obj-$(CONFIG_DARWIN_MACOS11) += macos11.o fsevents.o region.o ulock.o workloop.o
obj-$(CONFIG_NET) += socket.o
obj-$(CONFIG_INET) += netif.o
obj-$(CONFIG_DARWIN_SYSCALLS_KUNIT_TEST) += convert_test.o
obj-$(CONFIG_DARWIN_MACH) += mach/
