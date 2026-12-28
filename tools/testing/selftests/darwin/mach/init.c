// SPDX-License-Identifier: GPL-2.0
/* First process of the test machine: run the test, unload, look for leaks. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/personality.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void load(const char *path)
{
	int fd = open(path, O_RDONLY);

	if (fd < 0 || syscall(SYS_finit_module, fd, "", 0))
		printf("not ok loading %s\n", path);
	close(fd);
}

static void run(const char *path)
{
	int status;

	fflush(stdout);
	if (!fork()) {
		/* Keep the stack away from the common page of Darwin */
		personality(ADDR_LIMIT_3GB);
		execl(path, path, NULL);
		_exit(127);
	}
	wait(&status);
	printf("%s %s, status 0x%x\n", status ? "not ok" : "ok", path, status);
	/* Orphans, if any */
	while (wait(NULL) > 0)
		;
}

/* What is freed and what kmemleak finds are different sets of mistakes */
static void leaks(void)
{
	int fd = open("/sys/kernel/debug/kmemleak", O_RDWR);
	char buf[4096];
	ssize_t len;

	if (fd < 0)
		return;
	/* An object has to be a few seconds old to be reported */
	sleep(6);
	write(fd, "scan", 4);
	write(fd, "scan", 4);
	len = read(fd, buf, sizeof(buf) - 1);
	printf("%s leaks\n", len > 0 ? "not ok" : "ok");
	if (len > 0)
		printf("%.*s\n", (int)len, buf);
	close(fd);
}

int main(void)
{
	mkdir("/proc", 0755);
	mkdir("/sys", 0755);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);
	mount("debugfs", "/sys/kernel/debug", "debugfs", 0, NULL);

	load("/darwin_enable.ko");
	/* It can be part of the kernel */
	if (!access("/binfmt_mach-o.ko", F_OK))
		load("/binfmt_mach-o.ko");
	load("/mach.ko");
	if (!access("/int81", F_OK))
		run("/int81");
	run("/syscall");
	if (!access("/sysenter", F_OK))
		run("/msg2");
	if (!access("/exec32", F_OK))
		run("/exec32");
	run("/exec64");
	leaks();
	if (syscall(SYS_delete_module, "mach", O_NONBLOCK))
		printf("not ok unloading\n");
	load("/mach.ko");
	run(access("/sysenter", F_OK) ? "/msg2" : "/sysenter");
	printf("tests done\n");
	fflush(stdout);
	reboot(RB_POWER_OFF);
}
