// SPDX-License-Identifier: GPL-2.0
/* First process of the test machine: set up, run the tests, power off. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void run(char *path)
{
	char *argv[] = { path, "hello", "world", NULL };
	char *envp[] = { "KEY=value", NULL };
	int status;
	pid_t pid;

	if (access(path, X_OK))
		return;
	fflush(stdout);
	pid = fork();
	if (!pid) {
		/* As on Darwin, the stack ends at 3 GB: keep it off the common page */
		if (!strcmp(path, "/abi32"))
			personality(ADDR_LIMIT_3GB);
		execve(path, argv, envp);
		_exit(127);
	}
	waitpid(pid, &status, 0);
	printf("%s: status 0x%x\n", path, status);
}

/* A process with a seccomp filter must not get around it */
static void seccomp_test(void)
{
	int status;

	fflush(stdout);
	if (!fork()) {
		int fd = open("/proc/darwin_test", O_WRONLY);

		prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
		/* Strict mode allows write() */
		syscall(SYS_exit, write(fd, "1", 1) < 0 && errno == EPERM ? 0 : 1);
	}
	wait(&status);
	printf("%s seccomp\n", status ? "not ok" : "ok");
}

static void loopback_up(void)
{
	struct ifreq ifr = { .ifr_name = "lo", .ifr_flags = IFF_UP };
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0 || ioctl(fd, SIOCSIFFLAGS, &ifr))
		perror("loopback");
	close(fd);
}

int main(void)
{
	struct dirent *entry;
	DIR *dir;
	int fd;

	mkdir("/proc", 0755);
	/* For a file system with holes */
	mkdir("/tmp", 0755);
	mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
	mkdir("/dir", 0755);
	mkdir("/dir/sub", 0755);
	mount("proc", "/proc", "proc", 0, NULL);
	fd = open("/darwin_test.ko", O_RDONLY);
	if (fd >= 0 && syscall(SYS_finit_module, fd, "", 0))
		perror("darwin_test.ko");

	loopback_up();
	run("/abi32");
	run("/abi64");
	seccomp_test();

	dir = opendir("/macho");
	while (dir && (entry = readdir(dir))) {
		char path[300];

		if (entry->d_type != DT_REG)
			continue;
		snprintf(path, sizeof(path), "/macho/%s", entry->d_name);
		run(path);
	}
	printf("tests done\n");
	fflush(stdout);
	reboot(RB_POWER_OFF);
}
