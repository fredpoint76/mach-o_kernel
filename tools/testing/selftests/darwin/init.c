// SPDX-License-Identifier: GPL-2.0
/* First process of the test machine: set up, run the tests, power off. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <signal.h>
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
#include <sys/sysmacros.h>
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
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (!pid) {
		int fd = open("/proc/darwin_test", O_WRONLY);

		prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
		/* Strict mode allows write() */
		syscall(SYS_exit, write(fd, "1", 1) < 0 && errno == EPERM ? 0 : 1);
	}
	waitpid(pid, &status, 0);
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

/* What posix_spawn() has given to this program, as bits of the exit status */
static int spawned(void)
{
	struct sigaction act;
	int ret = 1;
	sigset_t set;
	char c = 0;

	if (getpgrp() == getpid())
		ret |= 2;
	sigprocmask(SIG_BLOCK, NULL, &set);
	if (sigismember(&set, SIGUSR1))
		ret |= 4;
	sigaction(SIGINT, NULL, &act);
	if (act.sa_handler == SIG_IGN)
		ret |= 8;
	if (pread(20, &c, 1, 0) == 1 && c == 'S')
		ret |= 16;
	if (fcntl(21, F_GETFD) == 0)
		ret |= 32;
	if (fcntl(22, F_GETFD) == 0)
		ret |= 64;
	return ret;
}

/* Its number changes */
static void make_fsevents(void)
{
	FILE *list = fopen("/proc/misc", "r");
	char name[64];
	int minor;

	while (list && fscanf(list, "%d %63s", &minor, name) == 2)
		if (!strcmp(name, "fsevents"))
			mknod("/dev/fsevents", S_IFCHR | 0600, makedev(10, minor));
	if (list)
		fclose(list);
}

int main(int argc, char **argv)
{
	struct dirent *entry;
	DIR *dir;
	int fd;

	if (argc > 1 && !strcmp(argv[1], "spawned"))
		return spawned();

	mkdir("/proc", 0755);
	/* For a file system with holes */
	mkdir("/tmp", 0755);
	/* Only the second one is visible */
	mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
	mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
	/* The page cache of this one works as for a file system on a disk */
	mkdir("/ram", 0755);
	mount("ramfs", "/ram", "ramfs", 0, NULL);
	/* Not shown to programs, which expect one place for each file system */
	mkdir("/bound", 0755);
	mount("/ram", "/bound", NULL, MS_BIND, NULL);
	mkdir("/dir", 0755);
	mkdir("/dir/sub", 0755);
	mount("proc", "/proc", "proc", 0, NULL);
	mkdir("/dev", 0755);
	mkdir("/dev/pts", 0755);
	mount("devpts", "/dev/pts", "devpts", 0, "mode=620,ptmxmode=666");
	mknod("/dev/ptmx", S_IFCHR | 0666, makedev(5, 2));
	mknod("/dev/tty", S_IFCHR | 0666, makedev(5, 0));
	make_fsevents();
	fd = open("/darwin_test.ko", O_RDONLY);
	if (fd < 0 || syscall(SYS_finit_module, fd, "", 0)) {
		printf("not ok darwin_test.ko: %s%s\n", strerror(errno),
		       errno == EBUSY ? ", something else has the Mach traps" : "");
		goto out;
	}

	loopback_up();
	run("/abi32");
	run("/abi64");
	run("/hello");
	seccomp_test();

	dir = opendir("/macho");
	while (dir && (entry = readdir(dir))) {
		char path[300];

		if (entry->d_type != DT_REG)
			continue;
		snprintf(path, sizeof(path), "/macho/%s", entry->d_name);
		run(path);
	}
out:
	printf("tests done\n");
	fflush(stdout);
	reboot(RB_POWER_OFF);
}
