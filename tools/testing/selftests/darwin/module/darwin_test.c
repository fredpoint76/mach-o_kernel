// SPDX-License-Identifier: GPL-2.0
/*
 * Test helper: writing to /proc/darwin_test makes the caller use the Darwin
 * system call interface, so that it can be tested without a Mach-O loader.
 * A few made-up Mach traps show what the callbacks have seen.
 */
#include <linux/atomic.h>
#include <linux/darwin.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>

#include <asm/syscall.h>

static ssize_t enable_write(struct file *file, const char __user *buf,
			    size_t len, loff_t *pos)
{
	return darwin_abi_enable() ?: len;
}

static const struct proc_ops enable_ops = {
	.proc_write	= enable_write,
};

/* Same numbers in darwin_abi.c */
enum {
	TRAP_LAST_CHILD	= 1000,
	TRAP_RELEASES	= 1001,
	TRAP_READ_ONLY	= 1002,
	TRAP_EXIT_PORT	= 1003,
	TRAP_EXIT_SEM	= 1004,
	TRAP_THREAD_SELF = 27,	/* the one of Mach */
};

static atomic_t last_child, releases, exit_port, exit_semaphore;

#ifdef CONFIG_ARM64
static long first_arg(struct pt_regs *regs)
{
	return regs->regs[0];
}
#else
static long first_arg(struct pt_regs *regs)
{
#ifdef CONFIG_X86_64
	if (!in_ia32_syscall())
		return regs->di;
#endif
	u32 arg;

	if (get_user(arg, (u32 __user *)(unsigned long)(u32)regs->sp + 1))
		return 0;
	return arg;
}
#endif

static long test_trap(unsigned int nr, struct pt_regs *regs)
{
	switch (nr) {
	case TRAP_LAST_CHILD:
		return atomic_read(&last_child);
	case TRAP_RELEASES:
		return atomic_read(&releases);
	case TRAP_READ_ONLY:
		return darwin_mprotect(first_arg(regs), PAGE_SIZE, PROT_READ);
	case TRAP_EXIT_PORT:
		return atomic_xchg(&exit_port, 0);
	case TRAP_EXIT_SEM:
		return atomic_read(&exit_semaphore);
	case TRAP_THREAD_SELF:
		return task_pid_nr(current) << 2 | 3;
	}
	return 4;	/* KERN_INVALID_ARGUMENT */
}

static void test_fork(struct task_struct *child)
{
	might_sleep();
	atomic_set(&last_child, task_tgid_nr(child));
}

static void test_release(void)
{
	might_sleep();
	atomic_inc(&releases);
}

static void test_thread_exit(u32 port, u32 sem)
{
	might_sleep();
	atomic_set(&exit_semaphore, sem);
	atomic_set(&exit_port, port);
}

/* Ports are thread ids here, with two more bits that are set as in each port name */
static struct pid *test_thread_pid(u32 port)
{
	return (port & 3) == 3 ? find_get_pid(port >> 2) : NULL;
}

static const struct darwin_mach_ops test_ops = {
	.owner		= THIS_MODULE,
	.trap		= test_trap,
	.fork		= test_fork,
	.release	= test_release,
	.thread_exit	= test_thread_exit,
	.thread_pid	= test_thread_pid,
};

static int __init darwin_test_init(void)
{
	int ret = darwin_mach_register(&test_ops);

	if (ret)
		return ret;
	if (!proc_create("darwin_test", 0200, NULL, &enable_ops)) {
		darwin_mach_unregister(&test_ops);
		return -ENOMEM;
	}
	return 0;
}
module_init(darwin_test_init);

static void __exit darwin_test_exit(void)
{
	remove_proc_entry("darwin_test", NULL);
	darwin_mach_unregister(&test_ops);
}
module_exit(darwin_test_exit);

MODULE_DESCRIPTION("Darwin system call interface test helper");
MODULE_LICENSE("GPL");
