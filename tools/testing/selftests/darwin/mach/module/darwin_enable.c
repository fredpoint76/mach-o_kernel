// SPDX-License-Identifier: GPL-2.0
/*
 * Test helper: writing to /proc/darwin_enable makes the caller use the Darwin
 * system call interface. Unlike darwin_test, it leaves the Mach traps alone.
 */
#include <linux/darwin.h>
#include <linux/module.h>
#include <linux/proc_fs.h>

static ssize_t enable_write(struct file *file, const char __user *buf,
			    size_t len, loff_t *pos)
{
	return darwin_abi_enable() ?: len;
}

static const struct proc_ops enable_ops = {
	.proc_write	= enable_write,
};

static int __init darwin_enable_init(void)
{
	return proc_create("darwin_enable", 0200, NULL, &enable_ops) ? 0 : -ENOMEM;
}
module_init(darwin_enable_init);

static void __exit darwin_enable_exit(void)
{
	remove_proc_entry("darwin_enable", NULL);
}
module_exit(darwin_enable_exit);

MODULE_DESCRIPTION("Darwin system call interface test helper");
MODULE_LICENSE("GPL");
