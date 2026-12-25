// SPDX-License-Identifier: GPL-2.0
/*
 * Test helper: writing to /proc/darwin_test makes the caller use the Darwin
 * system call interface, so that it can be tested without a Mach-O loader.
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

static int __init darwin_test_init(void)
{
	return proc_create("darwin_test", 0200, NULL, &enable_ops) ? 0 : -ENOMEM;
}
module_init(darwin_test_init);

static void __exit darwin_test_exit(void)
{
	remove_proc_entry("darwin_test", NULL);
}
module_exit(darwin_test_exit);

MODULE_DESCRIPTION("Darwin system call interface test helper");
MODULE_LICENSE("GPL");
