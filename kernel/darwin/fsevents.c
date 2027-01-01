// SPDX-License-Identifier: GPL-2.0
/*
 * /dev/fsevents: what happens to files anywhere, for the services that keep
 * indexes and caches of them. Only the interface is there: no event ever comes,
 * as when nobody changes anything. coreservicesd does not start without it.
 */
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/freezer.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/poll.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include "internal.h"

/* fsevent_clone_args: the events wanted, and where to put the new descriptor */
struct fsevents_clone {
	u64	events;
	s32	nr_events;
	s32	depth;
	u64	fd;
};

static_assert(sizeof(struct fsevents_clone) == 24);

static DECLARE_WAIT_QUEUE_HEAD(no_events);

static ssize_t fsevents_read(struct file *file, char __user *buf, size_t size, loff_t *pos)
{
	if (file->f_flags & O_NONBLOCK)
		return -EAGAIN;
	return wait_event_freezable(no_events, false);
}

static __poll_t fsevents_poll(struct file *file, struct poll_table_struct *wait)
{
	poll_wait(file, &no_events, wait);
	return 0;
}

static long fsevents_stream_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	/* What the events should look like, and the disks to leave out */
	return (cmd >> 8 & 0xff) == 's' ? 0 : -ENOTTY;
}

static const struct file_operations stream_fops = {
	.owner		= THIS_MODULE,
	.read		= fsevents_read,
	.poll		= fsevents_poll,
	.unlocked_ioctl	= fsevents_stream_ioctl,
};

static long fsevents_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct fsevents_clone args;
	int fd;

	if (cmd != D_FSEVENTS_CLONE)
		return -ENOTTY;
	if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
		return -EFAULT;
	if (args.nr_events <= 0 || args.nr_events > 4096 || args.depth <= 0)
		return -EINVAL;
	fd = get_unused_fd_flags(0);
	if (fd < 0)
		return fd;
	file = anon_inode_getfile("[fsevents]", &stream_fops, NULL, O_RDONLY);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		return PTR_ERR(file);
	}
	if (put_user(fd, (s32 __user *)(unsigned long)args.fd)) {
		fput(file);
		put_unused_fd(fd);
		return -EFAULT;
	}
	fd_install(fd, file);
	return 0;
}

static const struct file_operations fsevents_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= fsevents_ioctl,
};

static struct miscdevice fsevents = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "fsevents",
	.mode	= 0600,
	.fops	= &fsevents_fops,
};

static int __init fsevents_init(void)
{
	return misc_register(&fsevents);
}
late_initcall(fsevents_init);
