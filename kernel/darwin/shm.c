// SPDX-License-Identifier: GPL-2.0
/*
 * shm_open() and shm_unlink().
 *
 * Names are not paths on Darwin: they can have a slash anywhere, or none. Keep
 * the memory in a tmpfs of our own, so that it does not depend on what is mounted
 * on /dev/shm. Names are local to the IPC namespace.
 *
 * Unlike XNU, this lets a program change the size more than once, and use
 * read() and write().
 */
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/ipc_namespace.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/nsproxy.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "internal.h"

/* With the null byte */
#define DARWIN_PSHMNAMLEN	31

static struct vfsmount *shm_mount __ro_after_init;

/* What the tmpfs has: "<namespace>:<name>" */
struct shm_name {
	char	name[DARWIN_PSHMNAMLEN + 16];
};

static int get_name(struct shm_name *out, u64 uaddr)
{
	char name[DARWIN_PSHMNAMLEN + 1];
	long len;

	if (!shm_mount)
		return -ENOSYS;
	len = strncpy_from_user(name, (void __user *)(unsigned long)uaddr, DARWIN_PSHMNAMLEN);
	if (len < 0)
		return len;
	if (len == DARWIN_PSHMNAMLEN)
		return -ENAMETOOLONG;
	if (!len)
		return -EINVAL;
	strreplace(name, '/', '\001');
	snprintf(out->name, sizeof(out->name), "%u:%s",
		 current->nsproxy->ipc_ns->ns.inum, name);
	return 0;
}

/* shm_open(const char *name, int flags, int mode) */
s64 darwin_shm_open(struct darwin_call *call)
{
	const int same = DARWIN_O_ACCMODE | DARWIN_O_CREAT | DARWIN_O_EXCL | DARWIN_O_TRUNC;
	int flags = darwin_to_linux_open_flags(call->args[1] & same);
	struct shm_name name;
	int ret;

	if (flags < 0)
		return flags;
	ret = get_name(&name, call->args[0]);
	if (ret)
		return ret;

	return FD_ADD(O_CLOEXEC,
		      file_open_root_mnt(shm_mount, name.name, flags | O_NOFOLLOW | O_CLOEXEC,
					 call->args[2] & 0777));
}

s64 darwin_shm_unlink(struct darwin_call *call)
{
	struct dentry *root, *dentry;
	struct shm_name name;
	int ret;

	ret = get_name(&name, call->args[0]);
	if (ret)
		return ret;
	ret = mnt_want_write(shm_mount);
	if (ret)
		return ret;

	root = shm_mount->mnt_root;
	dentry = start_removing(&nop_mnt_idmap, root, &QSTR(name.name));
	if (IS_ERR(dentry)) {
		ret = PTR_ERR(dentry);
	} else {
		ret = vfs_unlink(&nop_mnt_idmap, d_inode(root), dentry, NULL);
		end_removing(dentry);
	}
	mnt_drop_write(shm_mount);
	/* As XNU did for long, whatever its manual says */
	if (!DARWIN_MACOS11 && ret == -ENOENT)
		return -EINVAL;
	return ret;
}

static int __init shm_init(void)
{
	struct file_system_type *type = get_fs_type("tmpfs");
	static char options[] __initdata = "mode=1777";
	struct vfsmount *mnt;

	if (!type)
		return 0;
	mnt = vfs_kern_mount(type, 0, "darwin_shm", options);
	put_filesystem(type);
	if (IS_ERR(mnt))
		pr_warn("darwin: no shared memory: %ld\n", PTR_ERR(mnt));
	else
		shm_mount = mnt;
	return 0;
}
late_initcall(shm_init);
