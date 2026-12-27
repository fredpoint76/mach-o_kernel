// SPDX-License-Identifier: GPL-2.0
/*
 * Extended attributes.
 *
 * Darwin names, such as com.apple.TextEncoding, have no namespace. They are
 * those of the "user." namespace of Linux, without the prefix, and the other
 * namespaces are not shown. XNU has a "._" file next to the file when a file
 * system has no attributes: there is nothing like it here.
 */
#include <linux/cleanup.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/xattr.h>

#include "internal.h"

#define DARWIN_XATTR_NOFOLLOW	0x01
#define DARWIN_XATTR_CREATE	0x02
#define DARWIN_XATTR_REPLACE	0x04
#define DARWIN_XATTR_NOSECURITY	0x08
#define DARWIN_XATTR_NODEFAULT	0x10

#define DARWIN_XATTR_MAXNAMELEN	127
#define FINDER_INFO_SIZE	32

/* A name with the prefix that Linux wants */
struct xattr_name {
	char	full[XATTR_USER_PREFIX_LEN + DARWIN_XATTR_MAXNAMELEN + 1];
};

static void __user *user_ptr(u64 arg)
{
	return (void __user *)(unsigned long)arg;
}

static const char *darwin_name(const struct xattr_name *name)
{
	return name->full + XATTR_USER_PREFIX_LEN;
}

static bool is_finder_info(const struct xattr_name *name)
{
	return !strcmp(darwin_name(name), "com.apple.FinderInfo");
}

static bool is_resource_fork(const struct xattr_name *name)
{
	return !strcmp(darwin_name(name), "com.apple.ResourceFork");
}

static int get_name(struct xattr_name *name, u64 uaddr)
{
	char *p = name->full + XATTR_USER_PREFIX_LEN;
	long len;

	memcpy(name->full, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN);
	len = strncpy_from_user(p, user_ptr(uaddr), DARWIN_XATTR_MAXNAMELEN + 1);
	if (len < 0)
		return len;
	if (!len)
		return -EINVAL;
	if (len > DARWIN_XATTR_MAXNAMELEN)
		return -ENAMETOOLONG;
	/* What XNU keeps for itself, such as access control lists */
	if (str_has_prefix(p, "com.apple.system."))
		return -EPERM;
	return 0;
}

/* The file of a call: its first argument is a path, or a descriptor */
static int find_file(struct darwin_call *call, bool by_fd, u32 options, struct path *path)
{
	umode_t mode;
	int ret;

	if (options & (DARWIN_XATTR_NOSECURITY | DARWIN_XATTR_NODEFAULT))
		return -EINVAL;
	if (by_fd) {
		CLASS(fd, f)(call->args[0]);

		if (options & DARWIN_XATTR_NOFOLLOW)
			return -EINVAL;
		if (fd_empty(f))
			return -EBADF;
		*path = fd_file(f)->f_path;
		path_get(path);
	} else {
		ret = user_path_at(AT_FDCWD, user_ptr(call->args[0]),
				   options & DARWIN_XATTR_NOFOLLOW ? 0 : LOOKUP_FOLLOW,
				   path);
		if (ret)
			return ret;
	}

	mode = d_inode(path->dentry)->i_mode;
	if (S_ISREG(mode) || S_ISDIR(mode) || S_ISLNK(mode))
		return 0;
	path_put(path);
	return -EPERM;
}

/* Do a call on the file it names */
static s64 on_file(struct darwin_call *call, bool by_fd, u32 options,
		   s64 (*fn)(struct darwin_call *call, const struct path *path))
{
	struct path path;
	s64 ret;

	ret = find_file(call, by_fd, options, &path);
	if (ret)
		return ret;
	ret = fn(call, &path);
	path_put(&path);
	return ret;
}

/* Returns the size, and the value in memory to give to kvfree() if out is set */
static ssize_t read_value(const struct path *path, const struct xattr_name *name, void **out)
{
	const struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	ssize_t size;
	void *value;

	size = vfs_getxattr(idmap, path->dentry, name->full, NULL, 0);
	/* Where there cannot be attributes, there is none */
	if (size == -EOPNOTSUPP)
		return -ENODATA;
	if (size < 0 || !out)
		return size;
	value = kvmalloc(size ?: 1, GFP_KERNEL);
	if (!value)
		return -ENOMEM;
	if (size)
		size = vfs_getxattr(idmap, path->dentry, name->full, value, size);
	if (size < 0) {
		kvfree(value);
		return size;
	}
	*out = value;
	return size;
}

/* getxattr(path, name, value, size, position, options) */
static s64 do_getxattr(struct darwin_call *call, const struct path *path)
{
	void *value __free(kvfree) = NULL;
	u64 uvalue = call->args[2], room = call->args[3];
	u32 position = call->args[4];
	struct xattr_name name;
	ssize_t size;
	int ret;

	ret = get_name(&name, call->args[1]);
	if (ret)
		return ret;

	/* Programs also give -1 to know the size, and XNU accepts it */
	if (!uvalue || room == U32_MAX || room == U64_MAX)
		return read_value(path, &name, NULL);
	if (position && !is_resource_fork(&name))
		return -EINVAL;

	size = read_value(path, &name, &value);
	if (size < 0)
		return size;
	if (is_resource_fork(&name)) {
		/* This one is read like a file */
		position = min_t(u64, position, size);
		size = min_t(u64, size - position, room);
	} else if (room < size) {
		return -ERANGE;
	}
	return copy_to_user(user_ptr(uvalue), value + position, size) ? -EFAULT : size;
}

s64 darwin_getxattr(struct darwin_call *call)
{
	return on_file(call, false, call->args[5], do_getxattr);
}

s64 darwin_fgetxattr(struct darwin_call *call)
{
	return on_file(call, true, call->args[5], do_getxattr);
}

static int remove_value(const struct path *path, const struct xattr_name *name)
{
	int ret = mnt_want_write(path->mnt);

	if (ret)
		return ret;
	ret = vfs_removexattr(mnt_idmap(path->mnt), path->dentry, name->full);
	mnt_drop_write(path->mnt);
	return ret == -EOPNOTSUPP ? -ENODATA : ret;
}

static int write_value(const struct path *path, const struct xattr_name *name,
		       const void *value, size_t size, int flags)
{
	int ret = mnt_want_write(path->mnt);

	if (ret)
		return ret;
	ret = vfs_setxattr(mnt_idmap(path->mnt), path->dentry, name->full, value, size, flags);
	mnt_drop_write(path->mnt);
	return ret;
}

/* A resource fork is written like a file: what is around the new part stays */
static int write_resource_fork(const struct path *path, const struct xattr_name *name,
			       const void *value, size_t size, u32 position, int flags)
{
	void *old __free(kvfree) = NULL, *new __free(kvfree) = NULL;
	ssize_t old_size = read_value(path, name, &old);
	size_t new_size;

	if (old_size == -ENODATA)
		old_size = 0;
	if (old_size < 0)
		return old_size;
	if (position > XATTR_SIZE_MAX - size)
		return -E2BIG;
	new_size = max_t(size_t, old_size, position + size);
	new = kvzalloc(new_size ?: 1, GFP_KERNEL);
	if (!new)
		return -ENOMEM;
	if (old_size)
		memcpy(new, old, old_size);
	memcpy(new + position, value, size);
	return write_value(path, name, new, new_size, flags);
}

/* setxattr(path, name, value, size, position, options) */
static s64 do_setxattr(struct darwin_call *call, const struct path *path)
{
	void *value __free(kvfree) = NULL;
	u64 uvalue = call->args[2], size = call->args[3];
	u32 position = call->args[4], options = call->args[5];
	struct xattr_name name;
	int flags = 0, ret;

	ret = get_name(&name, call->args[1]);
	if (ret)
		return ret;
	if (size && !uvalue)
		return -EINVAL;
	if (options & DARWIN_XATTR_CREATE)
		flags |= XATTR_CREATE;
	if (options & DARWIN_XATTR_REPLACE)
		flags |= XATTR_REPLACE;
	if (flags == (XATTR_CREATE | XATTR_REPLACE))
		return -EINVAL;
	if (position && !is_resource_fork(&name))
		return -EINVAL;
	if (is_finder_info(&name) && size != FINDER_INFO_SIZE)
		return -ERANGE;
	if (size > XATTR_SIZE_MAX)
		return -E2BIG;

	value = kvmalloc(size ?: 1, GFP_KERNEL);
	if (!value)
		return -ENOMEM;
	if (copy_from_user(value, user_ptr(uvalue), size))
		return -EFAULT;

	if (is_resource_fork(&name))
		return write_resource_fork(path, &name, value, size, position, flags);
	/* All files of HFS+ have this one: zeros are how to remove it */
	if (is_finder_info(&name) && !memchr_inv(value, 0, size)) {
		if (flags & XATTR_CREATE) {
			ret = read_value(path, &name, NULL);
			return ret >= 0 ? -EEXIST : ret == -ENODATA ? 0 : ret;
		}
		ret = remove_value(path, &name);
		return ret == -ENODATA && !flags ? 0 : ret;
	}
	return write_value(path, &name, value, size, flags);
}

s64 darwin_setxattr(struct darwin_call *call)
{
	return on_file(call, false, call->args[5], do_setxattr);
}

s64 darwin_fsetxattr(struct darwin_call *call)
{
	return on_file(call, true, call->args[5], do_setxattr);
}

/* removexattr(path, name, options) */
static s64 do_removexattr(struct darwin_call *call, const struct path *path)
{
	struct xattr_name name;
	int ret;

	ret = get_name(&name, call->args[1]);
	return ret ?: remove_value(path, &name);
}

s64 darwin_removexattr(struct darwin_call *call)
{
	return on_file(call, false, call->args[2], do_removexattr);
}

s64 darwin_fremovexattr(struct darwin_call *call)
{
	return on_file(call, true, call->args[2], do_removexattr);
}

/* Keep the names that Darwin programs know, without their prefix */
static size_t keep_user_names(char *list, size_t size)
{
	char *in = list, *out = list, *end = list + size;

	while (in < end) {
		size_t len = strlen(in) + 1;

		if (len > XATTR_USER_PREFIX_LEN + 1 && str_has_prefix(in, XATTR_USER_PREFIX)) {
			size_t left = len - XATTR_USER_PREFIX_LEN;

			memmove(out, in + XATTR_USER_PREFIX_LEN, left);
			out += left;
		}
		in += len;
	}
	return out - list;
}

/* listxattr(path, names, size, options) */
static s64 do_listxattr(struct darwin_call *call, const struct path *path)
{
	u64 ulist = call->args[1], room = call->args[2];
	char *list __free(kvfree) = NULL;
	ssize_t size;

	size = vfs_listxattr(path->dentry, NULL, 0);
	if (size == -EOPNOTSUPP || !size)
		return 0;
	if (size < 0)
		return size;
	list = kvmalloc(size, GFP_KERNEL);
	if (!list)
		return -ENOMEM;
	size = vfs_listxattr(path->dentry, list, size);
	if (size < 0)
		return size;

	size = keep_user_names(list, size);
	if (!ulist || !room)
		return size;
	if (room < size)
		return -ERANGE;
	return copy_to_user(user_ptr(ulist), list, size) ? -EFAULT : size;
}

s64 darwin_listxattr(struct darwin_call *call)
{
	return on_file(call, false, call->args[3], do_listxattr);
}

s64 darwin_flistxattr(struct darwin_call *call)
{
	return on_file(call, true, call->args[3], do_listxattr);
}

/* Whether files of this file system can have attributes that programs choose */
bool darwin_has_xattrs(const struct super_block *sb)
{
	const struct xattr_handler * const *handler = sb->s_xattr;

	for (; handler && *handler; handler++)
		if (!strcmp(xattr_prefix(*handler), XATTR_USER_PREFIX))
			return true;
	return false;
}
