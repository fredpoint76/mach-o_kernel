// SPDX-License-Identifier: GPL-2.0
/*
 * getattrlist() and setattrlist(): the attributes of a file or of a volume that a
 * program chooses.
 *
 * A Linux file system does not have all of those of HFS+. As in XNU, what is
 * missing makes the call fail, except for the attributes that have a usual
 * value, or if the program asks which ones it gets.
 */
#include <linux/bitops.h>
#include <linux/blk_types.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/uuid.h>

#include <asm/darwin.h>

#include "internal.h"

#define ATTR_MAX_BUFFER		8192

#define FSOPT_NOFOLLOW		0x1
#define FSOPT_REPORT_FULLSIZE	0x4
#define FSOPT_PACK_INVAL_ATTRS	0x8

#define FSOPT_ATTR_CMN_EXTENDED	0x20
#define FSOPT_LIST_SNAPSHOT	0x40

/*
 * In the order of struct attrlist. Forks have none, but since OS X 10.10, an option
 * uses theirs for more attributes that all kinds of files have.
 */
enum attr_group { CMN, VOL, DIR, REG, FORK, NR_GROUPS };

#define CMN_NAME		0x00000001
#define CMN_DEVID		0x00000002
#define CMN_FSID		0x00000004
#define CMN_OBJTYPE		0x00000008
#define CMN_OBJTAG		0x00000010
#define CMN_OBJID		0x00000020
#define CMN_OBJPERMANENTID	0x00000040
#define CMN_PAROBJID		0x00000080
#define CMN_SCRIPT		0x00000100
#define CMN_CRTIME		0x00000200
#define CMN_MODTIME		0x00000400
#define CMN_CHGTIME		0x00000800
#define CMN_ACCTIME		0x00001000
#define CMN_BKUPTIME		0x00002000
#define CMN_FNDRINFO		0x00004000
#define CMN_OWNERID		0x00008000
#define CMN_GRPID		0x00010000
#define CMN_ACCESSMASK		0x00020000
#define CMN_FLAGS		0x00040000
#define CMN_GEN_COUNT		0x00080000	/* these two only with the option */
#define CMN_DOCUMENT_ID		0x00100000
#define CMN_USERACCESS		0x00200000
#define CMN_EXTENDED_SECURITY	0x00400000
#define CMN_UUID		0x00800000
#define CMN_GRPUUID		0x01000000
#define CMN_FILEID		0x02000000
#define CMN_PARENTID		0x04000000
#define CMN_FULLPATH		0x08000000
#define CMN_ADDEDTIME		0x10000000
#define CMN_ERROR		0x20000000
#define CMN_DATA_PROTECT_FLAGS	0x40000000
#define CMN_RETURNED_ATTRS	0x80000000

#define VOL_FSTYPE		0x00000001
#define VOL_SIGNATURE		0x00000002
#define VOL_SIZE		0x00000004
#define VOL_SPACEFREE		0x00000008
#define VOL_SPACEAVAIL		0x00000010
#define VOL_MINALLOCATION	0x00000020
#define VOL_ALLOCATIONCLUMP	0x00000040
#define VOL_IOBLOCKSIZE		0x00000080
#define VOL_OBJCOUNT		0x00000100
#define VOL_FILECOUNT		0x00000200
#define VOL_DIRCOUNT		0x00000400
#define VOL_MAXOBJCOUNT		0x00000800
#define VOL_MOUNTPOINT		0x00001000
#define VOL_NAME		0x00002000
#define VOL_MOUNTFLAGS		0x00004000
#define VOL_MOUNTEDDEVICE	0x00008000
#define VOL_ENCODINGSUSED	0x00010000
#define VOL_CAPABILITIES	0x00020000
#define VOL_UUID		0x00040000
#define VOL_ATTRIBUTES		0x40000000
#define VOL_INFO		0x80000000

#define DIR_LINKCOUNT		0x00000001
#define DIR_ENTRYCOUNT		0x00000002
#define DIR_MOUNTSTATUS		0x00000004

#define REG_LINKCOUNT		0x00000001
#define REG_TOTALSIZE		0x00000002
#define REG_ALLOCSIZE		0x00000004
#define REG_IOBLOCKSIZE		0x00000008
#define REG_DEVTYPE		0x00000020
#define REG_DATALENGTH		0x00000200
#define REG_DATAALLOCSIZE	0x00000400
#define REG_RSRCLENGTH		0x00001000
#define REG_RSRCALLOCSIZE	0x00002000

#define EXT_RELPATH		0x00000004
#define EXT_PRIVATESIZE		0x00000008
#define EXT_LINKID		0x00000010
#define EXT_NOFIRMLINKPATH	0x00000020
#define EXT_REALDEVID		0x00000040
#define EXT_REALFSID		0x00000080
#define EXT_CLONEID		0x00000100
#define EXT_EXT_FLAGS		0x00000200
#define EXT_RECURSIVE_GENCOUNT	0x00000400

/* What VOL_ATTRIBUTES announces: all that does not depend on the file system */
#define VALID_CMN	(CMN_NAME | CMN_DEVID | CMN_FSID | CMN_OBJTYPE |	\
			 CMN_OBJTAG | CMN_OBJID | CMN_OBJPERMANENTID |		\
			 CMN_PAROBJID | CMN_SCRIPT | CMN_MODTIME | CMN_CHGTIME |	\
			 CMN_ACCTIME | CMN_FNDRINFO | CMN_OWNERID | CMN_GRPID |	\
			 CMN_ACCESSMASK | CMN_FLAGS | CMN_USERACCESS |		\
			 CMN_FILEID | CMN_PARENTID | CMN_FULLPATH |		\
			 CMN_RETURNED_ATTRS)
#define VALID_VOL	(VOL_FSTYPE | VOL_SIGNATURE | VOL_SIZE | VOL_SPACEFREE |	\
			 VOL_SPACEAVAIL | VOL_MINALLOCATION |			\
			 VOL_ALLOCATIONCLUMP | VOL_IOBLOCKSIZE | VOL_MOUNTPOINT |	\
			 VOL_NAME | VOL_MOUNTFLAGS | VOL_MOUNTEDDEVICE |	\
			 VOL_ENCODINGSUSED | VOL_CAPABILITIES | VOL_ATTRIBUTES)
#define VALID_DIR	(DIR_LINKCOUNT | DIR_MOUNTSTATUS)
#define VALID_REG	(REG_LINKCOUNT | REG_TOTALSIZE | REG_ALLOCSIZE |	\
			 REG_IOBLOCKSIZE | REG_DEVTYPE | REG_DATALENGTH |	\
			 REG_DATAALLOCSIZE | REG_RSRCLENGTH | REG_RSRCALLOCSIZE)

/* Formats and interfaces, in struct vol_capabilities_attr */
#define FMT_PERSISTENTOBJECTIDS	0x00000001
#define FMT_SYMBOLICLINKS	0x00000002
#define FMT_HARDLINKS		0x00000004
#define FMT_CASE_SENSITIVE	0x00000100
#define FMT_CASE_PRESERVING	0x00000200
#define FMT_PATH_FROM_ID	0x00004000
#define INT_SEARCHFS		0x00000001
#define INT_ATTRLIST		0x00000002
#define INT_READDIRATTR		0x00000008
#define INT_EXCHANGEDATA	0x00000010
#define INT_COPYFILE		0x00000020
#define INT_VOL_RENAME		0x00000080
#define INT_ADVLOCK		0x00000100
#define INT_FLOCK		0x00000200
#define INT_EXTENDED_SECURITY	0x00000400
#define INT_NAMEDSTREAMS	0x00002000
#define INT_EXTENDED_ATTR	0x00004000

#define VT_OTHER		24	/* Not one of the file systems of Darwin */
#define SIGNATURE_BD		0x4244	/* What XNU says for a foreign volume */
#define ENCODING_UNICODE	0x7e
#define PARENT_OF_ROOT		1	/* As on HFS+ */

struct darwin_attrlist {
	u16	bitmapcount;
	u16	reserved;
	u32	attrs[NR_GROUPS];
};
static_assert(sizeof(struct darwin_attrlist) == 24);

/* All that the attributes are made from */
struct attr_source {
	struct path path;
	struct kstat stat;
	struct darwin_statfs64 fs;
	u64 parent;
	const char *fullpath;
	const char *name;
	bool abi32;
	bool volume;		/* The root of one */
	bool extended;
	int error;		/* If so, there is only the name */
};

enum attr_state {
	ATTR_VALID,
	ATTR_USUAL,		/* A usual value for what does not exist */
	ATTR_MISSING,
	ATTR_UNKNOWN,		/* The program is wrong */
};

struct attr_value {
	u32 size;
	bool ref;		/* A reference to a string, or to nothing */
	const char *string;
	union {
		u32 n32;
		u64 n64;
		u32 set[2 * NR_GROUPS];
		u32 capabilities[8];
		struct darwin_timespec32 ts32;
		struct darwin_timespec64 ts64;
		u8 bytes[40];
	};
};

static enum attr_state put_u32(struct attr_value *v, u32 n)
{
	v->n32 = n;
	v->size = sizeof(v->n32);
	return ATTR_VALID;
}

static enum attr_state put_u64(struct attr_value *v, u64 n)
{
	v->n64 = n;
	v->size = sizeof(v->n64);
	return ATTR_VALID;
}

static enum attr_state put_string(struct attr_value *v, const char *string)
{
	v->ref = true;
	v->string = string;
	v->size = 2 * sizeof(u32);
	return ATTR_VALID;
}

static enum attr_state put_time(struct attr_value *v, const struct attr_source *src,
				struct timespec64 ts)
{
	if (src->abi32) {
		v->ts32.tv_sec = ts.tv_sec;
		v->ts32.tv_nsec = ts.tv_nsec;
		v->size = sizeof(v->ts32);
	} else {
		v->ts64.tv_sec = ts.tv_sec;
		v->ts64.tv_nsec = ts.tv_nsec;
		v->size = sizeof(v->ts64);
	}
	return ATTR_VALID;
}

/* Zeroes */
static enum attr_state put_none(struct attr_value *v, u32 size, enum attr_state state)
{
	v->size = size;
	return state;
}

static u32 object_type(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:
		return 1;
	case S_IFDIR:
		return 2;
	case S_IFBLK:
		return 3;
	case S_IFCHR:
		return 4;
	case S_IFLNK:
		return 5;
	case S_IFSOCK:
		return 6;
	case S_IFIFO:
		return 7;
	default:
		return 0;
	}
}

static u32 user_access(const struct path *path)
{
	u32 access = 0;

	for (int mask = MAY_READ; mask; mask >>= 1)
		if (!path_permission(path, mask) &&
		    !(mask == MAY_WRITE && __mnt_is_readonly(path->mnt)))
			access |= mask;
	return access;
}

static enum attr_state common_attr(const struct attr_source *src, u32 attr,
				   bool volume, struct attr_value *v)
{
	const struct kstat *st = &src->stat;

	switch (attr) {
	case CMN_NAME:
		return put_string(v, src->name);
	case CMN_DEVID:
		return put_u32(v, darwin_dev(src->path.dentry->d_sb->s_dev));
	case CMN_FSID:
		memcpy(v->bytes, src->fs.f_fsid, sizeof(src->fs.f_fsid));
		v->size = sizeof(src->fs.f_fsid);
		return ATTR_VALID;
	case CMN_OBJTYPE:
		if (volume)
			return put_none(v, 4, ATTR_USUAL);
		return put_u32(v, object_type(st->mode));
	case CMN_OBJTAG:
		return put_u32(v, VT_OTHER);
	case CMN_OBJID:
	case CMN_OBJPERMANENTID:
		if (volume)
			return put_none(v, 8, ATTR_USUAL);
		/* A generation follows, which is 0 */
		return put_u64(v, lower_32_bits(st->ino));
	case CMN_PAROBJID:
		if (volume)
			return put_none(v, 8, ATTR_USUAL);
		return put_u64(v, lower_32_bits(src->parent));
	case CMN_SCRIPT:
		put_u32(v, ENCODING_UNICODE);
		return ATTR_USUAL;
	case CMN_CRTIME:
		if (st->result_mask & STATX_BTIME)
			return put_time(v, src, st->btime);
		fallthrough;
	case CMN_BKUPTIME:
		put_time(v, src, (struct timespec64){});
		return ATTR_USUAL;
	case CMN_MODTIME:
		return put_time(v, src, st->mtime);
	case CMN_CHGTIME:
		return put_time(v, src, st->ctime);
	case CMN_ACCTIME:
		return put_time(v, src, st->atime);
	case CMN_FNDRINFO:
		return put_none(v, 32, ATTR_USUAL);
	case CMN_OWNERID:
		return put_u32(v, from_kuid_munged(current_user_ns(), st->uid));
	case CMN_GRPID:
		return put_u32(v, from_kgid_munged(current_user_ns(), st->gid));
	case CMN_ACCESSMASK:
		return put_u32(v, st->mode);
	case CMN_FLAGS:
		/* As st_flags */
		return put_u32(v, 0);
	case CMN_USERACCESS:
		return put_u32(v, user_access(&src->path));
	case CMN_EXTENDED_SECURITY:
		put_string(v, NULL);
		return volume ? ATTR_MISSING : ATTR_USUAL;
	case CMN_UUID:
	case CMN_GRPUUID:
		return put_none(v, 16, volume ? ATTR_MISSING : ATTR_USUAL);
	case CMN_FILEID:
		if (volume)
			return put_none(v, 8, ATTR_MISSING);
		return put_u64(v, st->ino);
	case CMN_PARENTID:
		if (volume)
			return put_none(v, 8, ATTR_MISSING);
		return put_u64(v, src->parent);
	case CMN_FULLPATH:
		if (volume)
			return ATTR_UNKNOWN;
		return put_string(v, src->fullpath);
	case CMN_ADDEDTIME:
		if (volume)
			return ATTR_UNKNOWN;
		put_time(v, src, (struct timespec64){});
		return ATTR_MISSING;
	case CMN_GEN_COUNT:
	case CMN_DOCUMENT_ID:
		return put_none(v, 4, src->extended ? ATTR_MISSING : ATTR_UNKNOWN);
	case CMN_DATA_PROTECT_FLAGS:
		return put_none(v, 4, DARWIN_MACOS11 ? ATTR_MISSING : ATTR_UNKNOWN);
	default:
		return ATTR_UNKNOWN;
	}
}

static enum attr_state extended_attr(const struct attr_source *src, u32 attr,
				     struct attr_value *v)
{
	switch (attr) {
	case EXT_RELPATH:
		put_string(v, NULL);
		return ATTR_MISSING;
	case EXT_LINKID:
		return common_attr(src, CMN_FILEID, false, v);
	case EXT_NOFIRMLINKPATH:
		return common_attr(src, CMN_FULLPATH, false, v);
	case EXT_REALDEVID:
		return common_attr(src, CMN_DEVID, false, v);
	case EXT_REALFSID:
		return common_attr(src, CMN_FSID, false, v);
	case EXT_PRIVATESIZE:
	case EXT_CLONEID:
	case EXT_EXT_FLAGS:
	case EXT_RECURSIVE_GENCOUNT:
		return put_none(v, 8, ATTR_MISSING);
	default:
		return ATTR_UNKNOWN;
	}
}

static enum attr_state put_capabilities(struct attr_value *v, const struct attr_source *src)
{
	const struct dentry *root = src->path.dentry;
	const struct inode_operations *op = d_inode(root)->i_op;
	u32 *has = v->capabilities, *known = has + 4;

	/* Nothing finds a file from its number: there is no /.vol */
	known[0] = FMT_PERSISTENTOBJECTIDS | FMT_PATH_FROM_ID |
		   FMT_SYMBOLICLINKS | FMT_HARDLINKS;
	if (op->symlink)
		has[0] |= FMT_SYMBOLICLINKS;
	if (op->link)
		has[0] |= FMT_HARDLINKS;
	/* Otherwise names have rules of their own */
	if (!(root->d_flags & DCACHE_OP_COMPARE)) {
		known[0] |= FMT_CASE_SENSITIVE | FMT_CASE_PRESERVING;
		has[0] |= FMT_CASE_SENSITIVE | FMT_CASE_PRESERVING;
	}

	has[1] = INT_ATTRLIST | INT_ADVLOCK | INT_FLOCK;
	if (darwin_has_xattrs(root->d_sb))
		has[1] |= INT_EXTENDED_ATTR;
	known[1] = has[1] | INT_SEARCHFS | INT_READDIRATTR | INT_EXCHANGEDATA |
		   INT_COPYFILE | INT_VOL_RENAME | INT_EXTENDED_SECURITY |
		   INT_NAMEDSTREAMS | INT_EXTENDED_ATTR;
	v->size = sizeof(v->capabilities);
	return ATTR_VALID;
}

static enum attr_state volume_attr(const struct attr_source *src, u32 attr,
				   struct attr_value *v)
{
	const struct darwin_statfs64 *fs = &src->fs;
	const uuid_t *uuid = &src->path.dentry->d_sb->s_uuid;

	switch (attr) {
	case VOL_FSTYPE:
		return put_u32(v, fs->f_fsid[1]);
	case VOL_SIGNATURE:
		return put_u32(v, SIGNATURE_BD);
	case VOL_SIZE:
		return put_u64(v, fs->f_blocks * fs->f_bsize);
	case VOL_SPACEFREE:
		return put_u64(v, fs->f_bfree * fs->f_bsize);
	case VOL_SPACEAVAIL:
		return put_u64(v, fs->f_bavail * fs->f_bsize);
	case VOL_MINALLOCATION:
	case VOL_ALLOCATIONCLUMP:
		return put_u64(v, fs->f_bsize);
	case VOL_IOBLOCKSIZE:
		return put_u32(v, fs->f_iosize);
	case VOL_OBJCOUNT:
	case VOL_FILECOUNT:
	case VOL_DIRCOUNT:
	case VOL_MAXOBJCOUNT:
		return put_none(v, 4, ATTR_MISSING);
	case VOL_MOUNTPOINT:
		return put_string(v, src->fullpath);
	case VOL_NAME:
		return put_string(v, src->name);
	case VOL_MOUNTFLAGS:
		return put_u32(v, fs->f_flags);
	case VOL_MOUNTEDDEVICE:
		return put_string(v, fs->f_mntfromname);
	case VOL_ENCODINGSUSED:
		put_u64(v, ~0ULL);
		return ATTR_USUAL;
	case VOL_CAPABILITIES:
		return put_capabilities(v, src);
	case VOL_UUID:
		export_uuid(v->bytes, uuid);
		return put_none(v, UUID_SIZE, uuid_is_null(uuid) ? ATTR_MISSING : ATTR_VALID);
	case VOL_ATTRIBUTES:
		/* The second set, of what the file system itself stores, is empty */
		v->set[CMN] = VALID_CMN;
		v->set[VOL] = VALID_VOL;
		v->set[DIR] = VALID_DIR;
		v->set[REG] = VALID_REG;
		if (src->stat.result_mask & STATX_BTIME)
			v->set[CMN] |= CMN_CRTIME;
		if (!uuid_is_null(uuid))
			v->set[VOL] |= VOL_UUID;
		v->size = 2 * NR_GROUPS * sizeof(u32);
		return ATTR_VALID;
	case VOL_INFO:
		return put_none(v, 0, ATTR_VALID);
	default:
		return ATTR_UNKNOWN;
	}
}

static enum attr_state directory_attr(const struct attr_source *src, u32 attr,
				      struct attr_value *v)
{
	switch (attr) {
	case DIR_LINKCOUNT:
		/* Without "." and ".." */
		return put_u32(v, 1);
	case DIR_ENTRYCOUNT:
		return put_none(v, 4, ATTR_MISSING);
	case DIR_MOUNTSTATUS:
		/* Or what a mount hides, which is found when a directory is listed */
		return put_u32(v, src->volume || d_mountpoint(src->path.dentry));
	default:
		return ATTR_UNKNOWN;
	}
}

/* There is only one fork, which has the data */
static enum attr_state file_attr(const struct attr_source *src, u32 attr,
				 struct attr_value *v)
{
	const struct kstat *st = &src->stat;

	switch (attr) {
	case REG_LINKCOUNT:
		return put_u32(v, st->nlink);
	case REG_TOTALSIZE:
	case REG_DATALENGTH:
		return put_u64(v, st->size);
	case REG_ALLOCSIZE:
	case REG_DATAALLOCSIZE:
		return put_u64(v, st->blocks << SECTOR_SHIFT);
	case REG_IOBLOCKSIZE:
		return put_u32(v, st->blksize);
	case REG_DEVTYPE:
		if (!S_ISCHR(st->mode) && !S_ISBLK(st->mode))
			return put_u32(v, 0);
		return put_u32(v, darwin_dev(st->rdev));
	case REG_RSRCLENGTH:
	case REG_RSRCALLOCSIZE:
		return put_u64(v, 0);
	default:
		return ATTR_UNKNOWN;
	}
}

static enum attr_state get_attr(const struct attr_source *src, enum attr_group group,
				u32 attr, bool volume, struct attr_value *v)
{
	memset(v, 0, sizeof(*v));
	switch (group) {
	case CMN:
		return common_attr(src, attr, volume, v);
	case VOL:
		return volume_attr(src, attr, v);
	case DIR:
		return directory_attr(src, attr, v);
	case REG:
		return file_attr(src, attr, v);
	case FORK:
		return extended_attr(src, attr, v);
	default:
		return ATTR_UNKNOWN;
	}
}

struct attr_layout {
	u32 fixed;		/* Size of the attributes */
	u32 total;		/* and with the strings, which follow them */
};

/*
 * Write what @list asks for in @buf, or without one, only tell the sizes in
 * @layout. They are needed to write.
 */
static int pack_attrs(const struct attr_source *src, const struct darwin_attrlist *list,
		      u32 options, struct attr_layout *layout, u8 *buf)
{
	bool returned = list->attrs[CMN] & CMN_RETURNED_ATTRS;
	bool pack = options & FSOPT_PACK_INVAL_ATTRS;
	bool volume = list->attrs[VOL];
	u32 valid[NR_GROUPS] = {}, fixed = sizeof(u32), strings = layout->fixed;

	if (returned) {
		valid[CMN] = CMN_RETURNED_ATTRS;
		fixed += sizeof(valid);
	}
	/* This one comes before all others. That there is no error is left out if possible. */
	if (DARWIN_MACOS11 && (list->attrs[CMN] & CMN_ERROR) &&
	    (src->error || !returned || pack)) {
		valid[CMN] |= CMN_ERROR;
		if (buf)
			*(u32 *)(buf + fixed) =
				src->error ? darwin_errno(-src->error) : 0;
		fixed += sizeof(u32);
	}

	for (int group = CMN; group < (src->extended && !volume ? NR_GROUPS : FORK); group++) {
		unsigned long attrs = list->attrs[group];
		int bit;

		if (group == CMN)
			attrs &= ~(unsigned long)(CMN_RETURNED_ATTRS |
						  (DARWIN_MACOS11 ? CMN_ERROR : 0));
		/* Those of the wrong kind are ignored */
		if (group == (S_ISDIR(src->stat.mode) ? REG : DIR))
			continue;

		for_each_set_bit(bit, &attrs, 32) {
			struct attr_value v;
			enum attr_state state = get_attr(src, group, BIT(bit), volume, &v);
			u32 len;

			/* Only the size is right then */
			if (src->error && !(group == CMN && BIT(bit) == CMN_NAME)) {
				memset(v.bytes, 0, sizeof(v.bytes));
				v.string = NULL;
				state = ATTR_MISSING;
			}
			if (state == ATTR_UNKNOWN || (state == ATTR_MISSING && !returned))
				return -EINVAL;
			if (state == ATTR_VALID)
				valid[group] |= BIT(bit);
			else if (returned && !pack)
				continue;

			if (v.ref) {
				len = v.string ? strlen(v.string) + 1 : 0;
				v.set[0] = strings - fixed;
				v.set[1] = len;
				if (buf && len)
					memcpy(buf + strings, v.string, len);
				strings += ALIGN(len, 4);
			}
			if (buf)
				memcpy(buf + fixed, v.bytes, v.size);
			fixed += v.size;
		}
	}

	if (!buf) {
		layout->fixed = fixed;
		layout->total = fixed + strings;
	} else if (returned) {
		memcpy(buf + sizeof(u32), valid, sizeof(valid));
	}
	return 0;
}

static int get_parent(struct attr_source *src)
{
	struct path parent = { .mnt = src->path.mnt };
	struct kstat st;
	int ret;

	if (src->volume) {
		src->parent = PARENT_OF_ROOT;
		return 0;
	}
	parent.dentry = dget_parent(src->path.dentry);
	ret = vfs_getattr(&parent, &st, STATX_INO, AT_STATX_SYNC_AS_STAT);
	dput(parent.dentry);
	src->parent = st.ino;
	return ret;
}

static int get_names(struct attr_source *src, char *buf)
{
	char *name = d_path(&src->path, buf, PATH_MAX);

	if (IS_ERR(name))
		return PTR_ERR(name);
	if (d_unlinked(src->path.dentry))
		return -ENOENT;
	if (strlen(name) >= DARWIN_MAXPATHLEN)
		return -ENOSPC;
	src->fullpath = name;
	/* A directory that is listed gives the name, and the root is its own */
	if (src->name)
		return 0;
	src->name = name[1] ? kbasename(name) : name;
	return 0;
}

static int get_source(struct attr_source *src, const struct darwin_attrlist *list, char *buf)
{
	struct path root;
	int ret;

	get_fs_root(current->fs, &root);
	src->volume = src->path.dentry == src->path.mnt->mnt_root ||
		      path_equal(&src->path, &root);
	path_put(&root);
	if (list->attrs[VOL] && !src->volume)
		return -EINVAL;

	ret = vfs_getattr(&src->path, &src->stat, STATX_BASIC_STATS | STATX_BTIME,
			  AT_STATX_SYNC_AS_STAT);
	if (!ret && (list->attrs[VOL] || (list->attrs[CMN] & CMN_FSID) ||
		     (src->extended && (list->attrs[FORK] & EXT_REALFSID))))
		ret = darwin_fill_statfs(&src->fs, &src->path);
	if (!ret && (list->attrs[CMN] & (CMN_PAROBJID | CMN_PARENTID)))
		ret = get_parent(src);
	if (!ret && ((list->attrs[CMN] & (src->name ? CMN_FULLPATH : CMN_NAME | CMN_FULLPATH)) ||
		     (list->attrs[VOL] & (VOL_NAME | VOL_MOUNTPOINT)) ||
		     (src->extended && (list->attrs[FORK] & EXT_NOFIRMLINKPATH))))
		ret = get_names(src, buf);
	return ret;
}

static int get_list(struct darwin_attrlist *list, u64 uaddr, u32 options)
{
	bool extended = DARWIN_MACOS11 && (options & FSOPT_ATTR_CMN_EXTENDED);

	if (copy_from_user(list, (void __user *)(unsigned long)uaddr, sizeof(*list)))
		return -EFAULT;
	if (list->bitmapcount != NR_GROUPS)
		return -EINVAL;
	if (list->attrs[VOL] &&
	    (list->attrs[DIR] || list->attrs[REG] || (list->attrs[FORK] && !extended)))
		return -EINVAL;
	if ((options & FSOPT_PACK_INVAL_ATTRS) &&
	    (!(list->attrs[CMN] & CMN_RETURNED_ATTRS) || (list->attrs[FORK] && !extended)))
		return -EINVAL;
	return 0;
}

/* Returns a buffer with the attributes, and their size in @layout. @names is for the path. */
static u8 *make_attrs(struct attr_source *src, const struct darwin_attrlist *list, u32 options,
		      struct attr_layout *layout, char *names)
{
	u8 *buf;
	int ret;

	src->extended = DARWIN_MACOS11 && (options & FSOPT_ATTR_CMN_EXTENDED);
	*layout = (struct attr_layout){};
	ret = src->error ? 0 : get_source(src, list, names);
	if (!ret)
		ret = pack_attrs(src, list, options, layout, NULL);
	if (ret)
		return ERR_PTR(ret);
	if (layout->total > ATTR_MAX_BUFFER)
		return ERR_PTR(-ENOMEM);
	buf = kzalloc(layout->total, GFP_KERNEL);
	if (!buf)
		return ERR_PTR(-ENOMEM);
	ret = pack_attrs(src, list, options, layout, buf);
	if (ret) {
		kfree(buf);
		return ERR_PTR(ret);
	}
	return buf;
}

static int do_getattrlist(struct darwin_call *call, const struct path *path)
{
	void __user *ubuf = (void __user *)(unsigned long)call->args[2];
	u64 size = call->args[3];
	u32 options = call->args[4];
	struct attr_source *src __free(kfree) = NULL;
	char *names __free(kfree) = NULL;
	struct darwin_attrlist list;
	struct attr_layout layout;
	u8 *buf;
	int ret;

	ret = get_list(&list, call->args[1], options);
	if (ret)
		return ret;
	src = kzalloc(sizeof(*src), GFP_KERNEL);
	names = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!src || !names)
		return -ENOMEM;
	src->path = *path;
	src->abi32 = call->abi32;
	buf = make_attrs(src, &list, options, &layout, names);
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	/* What does not fit is cut, and only this option tells it */
	size = min_t(u64, size, layout.total);
	*(u32 *)buf = options & FSOPT_REPORT_FULLSIZE ? layout.total : size;
	ret = copy_to_user(ubuf, buf, size) ? -EFAULT : 0;
	kfree(buf);
	return ret;
}

/*
 * setattrlist()
 */

/* With what follows, all that XNU lets a program change */
#define SET_CMN		(CMN_SCRIPT | CMN_CRTIME | CMN_MODTIME | CMN_CHGTIME | CMN_ACCTIME | \
			 CMN_BKUPTIME | CMN_FNDRINFO | CMN_OWNERID | CMN_GRPID |	     \
			 CMN_ACCESSMASK | CMN_FLAGS | CMN_ADDEDTIME)
/* Those that nothing here has */
#define SET_CMN_MISSING	(CMN_EXTENDED_SECURITY | CMN_UUID | CMN_GRPUUID | CMN_DATA_PROTECT_FLAGS)

#define FSOPT_UTIMES_NULL	0x400
#define FNDRINFO_SIZE		32

/* What the program gives, without any padding */
struct set_attrs {
	struct timespec64 times[2];	/* as for utimensat(): access, modification */
	u32	uid, gid, mode, flags;
};

static int take_bytes(const u8 **pos, const u8 *end, void *out, size_t size)
{
	if (end - *pos < size)
		return -EINVAL;
	if (out)
		memcpy(out, *pos, size);
	*pos += size;
	return 0;
}

static int take_time(const u8 **pos, const u8 *end, struct timespec64 *out, bool abi32)
{
	struct { s32 sec, nsec; } t32;
	struct { s64 sec, nsec; } t64;
	int ret;

	if (abi32) {
		ret = take_bytes(pos, end, &t32, sizeof(t32));
		t64.sec = t32.sec;
		t64.nsec = t32.nsec;
	} else {
		ret = take_bytes(pos, end, &t64, sizeof(t64));
	}
	if (ret)
		return ret;
	if (t64.nsec < 0 || t64.nsec >= NSEC_PER_SEC)
		return -EINVAL;
	if (out)
		*out = (struct timespec64){ .tv_sec = t64.sec, .tv_nsec = t64.nsec };
	return 0;
}

/* In the order of the bits */
static int unpack_attrs(const u8 *pos, const u8 *end, u32 which, bool abi32,
			struct set_attrs *set)
{
	u8 finder[FNDRINFO_SIZE];
	int ret = 0;

	set->times[0].tv_nsec = UTIME_OMIT;
	set->times[1].tv_nsec = UTIME_OMIT;

	/* A Linux file system has no place for most of the times, or keeps them itself */
	if (which & CMN_SCRIPT)
		ret = take_bytes(&pos, end, NULL, sizeof(u32));
	if (!ret && (which & CMN_CRTIME))
		ret = take_time(&pos, end, NULL, abi32);
	if (!ret && (which & CMN_MODTIME))
		ret = take_time(&pos, end, &set->times[1], abi32);
	if (!ret && (which & CMN_CHGTIME))
		ret = take_time(&pos, end, NULL, abi32);
	if (!ret && (which & CMN_ACCTIME))
		ret = take_time(&pos, end, &set->times[0], abi32);
	if (!ret && (which & CMN_BKUPTIME))
		ret = take_time(&pos, end, NULL, abi32);
	if (!ret && (which & CMN_FNDRINFO)) {
		ret = take_bytes(&pos, end, finder, sizeof(finder));
		if (!ret && memchr_inv(finder, 0, sizeof(finder)))
			ret = -EOPNOTSUPP;
	}
	if (!ret && (which & CMN_OWNERID))
		ret = take_bytes(&pos, end, &set->uid, sizeof(set->uid));
	if (!ret && (which & CMN_GRPID))
		ret = take_bytes(&pos, end, &set->gid, sizeof(set->gid));
	if (!ret && (which & CMN_ACCESSMASK))
		ret = take_bytes(&pos, end, &set->mode, sizeof(set->mode));
	if (!ret && (which & CMN_FLAGS))
		ret = take_bytes(&pos, end, &set->flags, sizeof(set->flags));
	if (!ret && (which & CMN_ADDEDTIME))
		ret = take_time(&pos, end, NULL, abi32);
	return ret;
}

/* No file has any here, but a program that copies one also copies that it has none */
static int set_flags(const struct path *path, u32 flags)
{
	if (!inode_owner_or_capable(mnt_idmap(path->mnt), d_inode(path->dentry)))
		return -EPERM;
	return flags ? -EOPNOTSUPP : 0;
}

/* The owner and the mode go through the system calls, with all their checks */
static s64 set_owner(struct darwin_call *call, int dfd, bool by_name, int at_flags,
		     const struct set_attrs *set)
{
	u64 args[DARWIN_MAX_ARGS] = { dfd, call->args[0], set->uid, set->gid, at_flags };
	u64 fd_args[DARWIN_MAX_ARGS] = { call->args[0], set->uid, set->gid };

	if (by_name)
		return darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(fchownat) :
								       DARWIN_NR64(fchownat), args);
	return darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(fchown32) :
							       DARWIN_NR64(fchown), fd_args);
}

static s64 set_mode(struct darwin_call *call, int dfd, bool by_name, int at_flags, umode_t mode)
{
	u64 args[DARWIN_MAX_ARGS] = { dfd, call->args[0], mode, at_flags };
	u64 fd_args[DARWIN_MAX_ARGS] = { call->args[0], mode };

	if (by_name)
		return darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(fchmodat2) :
								       DARWIN_NR64(fchmodat2), args);
	return darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(fchmod) :
							       DARWIN_NR64(fchmod), fd_args);
}

static s64 do_setattrlist(struct darwin_call *call, const struct path *path, int dfd,
			  bool by_name)
{
	u64 size = call->args[3];
	u32 options = call->args[4], which;
	int at_flags = options & FSOPT_NOFOLLOW ? AT_SYMLINK_NOFOLLOW : 0;
	struct set_attrs set = { .uid = -1, .gid = -1 };
	struct darwin_attrlist list;
	u8 *buf;
	s64 ret;

	if (copy_from_user(&list, (void __user *)(unsigned long)call->args[1], sizeof(list)))
		return -EFAULT;
	which = list.attrs[CMN];
	if (list.bitmapcount != NR_GROUPS || list.attrs[DIR] || list.attrs[REG] ||
	    list.attrs[FORK] || (which & ~(SET_CMN | SET_CMN_MISSING)))
		return -EINVAL;
	/* The name of the volume */
	if ((which & SET_CMN_MISSING) || (list.attrs[VOL] & ~VOL_INFO))
		return -EOPNOTSUPP;
	if (!which)
		return 0;
	if (size > ATTR_MAX_BUFFER)
		return -ENOMEM;
	buf = memdup_user((void __user *)(unsigned long)call->args[2], size);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	ret = unpack_attrs(buf, buf + size, which, call->abi32, &set);
	kfree(buf);
	if (ret)
		return ret;

	/* The owner first, as it takes the set-user-ID bit away */
	if (which & (CMN_OWNERID | CMN_GRPID))
		ret = set_owner(call, dfd, by_name, at_flags, &set);
	if (!ret && (which & CMN_ACCESSMASK))
		ret = set_mode(call, dfd, by_name, at_flags, set.mode & S_IALLUGO);
	if (!ret && (which & CMN_FLAGS))
		ret = set_flags(path, set.flags);
	if (!ret && (which & (CMN_MODTIME | CMN_ACCTIME))) {
		/* Now is for anyone who can write, another time only for the owner */
		bool now = (options & FSOPT_UTIMES_NULL) &&
			   (which & CMN_MODTIME) && (which & CMN_ACCTIME);

		ret = vfs_utimes(path, now ? NULL : set.times);
	}
	return ret;
}

static s64 with_path(struct darwin_call *call, int dfd, unsigned int lookup,
		     s64 (*set)(struct darwin_call *call, const struct path *path, int dfd,
				bool by_name))
{
	const char __user *name = (const char __user *)(unsigned long)call->args[0];
	struct path path;
	s64 ret = user_path_at(dfd, name, lookup, &path);

	if (ret)
		return ret;
	ret = set(call, &path, dfd, true);
	path_put(&path);
	return ret;
}

static s64 with_fd(struct darwin_call *call,
		   s64 (*set)(struct darwin_call *call, const struct path *path, int dfd,
			      bool by_name))
{
	CLASS(fd, f)(call->args[0]);

	if (fd_empty(f))
		return -EBADF;
	if (fd_file(f)->f_path.mnt->mnt_sb->s_flags & SB_NOUSER)
		return -EINVAL;
	return set(call, &fd_file(f)->f_path, -1, false);
}

/* The same arguments as for getattrlist() */
s64 darwin_setattrlist_at(struct darwin_call *call, int dfd)
{
	return with_path(call, dfd, call->args[4] & FSOPT_NOFOLLOW ? 0 : LOOKUP_FOLLOW,
			 do_setattrlist);
}

s64 darwin_setattrlist(struct darwin_call *call)
{
	return darwin_setattrlist_at(call, AT_FDCWD);
}

s64 darwin_fsetattrlist(struct darwin_call *call)
{
	return with_fd(call, do_setattrlist);
}

static s64 do_chflags(struct darwin_call *call, const struct path *path, int dfd, bool by_name)
{
	return set_flags(path, call->args[1]);
}

/* chflags(const char *path, int flags) */
s64 darwin_chflags(struct darwin_call *call)
{
	return with_path(call, AT_FDCWD, LOOKUP_FOLLOW, do_chflags);
}

s64 darwin_fchflags(struct darwin_call *call)
{
	return with_fd(call, do_chflags);
}

/*
 * getattrlist()
 */

/*
 * getattrlist(const char *path, struct attrlist *list, void *buf, size_t size,
 *	       u_long options)
 */
s64 darwin_getattrlist(struct darwin_call *call)
{
	return darwin_getattrlist_at(call, AT_FDCWD);
}

s64 darwin_getattrlist_at(struct darwin_call *call, int dfd)
{
	const char __user *name = (const char __user *)(unsigned long)call->args[0];
	struct path path;
	int ret;

	ret = user_path_at(dfd, name,
			   call->args[4] & FSOPT_NOFOLLOW ? 0 : LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	ret = do_getattrlist(call, &path);
	path_put(&path);
	return ret;
}

/* The same, with a file descriptor */
s64 darwin_fgetattrlist(struct darwin_call *call)
{
	CLASS(fd_raw, f)(call->args[0]);

	if (fd_empty(f))
		return -EBADF;
	/* A pipe or a socket has no place in a file system */
	if (fd_file(f)->f_path.mnt->mnt_sb->s_flags & SB_NOUSER)
		return -EINVAL;
	return do_getattrlist(call, &fd_file(f)->f_path);
}

#ifdef CONFIG_DARWIN_MACOS11

/*
 * getattrlistbulk(): the attributes of all that is in a directory
 *
 * Nothing can be looked up while the directory is read. So its names are first
 * collected, up to the size of a buffer, and what the program has no room for is
 * read again by the next call.
 */
#define NAMES_SIZE	SZ_8K

struct listed_name {
	loff_t	offset;			/* in the directory */
	u16	len;
	char	name[];
};

struct names {
	struct dir_context	ctx;
	void			*buf;
	unsigned int		used;
	bool			any;	/* this is not the end of the directory */
};

static bool collect_name(struct dir_context *ctx, const char *name, int len, loff_t offset,
			 u64 ino, unsigned int type)
{
	struct names *names = container_of(ctx, struct names, ctx);
	unsigned int size = ALIGN(sizeof(struct listed_name) + len + 1, 8);
	struct listed_name *new = names->buf + names->used;

	names->any = true;
	if (name_is_dot_dotdot(name, len))
		return true;
	if (size > NAMES_SIZE - names->used)
		return false;
	new->offset = offset;
	new->len = len;
	memcpy(new->name, name, len);
	new->name[len] = '\0';
	names->used += size;
	return true;
}

struct bulk {
	struct darwin_attrlist list;
	u32 options;
	struct attr_source src;
	char path[PATH_MAX];
	void __user *next;		/* where the next one goes */
	u64 room;
	int count;
};

/* Returns 1 if there is no more room */
static int put_entry(struct bulk *bulk, const struct file *dir, const struct listed_name *listed)
{
	struct attr_source *src = &bulk->src;
	struct attr_layout layout;
	struct dentry *dentry;
	u32 size;
	u8 *buf;
	int ret = 0;

	/* What is mounted there is not looked at */
	dentry = lookup_one_positive_unlocked(file_mnt_idmap(dir),
					      &QSTR_LEN(listed->name, listed->len),
					      dir->f_path.dentry);
	if (IS_ERR(dentry))
		return fatal_signal_pending(current) ? -EINTR : 0;
	memset(src, 0, sizeof(*src));
	src->path = (struct path){ .mnt = dir->f_path.mnt, .dentry = dentry };
	src->name = listed->name;
	buf = make_attrs(src, &bulk->list, bulk->options, &layout, bulk->path);
	if (IS_ERR(buf)) {
		/* The others can be fine: this one only has its name and the error */
		src->error = PTR_ERR(buf);
		buf = make_attrs(src, &bulk->list, bulk->options, &layout, bulk->path);
	}
	dput(dentry);
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	/* Each one is aligned, if there is room for that */
	size = ALIGN(layout.total, 8);
	if (size > bulk->room)
		size = layout.total;
	if (size > bulk->room) {
		ret = 1;
	} else {
		*(u32 *)buf = size;
		if (copy_to_user(bulk->next, buf, layout.total) ||
		    clear_user(bulk->next + layout.total, size - layout.total))
			ret = -EFAULT;
	}
	kfree(buf);
	if (ret)
		return ret;
	bulk->next += size;
	bulk->room -= size;
	bulk->count++;
	return 0;
}

/*
 * getattrlistbulk(int dirfd, struct attrlist *list, void *buf, size_t size,
 *		   uint64_t options)
 *
 * Returns how many there are in the buffer, and 0 at the end of the directory.
 */
s64 darwin_getattrlistbulk(struct darwin_call *call)
{
	struct names names = { .ctx.actor = collect_name };
	struct bulk *bulk __free(kfree) = NULL;
	void *buf __free(kfree) = NULL;
	struct file *dir;
	int ret;

	CLASS(fd_pos, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	dir = fd_file(f);
	if (!(dir->f_mode & FMODE_READ))
		return -EBADF;
	/* No file system has snapshots in the way of APFS */
	if (call->args[4] & FSOPT_LIST_SNAPSHOT)
		return -EINVAL;
	if (!S_ISDIR(file_inode(dir)->i_mode))
		return -ENOTDIR;

	bulk = kzalloc_obj(*bulk);
	buf = kmalloc(NAMES_SIZE, GFP_KERNEL);
	if (!bulk || !buf)
		return -ENOMEM;
	bulk->options = call->args[4] | FSOPT_ATTR_CMN_EXTENDED;
	bulk->next = (void __user *)(unsigned long)call->args[2];
	bulk->room = call->args[3];
	ret = get_list(&bulk->list, call->args[1], bulk->options);
	if (ret)
		return ret;
	if (bulk->list.attrs[VOL] || !(bulk->list.attrs[CMN] & CMN_NAME) ||
	    !(bulk->list.attrs[CMN] & CMN_RETURNED_ATTRS))
		return -EINVAL;
	ret = path_permission(&dir->f_path, MAY_EXEC);
	if (ret)
		return ret;

	names.buf = buf;
	do {
		const struct listed_name *listed = buf;

		names.used = 0;
		names.any = false;
		ret = iterate_dir(dir, &names.ctx);
		while (!ret && (void *)listed < buf + names.used) {
			ret = put_entry(bulk, dir, listed);
			/* Read this one again. File systems can have more than a position. */
			if (ret)
				vfs_llseek(dir, listed->offset, SEEK_SET);
			listed = (void *)listed +
				 ALIGN(sizeof(*listed) + listed->len + 1, 8);
		}
	} while (!ret && names.any);

	if (bulk->count)
		return bulk->count;
	return ret > 0 ? -ERANGE : ret;
}

#endif
