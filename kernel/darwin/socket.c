// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin sockets.
 *
 * Addresses start with one byte for their length and one for the family, where
 * Linux only has a family. What follows is the same for the families that both
 * have. Ancillary data has the same layout for i386 and x86_64 programs, which
 * is also the one of compat Linux programs.
 *
 * Differences with XNU:
 *  - An AF_UNIX address is always returned with its full size, filled with zeros.
 *  - The credentials of a peer only have its main group.
 *  - The options about routing sockets, traffic classes and firewalls are missing.
 */
#include <linux/array_size.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/net.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/sockios.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/un.h>
#include <net/compat.h>
#include <net/sock.h>

#include <asm/darwin.h>
#include <asm/ioctls.h>

#include "internal.h"

#define DARWIN_AF_INET6		30

#define DARWIN_SOL_SOCKET	0xffff
#define DARWIN_SOL_LOCAL	0	/* the same as IPPROTO_IP */

#define DARWIN_SO_LINGER	0x0080	/* in hundredths of a second */
#define DARWIN_SO_TIMESTAMP	0x0400
#define DARWIN_SO_SNDBUF	0x1001
#define DARWIN_SO_RCVBUF	0x1002
#define DARWIN_SO_SNDLOWAT	0x1003
#define DARWIN_SO_SNDTIMEO	0x1005
#define DARWIN_SO_RCVTIMEO	0x1006
#define DARWIN_SO_ERROR		0x1007
#define DARWIN_SO_NREAD		0x1020
#define DARWIN_SO_NOSIGPIPE	0x1022
#define DARWIN_SO_NWRITE	0x1024
#define DARWIN_SO_LINGER_SEC	0x1080
#define DARWIN_LOCAL_PEERCRED	1

#define DARWIN_SCM_RIGHTS	1
#define DARWIN_SCM_TIMESTAMP	2

#define DARWIN_IP_RECVDSTADDR	7
#define DARWIN_IP_RECVTTL	24
#define DARWIN_IP_BOUND_IF	25
#define DARWIN_IPV6_BOUND_IF	125

#define DARWIN_SUN_PATH		104
#define DARWIN_SUN_LEN		(2 + DARWIN_SUN_PATH)
#define DARWIN_SUN_NONAME_LEN	16	/* of a socket without a name */

struct darwin_msghdr32 {
	u32	msg_name;
	u32	msg_namelen;
	u32	msg_iov;
	s32	msg_iovlen;
	u32	msg_control;
	u32	msg_controllen;
	s32	msg_flags;
};

struct darwin_msghdr64 {
	u64	msg_name;
	u32	msg_namelen;
	u64	msg_iov;
	s32	msg_iovlen;
	u64	msg_control;
	u32	msg_controllen;
	s32	msg_flags;
};
static_assert(sizeof(struct darwin_msghdr32) == 28);

struct darwin_cmsghdr {
	u32	cmsg_len;
	s32	cmsg_level;
	s32	cmsg_type;
};

struct darwin_xucred {
	u32	cr_version;
	u32	cr_uid;
	s16	cr_ngroups;
	u32	cr_groups[16];
};
static_assert(sizeof(struct darwin_xucred) == 76);

static void __user *user_ptr(u64 arg)
{
	return (void __user *)(unsigned long)arg;
}

static struct socket *get_socket(struct fd f)
{
	if (fd_empty(f))
		return ERR_PTR(-EBADF);
	return sock_from_file(fd_file(f)) ?: ERR_PTR(-ENOTSOCK);
}

/*
 * Flags of messages
 */

static const struct {
	u32 darwin;
	u32 native;
} msg_flags[] = {
	{ 0x001, MSG_OOB },
	{ 0x002, MSG_PEEK },
	{ 0x004, MSG_DONTROUTE },
	{ 0x008, MSG_EOR },
	{ 0x010, MSG_TRUNC },
	{ 0x020, MSG_CTRUNC },
	{ 0x040, MSG_WAITALL },
	{ 0x080, MSG_DONTWAIT },
	{ 0x200, MSG_WAITALL },		/* MSG_WAITSTREAM */
	{ 0x80000, MSG_NOSIGNAL },	/* since macOS 13 */
};

/* MSG_TRUNC and MSG_CTRUNC are only for results. On Linux the first asks for more. */
#define DARWIN_MSG_INPUT	(DARWIN_MACOS11 ? 0x802cf : 0x2cf)

static int msg_flags_to_linux(u32 flags, struct file *file)
{
	int ret = 0;

	if (flags & ~(DARWIN_MSG_INPUT | 0x30))
		return -EOPNOTSUPP;
	flags &= DARWIN_MSG_INPUT;
	for (int i = 0; i < ARRAY_SIZE(msg_flags); i++)
		if (flags & msg_flags[i].darwin)
			ret |= msg_flags[i].native;
	if (file->f_flags & O_NONBLOCK)
		ret |= MSG_DONTWAIT;
	return ret;
}

static u32 msg_flags_to_darwin(u32 flags)
{
	u32 ret = 0;

	for (int i = 0; i < ARRAY_SIZE(msg_flags); i++)
		if ((flags & msg_flags[i].native) && msg_flags[i].darwin < 0x200)
			ret |= msg_flags[i].darwin;
	return ret;
}

/*
 * Addresses
 */

static int family_to_linux(int family)
{
	switch (family) {
	case AF_UNSPEC:
	case AF_UNIX:
	case AF_INET:
		return family;
	case DARWIN_AF_INET6:
		return AF_INET6;
	default:
		return -EAFNOSUPPORT;
	}
}

/*
 * Returns the length for Linux. With @unspec, no family is not the one of the
 * socket, but a request to disconnect.
 */
static int get_address(struct socket *sock, struct sockaddr_storage *addr, u64 uaddr,
		       u32 len, bool unspec)
{
	u8 *bytes = (u8 *)addr;
	int family;

	if (!uaddr || len < 2)
		return -EINVAL;
	if (len > sizeof(*addr))
		return -ENAMETOOLONG;
	memset(addr, 0, sizeof(*addr));
	if (copy_from_user(addr, user_ptr(uaddr), len))
		return -EFAULT;

	/* The length inside of the address is ignored, as in XNU */
	family = family_to_linux(bytes[1]);
	if (family < 0)
		return family;
	if (family == AF_UNSPEC && !unspec && sock->sk->sk_family == AF_INET &&
	    len == sizeof(struct sockaddr_in))
		family = AF_INET;
	addr->ss_family = family;

	if (family == AF_UNIX) {
		/* Linux would give a name to the socket, or use an abstract one */
		if (len == 2)
			return -EINVAL;
		if (!bytes[2])
			return -ENOENT;
		if (len > sizeof(struct sockaddr_un))
			return -ENAMETOOLONG;
	}
	return len;
}

/* Returns the full length of the address, for the caller to store */
static int put_address(struct sockaddr_storage *addr, int len, u64 uaddr, u32 max)
{
	u8 *bytes = (u8 *)addr;
	int family = addr->ss_family;

	if (len <= 0)
		return 0;
	memset(bytes + len, 0, sizeof(*addr) - len);
	if (family == AF_UNIX) {
		if (len <= 2 || !bytes[2]) {
			len = DARWIN_SUN_NONAME_LEN;
			memset(bytes, 0, len);
		} else {
			len = DARWIN_SUN_LEN;
		}
	} else if (family == AF_INET6) {
		family = DARWIN_AF_INET6;
	}
	bytes[0] = len;
	bytes[1] = family;
	if (copy_to_user(user_ptr(uaddr), addr, min_t(u32, len, max)))
		return -EFAULT;
	return len;
}

/* The same with a length that is replaced */
static int put_address_len(struct sockaddr_storage *addr, int len, u64 uaddr, u64 ulen)
{
	u32 __user *plen = user_ptr(ulen);
	u32 max;

	if (get_user(max, plen))
		return -EFAULT;
	if ((s32)max < 0)
		return -EINVAL;
	len = put_address(addr, len, uaddr, max);
	if (len < 0)
		return len;
	return put_user(len, plen) ? -EFAULT : 0;
}

/*
 * Calls about a whole socket
 */

/* The higher bits are flags on Linux */
static bool type_valid(int type)
{
	return type >= SOCK_STREAM && type <= SOCK_SEQPACKET;
}

s64 darwin_socket(struct darwin_call *call)
{
	int family = family_to_linux(call->args[0]);

	if (family <= 0)
		return -EAFNOSUPPORT;
	if (!type_valid(call->args[1]))
		return -EPROTOTYPE;
	return __sys_socket(family, call->args[1], call->args[2]);
}

s64 darwin_socketpair(struct darwin_call *call)
{
	int family = family_to_linux(call->args[0]);

	if (family <= 0)
		return -EAFNOSUPPORT;
	if (!type_valid(call->args[1]))
		return -EPROTOTYPE;
	return __sys_socketpair(family, call->args[1], call->args[2],
				user_ptr(call->args[3]));
}

s64 darwin_bind(struct darwin_call *call)
{
	struct sockaddr_storage addr;
	struct socket *sock;
	int len;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	len = get_address(sock, &addr, call->args[1], call->args[2], false);
	if (len < 0)
		return len;
	return __sys_bind_socket(sock, &addr, len);
}

s64 darwin_connect(struct darwin_call *call)
{
	struct sockaddr_storage addr;
	struct socket *sock;
	int len;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	len = get_address(sock, &addr, call->args[1], call->args[2],
			  sock->type == SOCK_DGRAM);
	if (len < 0)
		return len;
	return __sys_connect_file(fd_file(f), &addr, len, 0);
}

s64 darwin_accept(struct darwin_call *call)
{
	struct proto_accept_arg arg = {};
	struct sockaddr_storage addr;
	struct socket *sock, *new;
	struct file *file;
	int fd, ret;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	fd = get_unused_fd_flags(0);
	if (fd < 0)
		return fd;

	/* The new descriptor does not block if the other one does not */
	file = do_accept(fd_file(f), &arg, NULL, NULL, fd_file(f)->f_flags & O_NONBLOCK);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto out;
	}
	new = sock_from_file(file);
	if (test_bit(SOCK_NOSIGPIPE, &sock->flags))
		set_bit(SOCK_NOSIGPIPE, &new->flags);

	if (call->args[1]) {
		ret = READ_ONCE(new->ops)->getname(new, (struct sockaddr *)&addr, 2);
		if (ret < 0)
			ret = -ECONNABORTED;
		else
			ret = put_address_len(&addr, ret, call->args[1], call->args[2]);
		if (ret) {
			fput(file);
			goto out;
		}
	}
	fd_install(fd, file);
	return fd;
out:
	put_unused_fd(fd);
	return ret;
}

static s64 get_name(struct darwin_call *call, bool peer)
{
	struct sockaddr_storage addr;
	struct socket *sock;
	int ret;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	ret = peer ? kernel_getpeername(sock, (struct sockaddr *)&addr) :
		     kernel_getsockname(sock, (struct sockaddr *)&addr);
	if (ret < 0)
		return ret;
	return put_address_len(&addr, ret, call->args[1], call->args[2]);
}

s64 darwin_getsockname(struct darwin_call *call)
{
	return get_name(call, false);
}

s64 darwin_getpeername(struct darwin_call *call)
{
	return get_name(call, true);
}

/*
 * Ancillary data
 */

#define DARWIN_CMSG_ALIGN(len)	ALIGN(len, 4)
#define DARWIN_CMSG_MAX		4096

/* Same contents on both sides */
static const struct {
	u16 darwin_level;
	u16 darwin_type;
	u16 level;
	u16 type;
} cmsgs[] = {
	{ DARWIN_SOL_SOCKET, DARWIN_SCM_RIGHTS, SOL_SOCKET, SCM_RIGHTS },
	{ IPPROTO_IP, 26, SOL_IP, IP_PKTINFO },
	{ IPPROTO_IPV6, 46, SOL_IPV6, IPV6_PKTINFO },
	{ IPPROTO_IPV6, 47, SOL_IPV6, IPV6_HOPLIMIT },
	{ IPPROTO_IPV6, 36, SOL_IPV6, IPV6_TCLASS },
	{ IPPROTO_IPV6, 19, SOL_IPV6, IPV6_2292PKTINFO },
	{ IPPROTO_IPV6, 20, SOL_IPV6, IPV6_2292HOPLIMIT },
};

/* For sendmsg(). On success, msg->msg_control has to be freed. */
static int get_control(struct msghdr *msg, u64 uaddr, u32 len)
{
	void *in, *out = NULL;
	size_t used = 0;
	int ret = 0;

	if (!uaddr || !len)
		return 0;
	if (len < sizeof(struct darwin_cmsghdr))
		return -EINVAL;
	if (len > DARWIN_CMSG_MAX)
		return -ENOBUFS;
	in = memdup_user(user_ptr(uaddr), len);
	if (IS_ERR(in))
		return PTR_ERR(in);
	/* Each header grows by 4 bytes, and is aligned on 8 */
	out = kzalloc(2 * len + CMSG_SPACE(0), GFP_KERNEL_ACCOUNT);
	if (!out) {
		ret = -ENOMEM;
		goto out;
	}

	for (u32 pos = 0; pos + sizeof(struct darwin_cmsghdr) <= len;) {
		const struct darwin_cmsghdr *from = in + pos;
		struct cmsghdr *to = out + used;
		size_t size;
		int i;

		if (from->cmsg_len < sizeof(*from) || from->cmsg_len > len - pos) {
			ret = -EINVAL;
			goto out;
		}
		for (i = 0; i < ARRAY_SIZE(cmsgs); i++)
			if (from->cmsg_level == cmsgs[i].darwin_level &&
			    from->cmsg_type == cmsgs[i].darwin_type)
				break;
		if (i == ARRAY_SIZE(cmsgs)) {
			ret = -EINVAL;
			goto out;
		}
		size = from->cmsg_len - sizeof(*from);
		to->cmsg_len = CMSG_LEN(size);
		to->cmsg_level = cmsgs[i].level;
		to->cmsg_type = cmsgs[i].type;
		memcpy(CMSG_DATA(to), from + 1, size);
		used += CMSG_SPACE(size);
		pos += DARWIN_CMSG_ALIGN(from->cmsg_len);
	}
	msg->msg_control = out;
	msg->msg_controllen = used;
	out = NULL;
out:
	kfree(out);
	kfree(in);
	return ret;
}

/* Where recvmsg() puts ancillary data */
struct control {
	u64	uaddr;
	u32	room;
	u32	used;
	bool	truncated;
};

static int put_one_control(struct control *control, int level, int type,
			   const void *data, u32 len)
{
	struct darwin_cmsghdr header = {
		.cmsg_len = sizeof(header) + len,
		.cmsg_level = level,
		.cmsg_type = type,
	};
	void __user *to = user_ptr(control->uaddr + control->used);
	u32 room = control->room - control->used;

	if (room < sizeof(header)) {
		control->truncated = true;
		return 0;
	}
	if (room < header.cmsg_len) {
		control->truncated = true;
		header.cmsg_len = room;
		len = room - sizeof(header);
	}
	if (copy_to_user(to, &header, sizeof(header)) ||
	    copy_to_user(to + sizeof(header), data, len))
		return -EFAULT;
	control->used += min(DARWIN_CMSG_ALIGN(header.cmsg_len), room);
	return 0;
}

static int put_control(struct control *control, bool abi32, int level, int type,
		       const void *data, u32 len)
{
	if (level == SOL_SOCKET && type == SO_TIMESTAMP_NEW) {
		const struct __kernel_sock_timeval *tv = data;
		struct darwin_timeval32 tv32;

		if (len < sizeof(*tv))
			return 0;
		if (!abi32)	/* struct darwin_timeval64 */
			return put_one_control(control, DARWIN_SOL_SOCKET,
					       DARWIN_SCM_TIMESTAMP, tv, sizeof(*tv));
		tv32.tv_sec = tv->tv_sec;
		tv32.tv_usec = tv->tv_usec;
		return put_one_control(control, DARWIN_SOL_SOCKET, DARWIN_SCM_TIMESTAMP,
				       &tv32, sizeof(tv32));
	}
	if (level == SOL_IP && type == IP_TTL && len >= 1)
		return put_one_control(control, IPPROTO_IP, DARWIN_IP_RECVTTL, data, 1);
	if (level == SOL_IP && type == IP_ORIGDSTADDR && len >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *sin = data;

		return put_one_control(control, IPPROTO_IP, DARWIN_IP_RECVDSTADDR,
				       &sin->sin_addr, sizeof(sin->sin_addr));
	}
	for (int i = 0; i < ARRAY_SIZE(cmsgs); i++)
		if (level == cmsgs[i].level && type == cmsgs[i].type)
			return put_one_control(control, cmsgs[i].darwin_level,
					       cmsgs[i].darwin_type, data, len);
	return 0;
}

/* AF_UNIX: Linux has already used the buffer of the program, as for a 32-bit one */
static int convert_user_control(struct control *control, bool abi32, u32 used)
{
	void *in;
	int ret = 0;

	if (!used)
		return 0;
	in = memdup_user(user_ptr(control->uaddr), used);
	if (IS_ERR(in))
		return PTR_ERR(in);
	for (u32 pos = 0; !ret && pos + sizeof(struct darwin_cmsghdr) <= used;) {
		const struct darwin_cmsghdr *from = in + pos;

		if (from->cmsg_len < sizeof(*from) || from->cmsg_len > used - pos)
			break;
		ret = put_control(control, abi32, from->cmsg_level, from->cmsg_type,
				  from + 1, from->cmsg_len - sizeof(*from));
		pos += DARWIN_CMSG_ALIGN(from->cmsg_len);
	}
	kfree(in);
	return ret;
}

static int convert_kernel_control(struct control *control, bool abi32, void *in, size_t used)
{
	int ret = 0;

	for (size_t pos = 0; !ret && pos + sizeof(struct cmsghdr) <= used;) {
		const struct cmsghdr *from = in + pos;

		if (from->cmsg_len < sizeof(*from) || from->cmsg_len > used - pos)
			break;
		ret = put_control(control, abi32, from->cmsg_level, from->cmsg_type,
				  CMSG_DATA(from), from->cmsg_len - sizeof(*from));
		pos += CMSG_ALIGN(from->cmsg_len);
	}
	return ret;
}

/*
 * Linux only gives descriptors to memory of the process. Its own headers are
 * larger than those that the program has room for, so take other memory for a
 * while. There is room for no more descriptors than the program can get.
 */
#define SCRATCH_SIZE	(DARWIN_CMSG_MAX + sizeof(struct cmsghdr))

static int get_scratch(const struct control *control, unsigned long *scratch, size_t *size)
{
	if (control->room <= sizeof(struct darwin_cmsghdr))
		return 0;
	*scratch = vm_mmap(NULL, 0, SCRATCH_SIZE, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(*scratch))
		return -ENOMEM;
	*size = min_t(u32, control->room, DARWIN_CMSG_MAX) + sizeof(struct cmsghdr) -
		sizeof(struct darwin_cmsghdr);
	return 0;
}

static int put_scratch(struct control *control, bool abi32, unsigned long scratch, size_t used)
{
	void *in __free(kfree) = NULL;

	if (used)
		in = memdup_user(user_ptr(scratch), used);
	vm_munmap(scratch, SCRATCH_SIZE);
	if (IS_ERR(in))
		return PTR_ERR(no_free_ptr(in));
	return convert_kernel_control(control, abi32, in, used);
}

/*
 * Messages
 */

static s64 do_send(struct file *file, struct socket *sock, struct msghdr *msg,
		   u64 name, u32 namelen, u32 darwin_flags)
{
	struct sockaddr_storage addr;
	int flags = msg_flags_to_linux(darwin_flags, file);

	if (flags < 0)
		return flags;
	msg->msg_flags = flags;
	if (name) {
		int len = get_address(sock, &addr, name, namelen, false);

		if (len < 0)
			return len;
		msg->msg_name = &addr;
		msg->msg_namelen = len;
	}
	return sock_sendmsg(sock, msg);
}

s64 darwin_sendto(struct darwin_call *call)
{
	struct msghdr msg = {};
	struct socket *sock;
	int ret;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	ret = import_ubuf(ITER_SOURCE, user_ptr(call->args[1]), call->args[2], &msg.msg_iter);
	if (ret)
		return ret;
	return do_send(fd_file(f), sock, &msg, call->args[4], call->args[5], call->args[3]);
}

s64 darwin_recvfrom(struct darwin_call *call)
{
	struct sockaddr_storage addr;
	struct msghdr msg = {};
	struct socket *sock;
	int flags, ret, len;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	flags = msg_flags_to_linux(call->args[3], fd_file(f));
	if (flags < 0)
		return flags;
	ret = import_ubuf(ITER_DEST, user_ptr(call->args[1]), call->args[2], &msg.msg_iter);
	if (ret)
		return ret;
	if (call->args[4])
		msg.msg_name = &addr;
	ret = sock_recvmsg(sock, &msg, flags);
	if (ret >= 0 && call->args[4] && call->args[5]) {
		len = put_address_len(&addr, msg.msg_namelen, call->args[4], call->args[5]);
		if (len)
			return len;
	}
	return ret;
}

static int get_msghdr(struct darwin_msghdr64 *msg, struct darwin_call *call)
{
	struct darwin_msghdr32 msg32;

	if (!call->abi32)
		return copy_from_user(msg, user_ptr(call->args[1]), sizeof(*msg)) ? -EFAULT : 0;
	if (copy_from_user(&msg32, user_ptr(call->args[1]), sizeof(msg32)))
		return -EFAULT;
	*msg = (struct darwin_msghdr64) {
		.msg_name = msg32.msg_name,
		.msg_namelen = msg32.msg_namelen,
		.msg_iov = msg32.msg_iov,
		.msg_iovlen = msg32.msg_iovlen,
		.msg_control = msg32.msg_control,
		.msg_controllen = msg32.msg_controllen,
		.msg_flags = msg32.msg_flags,
	};
	return 0;
}

/* The three fields that recvmsg() changes */
static int put_msghdr(const struct darwin_msghdr64 *msg, struct darwin_call *call)
{
	struct darwin_msghdr32 __user *umsg32 = user_ptr(call->args[1]);
	struct darwin_msghdr64 __user *umsg64 = user_ptr(call->args[1]);

	if (call->abi32)
		return put_user(msg->msg_namelen, &umsg32->msg_namelen) ||
		       put_user(msg->msg_controllen, &umsg32->msg_controllen) ||
		       put_user(msg->msg_flags, &umsg32->msg_flags) ? -EFAULT : 0;
	return put_user(msg->msg_namelen, &umsg64->msg_namelen) ||
	       put_user(msg->msg_controllen, &umsg64->msg_controllen) ||
	       put_user(msg->msg_flags, &umsg64->msg_flags) ? -EFAULT : 0;
}

static int get_iovec(int direction, const struct darwin_msghdr64 *msg, bool abi32,
		     struct iovec **iov, struct iov_iter *iter)
{
	int ret;

	if ((u32)msg->msg_iovlen > UIO_MAXIOV)
		return -EMSGSIZE;
	ret = __import_iovec(direction, user_ptr(msg->msg_iov), msg->msg_iovlen,
			     UIO_FASTIOV, iov, iter,
			     IS_ENABLED(CONFIG_64BIT) && abi32);
	return min(ret, 0);
}

s64 darwin_sendmsg(struct darwin_call *call)
{
	struct iovec fast[UIO_FASTIOV], *iov = fast;
	struct darwin_msghdr64 dmsg;
	struct msghdr msg = {};
	struct socket *sock;
	s64 ret;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	ret = get_msghdr(&dmsg, call);
	if (ret)
		return ret;
	ret = get_iovec(ITER_SOURCE, &dmsg, call->abi32, &iov, &msg.msg_iter);
	if (ret)
		return ret;
	ret = get_control(&msg, dmsg.msg_control, dmsg.msg_controllen);
	if (!ret) {
		void *buf = msg.msg_control;

		ret = do_send(fd_file(f), sock, &msg, dmsg.msg_name, dmsg.msg_namelen,
			      call->args[2]);
		kfree(buf);
	}
	kfree(iov);
	return ret;
}

s64 darwin_recvmsg(struct darwin_call *call)
{
	struct iovec fast[UIO_FASTIOV], *iov = fast;
	void *buf __free(kfree) = NULL;
	struct darwin_msghdr64 dmsg;
	struct sockaddr_storage addr;
	struct control control = {};
	unsigned long scratch = 0;
	struct msghdr msg = {};
	struct socket *sock;
	size_t size = 0;
	int flags, err;
	bool is_unix;
	s64 ret;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	ret = get_msghdr(&dmsg, call);
	if (ret)
		return ret;
	flags = msg_flags_to_linux(call->args[2], fd_file(f));
	if (flags < 0)
		return flags;

	is_unix = sock->sk->sk_family == AF_UNIX;
	if (dmsg.msg_control && dmsg.msg_controllen) {
		if ((s32)dmsg.msg_controllen < 0)
			return -EINVAL;
		control.uaddr = dmsg.msg_control;
		control.room = dmsg.msg_controllen;
		if (!is_unix) {
			/* What one message can have */
			size = 1024;
			buf = kzalloc(size, GFP_KERNEL_ACCOUNT);
			if (!buf)
				return -ENOMEM;
			msg.msg_control = buf;
		} else if (!IS_ENABLED(CONFIG_COMPAT) && IS_ENABLED(CONFIG_64BIT)) {
			ret = get_scratch(&control, &scratch, &size);
			if (ret)
				return ret;
			msg.msg_control_user = user_ptr(scratch);
			msg.msg_control_is_user = true;
		} else {
			/* A 32-bit program of Linux has the same headers */
			size = control.room;
			msg.msg_control_user = user_ptr(control.uaddr);
			msg.msg_control_is_user = true;
			msg.msg_flags = MSG_CMSG_COMPAT;
		}
		msg.msg_controllen = size;
	}

	if (dmsg.msg_name)
		msg.msg_name = &addr;
	ret = get_iovec(ITER_DEST, &dmsg, call->abi32, &iov, &msg.msg_iter);
	if (!ret) {
		ret = sock_recvmsg(sock, &msg, flags | msg.msg_flags);
		kfree(iov);
	}
	if (ret < 0) {
		if (scratch)
			vm_munmap(scratch, SCRATCH_SIZE);
		return ret;
	}

	size -= msg.msg_controllen;
	if (scratch)
		err = put_scratch(&control, call->abi32, scratch, size);
	else if (is_unix)
		err = convert_user_control(&control, call->abi32, size);
	else
		err = convert_kernel_control(&control, call->abi32, buf, size);
	if (err)
		return err;
	dmsg.msg_controllen = control.used;
	dmsg.msg_flags = msg_flags_to_darwin(msg.msg_flags |
					     (control.truncated ? MSG_CTRUNC : 0));
	if (dmsg.msg_name) {
		err = put_address(&addr, msg.msg_namelen, dmsg.msg_name, dmsg.msg_namelen);
		if (err < 0)
			return err;
		dmsg.msg_namelen = err;
	}
	err = put_msghdr(&dmsg, call);
	return err ?: ret;
}

/*
 * Files
 */

/* i386 has the same fields, with smaller pointers */
struct darwin_sf_hdtr {
	u64	headers;
	s32	hdr_cnt;
	u64	trailers;
	s32	trl_cnt;
};

static int get_hdtr(struct darwin_sf_hdtr *hdtr, u64 uaddr, bool abi32)
{
	u32 fields[4];

	if (!uaddr)
		return 0;
	if (!abi32)
		return copy_from_user(hdtr, user_ptr(uaddr), sizeof(*hdtr)) ? -EFAULT : 0;
	if (copy_from_user(fields, user_ptr(uaddr), sizeof(fields)))
		return -EFAULT;
	hdtr->headers = fields[0];
	hdtr->hdr_cnt = fields[1];
	hdtr->trailers = fields[2];
	hdtr->trl_cnt = fields[3];
	return 0;
}

static s64 send_iovec(struct darwin_call *call, int fd, u64 iov, int count)
{
	const u64 args[6] = { fd, iov, count };

	if (!iov)
		return 0;
	return darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(writev) :
							       DARWIN_NR64(writev), args);
}

/* Everything that is asked for, or the rest of the file for 0. Adds to @sent. */
static s64 send_file(struct darwin_call *call, int out, int in, u64 pos, u64 count, u64 *sent)
{
	s64 __user *scratch = user_ptr(call->args[3]);
	unsigned int nr = call->abi32 ? DARWIN_NR32(sendfile64) : DARWIN_NR64(sendfile);

	/* The headers count too */
	while (!count || *sent < count) {
		u64 chunk = count ? min(count - *sent, SZ_1G) : SZ_1G;
		const u64 args[6] = { out, in, call->args[3], chunk };
		s64 pos64 = pos, ret;

		/* The caller has a place for the length: Linux can read the offset there */
		if (copy_to_user(scratch, &pos64, sizeof(pos64)))
			return -EFAULT;
		ret = darwin_linux_syscall(call->abi32, nr, args);
		if (ret <= 0)
			return ret;
		pos += ret;
		*sent += ret;
	}
	return 0;
}

s64 darwin_sendfile(struct darwin_call *call)
{
	int in = call->args[0], out = call->args[1];
	void __user *ulen = user_ptr(call->args[3]);
	struct darwin_sf_hdtr hdtr = {};
	u64 len, sent = 0, result;
	struct socket *sock;
	s64 ret;

	CLASS(fd, from)(in);
	if (fd_empty(from) || !(fd_file(from)->f_mode & FMODE_READ))
		return -EBADF;
	if (!S_ISREG(file_inode(fd_file(from))->i_mode))
		return -EOPNOTSUPP;
	CLASS(fd, to)(out);
	sock = get_socket(to);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	if (sock->type != SOCK_STREAM || (s64)call->args[2] < 0 || !ulen || call->args[5])
		return -EINVAL;
	/* Local sockets only have the second state */
	if (sock->state == SS_UNCONNECTED && READ_ONCE(sock->sk->sk_state) != TCP_ESTABLISHED)
		return -ENOTCONN;
	if (copy_from_user(&len, ulen, sizeof(len)))
		return -EFAULT;
	if ((s64)len < 0)
		return -EINVAL;
	ret = get_hdtr(&hdtr, call->args[4], call->abi32);
	if (ret)
		return ret;

	ret = send_iovec(call, out, hdtr.headers, hdtr.hdr_cnt);
	if (ret >= 0) {
		sent = ret;
		ret = send_file(call, out, in, call->args[2], len, &sent);
	}
	if (!ret) {
		ret = send_iovec(call, out, hdtr.trailers, hdtr.trl_cnt);
		if (ret > 0) {
			sent += ret;
			ret = 0;
		}
	}

	/* The call can only start again if nothing has changed */
	result = sent;
	if (ret == -ERESTARTSYS || ret == -ERESTARTNOINTR || ret == -ERESTARTNOHAND) {
		if (sent)
			ret = -EINTR;
		else
			result = len;
	}
	return copy_to_user(ulen, &result, sizeof(result)) ? -EFAULT : ret;
}

/*
 * Options
 */

/* What an option of SOL_SOCKET needs */
enum {
	OPT_INT,
	OPT_FLAG,	/* reads as its own number when it is set */
	OPT_BUFFER,	/* Linux doubles the size */
	OPT_IGNORED,	/* a hint, without effect here */
};

static const struct {
	u16 darwin;
	u8 native;
	u8 kind;
} socket_options[] = {
	{ 0x0001, SO_DEBUG, OPT_FLAG },
	{ 0x0002, SO_ACCEPTCONN, OPT_FLAG },
	{ 0x0004, SO_REUSEADDR, OPT_FLAG },
	{ 0x0008, SO_KEEPALIVE, OPT_FLAG },
	{ 0x0010, SO_DONTROUTE, OPT_FLAG },
	{ 0x0020, SO_BROADCAST, OPT_FLAG },
	{ 0x0040, 0, OPT_IGNORED },			/* SO_USELOOPBACK */
	{ 0x0100, SO_OOBINLINE, OPT_FLAG },
	{ 0x0200, SO_REUSEPORT, OPT_FLAG },
	{ DARWIN_SO_TIMESTAMP, SO_TIMESTAMP_NEW, OPT_FLAG },
	{ DARWIN_SO_SNDBUF, SO_SNDBUF, OPT_BUFFER },
	{ DARWIN_SO_RCVBUF, SO_RCVBUF, OPT_BUFFER },
	{ DARWIN_SO_SNDLOWAT, 0, OPT_IGNORED },		/* fixed on Linux */
	{ 0x1004, SO_RCVLOWAT, OPT_INT },
	{ DARWIN_SO_ERROR, SO_ERROR, OPT_INT },
	{ 0x1008, SO_TYPE, OPT_INT },
	{ 0x1023, 0, OPT_IGNORED },			/* SO_NOADDRERR */
	{ 0x1082, 0, OPT_IGNORED },			/* SO_RANDOMPORT */
	{ 0x1086, 0, OPT_IGNORED },			/* SO_TRAFFIC_CLASS */
	{ 0x1100, 0, OPT_IGNORED },			/* SO_DEFUNCTOK */
};

/* The options of protocols that have the same argument on both sides */
static const struct {
	u8 level;
	u8 darwin;
	u8 native;
} protocol_options[] = {
	{ IPPROTO_TCP, 0x01, TCP_NODELAY },
	{ IPPROTO_TCP, 0x02, TCP_MAXSEG },
	{ IPPROTO_TCP, 0x04, TCP_CORK },		/* TCP_NOPUSH */
	{ IPPROTO_TCP, 0x10, TCP_KEEPIDLE },		/* TCP_KEEPALIVE */
	{ IPPROTO_IP, 1, IP_OPTIONS },
	{ IPPROTO_IP, 2, IP_HDRINCL },
	{ IPPROTO_IP, 3, IP_TOS },
	{ IPPROTO_IP, 4, IP_TTL },
	{ IPPROTO_IP, DARWIN_IP_RECVDSTADDR, IP_RECVORIGDSTADDR },
	{ IPPROTO_IP, 9, IP_MULTICAST_IF },
	{ IPPROTO_IP, 10, IP_MULTICAST_TTL },
	{ IPPROTO_IP, 11, IP_MULTICAST_LOOP },
	{ IPPROTO_IP, 12, IP_ADD_MEMBERSHIP },
	{ IPPROTO_IP, 13, IP_DROP_MEMBERSHIP },
	{ IPPROTO_IP, DARWIN_IP_RECVTTL, IP_RECVTTL },
	{ IPPROTO_IP, 26, IP_PKTINFO },
	{ IPPROTO_IPV6, 4, IPV6_UNICAST_HOPS },
	{ IPPROTO_IPV6, 9, IPV6_MULTICAST_IF },
	{ IPPROTO_IPV6, 10, IPV6_MULTICAST_HOPS },
	{ IPPROTO_IPV6, 11, IPV6_MULTICAST_LOOP },
	{ IPPROTO_IPV6, 12, IPV6_ADD_MEMBERSHIP },
	{ IPPROTO_IPV6, 13, IPV6_DROP_MEMBERSHIP },
	{ IPPROTO_IPV6, 19, IPV6_2292PKTINFO },
	{ IPPROTO_IPV6, 20, IPV6_2292HOPLIMIT },
	{ IPPROTO_IPV6, 26, IPV6_CHECKSUM },
	{ IPPROTO_IPV6, 27, IPV6_V6ONLY },
	{ IPPROTO_IPV6, 35, IPV6_RECVTCLASS },
	{ IPPROTO_IPV6, 36, IPV6_TCLASS },
	{ IPPROTO_IPV6, 37, IPV6_RECVHOPLIMIT },
	{ IPPROTO_IPV6, 46, IPV6_PKTINFO },
	{ IPPROTO_IPV6, 61, IPV6_RECVPKTINFO },
	{ IPPROTO_IPV6, 62, IPV6_DONTFRAG },
};

static int protocol_option(int level, int name)
{
	for (int i = 0; i < ARRAY_SIZE(protocol_options); i++)
		if (level == protocol_options[i].level && name == protocol_options[i].darwin)
			return protocol_options[i].native;
	return -ENOPROTOOPT;
}

static bool option_bound_if(int level, int name)
{
	return (level == IPPROTO_IP && name == DARWIN_IP_BOUND_IF) ||
	       (level == IPPROTO_IPV6 && name == DARWIN_IPV6_BOUND_IF);
}

static int set_socket_option(struct socket *sock, int name, void *val, int len)
{
	return do_sock_setsockopt(sock, false, SOL_SOCKET, name, KERNEL_SOCKPTR(val), len);
}

static int get_socket_option(struct socket *sock, int name, void *val, int len)
{
	return do_sock_getsockopt(sock, false, SOL_SOCKET, name, KERNEL_SOCKPTR(val),
				  KERNEL_SOCKPTR(&len));
}

static int set_timeout(struct socket *sock, int name, u64 uaddr, int len, bool abi32)
{
	struct __kernel_sock_timeval tv;
	struct darwin_timeval32 tv32;
	struct darwin_timeval64 tv64;

	if (abi32) {
		if (len < sizeof(tv32))
			return -EINVAL;
		if (copy_from_user(&tv32, user_ptr(uaddr), sizeof(tv32)))
			return -EFAULT;
		tv.tv_sec = tv32.tv_sec;
		tv.tv_usec = tv32.tv_usec;
	} else {
		if (len < sizeof(tv64))
			return -EINVAL;
		if (copy_from_user(&tv64, user_ptr(uaddr), sizeof(tv64)))
			return -EFAULT;
		tv.tv_sec = tv64.tv_sec;
		tv.tv_usec = tv64.tv_usec;
	}
	return set_socket_option(sock, name, &tv, sizeof(tv));
}

static int set_linger(struct socket *sock, int name, u64 uaddr, int len)
{
	struct linger linger;

	if (len < sizeof(linger))
		return -EINVAL;
	if (copy_from_user(&linger, user_ptr(uaddr), sizeof(linger)))
		return -EFAULT;
	if (name == DARWIN_SO_LINGER)
		linger.l_linger = DIV_ROUND_UP((u32)linger.l_linger, 100);
	return set_socket_option(sock, SO_LINGER, &linger, sizeof(linger));
}

s64 darwin_setsockopt(struct darwin_call *call)
{
	int level = call->args[1], name = call->args[2], len = call->args[4], val;
	u64 uaddr = call->args[3];
	struct socket *sock;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);
	if (!uaddr && len)
		return -EFAULT;

	if (level != DARWIN_SOL_SOCKET && !option_bound_if(level, name)) {
		if (sock->sk->sk_family == AF_UNIX)
			return -ENOPROTOOPT;
		name = protocol_option(level, name);
		if (name < 0)
			return name;
		return do_sock_setsockopt(sock, false, level, name,
					  USER_SOCKPTR(user_ptr(uaddr)), len);
	}

	switch (level == DARWIN_SOL_SOCKET ? name : 0) {
	case DARWIN_SO_LINGER:
	case DARWIN_SO_LINGER_SEC:
		return set_linger(sock, name, uaddr, len);
	case DARWIN_SO_SNDTIMEO:
		return set_timeout(sock, SO_SNDTIMEO_NEW, uaddr, len, call->abi32);
	case DARWIN_SO_RCVTIMEO:
		return set_timeout(sock, SO_RCVTIMEO_NEW, uaddr, len, call->abi32);
	}

	if (len < sizeof(val))
		return -EINVAL;
	if (get_user(val, (int __user *)user_ptr(uaddr)))
		return -EFAULT;
	if (level != DARWIN_SOL_SOCKET)
		return set_socket_option(sock, SO_BINDTOIFINDEX, &val, sizeof(val));
	if (name == DARWIN_SO_NOSIGPIPE) {
		assign_bit(SOCK_NOSIGPIPE, &sock->flags, val);
		return 0;
	}
	for (int i = 0; i < ARRAY_SIZE(socket_options); i++) {
		if (name != socket_options[i].darwin)
			continue;
		if (socket_options[i].kind == OPT_IGNORED)
			return 0;
		return set_socket_option(sock, socket_options[i].native, &val, sizeof(val));
	}
	return -ENOPROTOOPT;
}

/* Copy as much of a value as there is room for */
static int put_option(struct darwin_call *call, const void *val, u32 size)
{
	u32 __user *ulen = user_ptr(call->args[4]);
	u32 len;

	if (get_user(len, ulen))
		return -EFAULT;
	if ((s32)len < 0)
		return -EINVAL;
	len = min(len, size);
	if (copy_to_user(user_ptr(call->args[3]), val, len) || put_user(len, ulen))
		return -EFAULT;
	return 0;
}

static int get_timeout(struct darwin_call *call, struct socket *sock, int name)
{
	struct darwin_timeval64 tv64 = {};
	struct __kernel_sock_timeval tv;
	struct darwin_timeval32 tv32;
	int ret = get_socket_option(sock, name, &tv, sizeof(tv));

	if (ret)
		return ret;
	if (call->abi32) {
		FILL_TIMEVAL(tv32, tv);
		return put_option(call, &tv32, sizeof(tv32));
	}
	FILL_TIMEVAL(tv64, tv);
	return put_option(call, &tv64, sizeof(tv64));
}

static int get_linger(struct darwin_call *call, struct socket *sock)
{
	struct linger linger;
	int ret = get_socket_option(sock, SO_LINGER, &linger, sizeof(linger));

	if (ret)
		return ret;
	if (call->args[2] == DARWIN_SO_LINGER)
		linger.l_linger = min(linger.l_linger, INT_MAX / 100) * 100;
	return put_option(call, &linger, sizeof(linger));
}

static int get_peer_cred(struct darwin_call *call, struct socket *sock)
{
	struct darwin_xucred xucred = { .cr_ngroups = 1 };
	struct ucred ucred;
	int ret = get_socket_option(sock, SO_PEERCRED, &ucred, sizeof(ucred));

	if (ret)
		return ret;
	if (ucred.uid == (uid_t)-1)
		return -ENOTCONN;
	xucred.cr_uid = ucred.uid;
	xucred.cr_groups[0] = ucred.gid;
	return put_option(call, &xucred, sizeof(xucred));
}

/* The number of bytes in a queue */
static int get_queue(struct darwin_call *call, unsigned int cmd)
{
	int __user *ulen = user_ptr(call->args[4]);
	int len, ret;

	if (get_user(len, ulen))
		return -EFAULT;
	if (len < (int)sizeof(int))
		return -EINVAL;
	call->args[1] = cmd;
	call->args[2] = call->args[3];
	ret = darwin_linux_syscall(call->abi32, call->abi32 ? DARWIN_NR32(ioctl) :
							      DARWIN_NR64(ioctl), call->args);
	if (ret)
		return ret;
	return put_user(sizeof(int), ulen) ? -EFAULT : 0;
}

s64 darwin_getsockopt(struct darwin_call *call)
{
	int level = call->args[1], name = call->args[2], val = 0, ret;
	struct socket *sock;

	CLASS(fd, f)(call->args[0]);
	sock = get_socket(f);
	if (IS_ERR(sock))
		return PTR_ERR(sock);

	if (option_bound_if(level, name)) {
		ret = get_socket_option(sock, SO_BINDTOIFINDEX, &val, sizeof(val));
		return ret ?: put_option(call, &val, sizeof(val));
	}
	if (level != DARWIN_SOL_SOCKET) {
		if (sock->sk->sk_family == AF_UNIX) {
			if (level == DARWIN_SOL_LOCAL && name == DARWIN_LOCAL_PEERCRED)
				return get_peer_cred(call, sock);
			return -ENOPROTOOPT;
		}
		name = protocol_option(level, name);
		if (name < 0)
			return name;
		/* The protocols do not take kernel pointers here */
		return do_sock_getsockopt(sock, false, level, name,
					  USER_SOCKPTR(user_ptr(call->args[3])),
					  USER_SOCKPTR(user_ptr(call->args[4])));
	}

	switch (name) {
	case DARWIN_SO_LINGER:
	case DARWIN_SO_LINGER_SEC:
		return get_linger(call, sock);
	case DARWIN_SO_SNDTIMEO:
		return get_timeout(call, sock, SO_SNDTIMEO_NEW);
	case DARWIN_SO_RCVTIMEO:
		return get_timeout(call, sock, SO_RCVTIMEO_NEW);
	case DARWIN_SO_NREAD:
		return get_queue(call, SIOCINQ);
	case DARWIN_SO_NWRITE:
		return get_queue(call, SIOCOUTQ);
	case DARWIN_SO_NOSIGPIPE:
		val = test_bit(SOCK_NOSIGPIPE, &sock->flags);
		return put_option(call, &val, sizeof(val));
	}

	for (int i = 0; i < ARRAY_SIZE(socket_options); i++) {
		if (name != socket_options[i].darwin)
			continue;
		if (socket_options[i].kind == OPT_IGNORED)
			return put_option(call, &val, sizeof(val));
		ret = get_socket_option(sock, socket_options[i].native, &val, sizeof(val));
		if (ret)
			return ret;
		if (socket_options[i].kind == OPT_FLAG)
			val = val ? name : 0;
		else if (socket_options[i].kind == OPT_BUFFER)
			val /= 2;
		else if (name == DARWIN_SO_ERROR && val)
			val = darwin_errno(val);
		return put_option(call, &val, sizeof(val));
	}
	return -ENOPROTOOPT;
}
