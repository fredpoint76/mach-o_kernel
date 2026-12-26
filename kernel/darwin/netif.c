// SPDX-License-Identifier: GPL-2.0
/*
 * Network interfaces of Darwin.
 *
 * getifaddrs() reads them with a sysctl of the routing family, in the format of
 * the messages of routing sockets. Older programs use ioctl(). Changing an
 * interface is not possible, and names are the ones of Linux.
 */
#include <linux/etherdevice.h>
#include <linux/file.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/inetdevice.h>
#include <linux/ipv6.h>
#include <linux/mm.h>
#include <linux/netdevice.h>
#include <linux/nsproxy.h>
#include <linux/rtnetlink.h>
#include <linux/uaccess.h>
#include <net/addrconf.h>
#include <net/if_inet6.h>
#include <net/sock.h>

#include "internal.h"

#define DARWIN_AF_ROUTE		17
#define DARWIN_AF_LINK		18
#define DARWIN_AF_INET6		30

#define DARWIN_NET_RT_IFLIST	3

#define DARWIN_RTM_VERSION	5
#define DARWIN_RTM_NEWADDR	0xc
#define DARWIN_RTM_IFINFO	0xe

#define DARWIN_RTA_NETMASK	0x04
#define DARWIN_RTA_IFP		0x10
#define DARWIN_RTA_IFA		0x20
#define DARWIN_RTA_BRD		0x80

#define DARWIN_RTF_UP		1

/* The flags below 0x400 are the same ones, up to IFF_ALLMULTI */
#define DARWIN_IFF_SAME		0x3ff
#define DARWIN_IFF_SIMPLEX	0x0800
#define DARWIN_IFF_MULTICAST	0x8000

#define DARWIN_IFT_OTHER	0x01
#define DARWIN_IFT_ETHER	0x06
#define DARWIN_IFT_PPP		0x17
#define DARWIN_IFT_LOOP		0x18

struct darwin_if_data {
	u8	ifi_type;
	u8	ifi_typelen;
	u8	ifi_physical;
	u8	ifi_addrlen;
	u8	ifi_hdrlen;
	u8	ifi_recvquota;
	u8	ifi_xmitquota;
	u8	ifi_unused1;
	u32	ifi_mtu;
	u32	ifi_metric;
	u32	ifi_baudrate;
	u32	ifi_ipackets;
	u32	ifi_ierrors;
	u32	ifi_opackets;
	u32	ifi_oerrors;
	u32	ifi_collisions;
	u32	ifi_ibytes;
	u32	ifi_obytes;
	u32	ifi_imcasts;
	u32	ifi_omcasts;
	u32	ifi_iqdrops;
	u32	ifi_noproto;
	u32	ifi_recvtiming;
	u32	ifi_xmittiming;
	struct darwin_timeval32 ifi_lastchange;
	u32	ifi_unused2;
	u32	ifi_hwassist;
	u32	ifi_reserved[2];
};

struct darwin_if_msghdr {
	u16	ifm_msglen;
	u8	ifm_version;
	u8	ifm_type;
	s32	ifm_addrs;
	s32	ifm_flags;
	u16	ifm_index;
	struct darwin_if_data ifm_data;
};
static_assert(sizeof(struct darwin_if_msghdr) == 112);

struct darwin_ifa_msghdr {
	u16	ifam_msglen;
	u8	ifam_version;
	u8	ifam_type;
	s32	ifam_addrs;
	s32	ifam_flags;
	u16	ifam_index;
	s32	ifam_metric;
};
static_assert(sizeof(struct darwin_ifa_msghdr) == 20);

struct darwin_sockaddr {
	u8	len;
	u8	family;
	union {
		struct {
			__be16	port;
			__be32	addr;
			u8	zero[8];
		} __packed in;
		struct {
			__be16	port;
			__be32	flowinfo;
			struct in6_addr addr;
			u32	scope;
		} __packed in6;
		struct {
			u16	index;
			u8	type;
			u8	nlen;
			u8	alen;
			u8	slen;
			u8	data[IFNAMSIZ + MAX_ADDR_LEN];
		} dl;
	};
} __aligned(4);

struct darwin_ifreq {
	char	name[IFNAMSIZ];
	union {
		u8	addr[16];
		s16	flags;
		s32	value;
	};
};
static_assert(sizeof(struct darwin_ifreq) == 32);

/* An address with what goes with it */
struct address {
	struct darwin_sockaddr	addr;
	struct darwin_sockaddr	mask;
	struct darwin_sockaddr	other;	/* broadcast, or the other end. Can be empty. */
};

static u8 get_type(const struct net_device *dev)
{
	switch (dev->type) {
	case ARPHRD_ETHER:
		return DARWIN_IFT_ETHER;
	case ARPHRD_LOOPBACK:
		return DARWIN_IFT_LOOP;
	case ARPHRD_PPP:
		return DARWIN_IFT_PPP;
	default:
		return DARWIN_IFT_OTHER;
	}
}

static u32 get_flags(const struct net_device *dev)
{
	u32 flags = netif_get_flags(dev), ret = flags & DARWIN_IFF_SAME;

	if (flags & IFF_MULTICAST)
		ret |= DARWIN_IFF_MULTICAST;
	if (dev->type == ARPHRD_ETHER)
		ret |= DARWIN_IFF_SIMPLEX;
	return ret;
}

static void fill_in(struct darwin_sockaddr *sa, __be32 addr)
{
	memset(sa, 0, sizeof(*sa));
	sa->len = sizeof(struct sockaddr_in);
	sa->family = AF_INET;
	sa->in.addr = addr;
}

static void fill_in6(struct darwin_sockaddr *sa, const struct in6_addr *addr, u32 scope)
{
	memset(sa, 0, sizeof(*sa));
	sa->len = 28;
	sa->family = DARWIN_AF_INET6;
	sa->in6.addr = *addr;
	sa->in6.scope = scope;
}

static void fill_dl(struct darwin_sockaddr *sa, const struct net_device *dev)
{
	bool has_address = dev->type != ARPHRD_LOOPBACK;

	memset(sa, 0, sizeof(*sa));
	sa->family = DARWIN_AF_LINK;
	sa->dl.index = dev->ifindex;
	sa->dl.type = get_type(dev);
	sa->dl.nlen = strnlen(dev->name, IFNAMSIZ);
	memcpy(sa->dl.data, dev->name, sa->dl.nlen);
	if (has_address) {
		sa->dl.alen = dev->addr_len;
		memcpy(sa->dl.data + sa->dl.nlen, dev->dev_addr, dev->addr_len);
	}
	sa->len = max(20, ALIGN(8 + sa->dl.nlen + sa->dl.alen, 4));
}

static void fill_ifa(struct address *address, const struct net_device *dev,
		     const struct in_ifaddr *ifa)
{
	fill_in(&address->addr, ifa->ifa_local);
	fill_in(&address->mask, ifa->ifa_mask);
	address->other.len = 0;
	if (dev->flags & IFF_POINTOPOINT || dev->type == ARPHRD_LOOPBACK)
		fill_in(&address->other, ifa->ifa_address);
	else if (dev->flags & IFF_BROADCAST)
		fill_in(&address->other, ifa->ifa_broadcast);
}

/* What fits is written, but everything counts */
struct output {
	u8	*buf;
	size_t	size;
	size_t	used;
	bool	ifconf;		/* the format of SIOCGIFCONF, or else of the sysctl */
	int	family;		/* 0 for all */
};

static void put(struct output *out, const void *data, size_t len)
{
	if (out->used + len <= out->size)
		memcpy(out->buf + out->used, data, len);
	out->used += len;
}

static void put_ifreq(struct output *out, const struct net_device *dev,
		      const struct darwin_sockaddr *sa)
{
	char name[IFNAMSIZ];

	strscpy_pad(name, dev->name);
	put(out, name, sizeof(name));
	put(out, sa, sa->len);
}

static void put_interface(struct output *out, struct net_device *dev)
{
	struct darwin_if_msghdr msg = {
		.ifm_version = DARWIN_RTM_VERSION,
		.ifm_type = DARWIN_RTM_IFINFO,
		.ifm_addrs = DARWIN_RTA_IFP,
		.ifm_index = dev->ifindex,
	};
	struct rtnl_link_stats64 stats;
	struct darwin_sockaddr sa;

	fill_dl(&sa, dev);
	if (out->ifconf) {
		put_ifreq(out, dev, &sa);
		return;
	}

	dev_get_stats(dev, &stats);
	msg.ifm_msglen = sizeof(msg) + sa.len;
	msg.ifm_flags = get_flags(dev);
	msg.ifm_data = (struct darwin_if_data) {
		.ifi_type = get_type(dev),
		.ifi_addrlen = sa.dl.alen,
		.ifi_hdrlen = dev->hard_header_len,
		.ifi_mtu = dev->mtu,
		.ifi_ipackets = stats.rx_packets,
		.ifi_ierrors = stats.rx_errors,
		.ifi_opackets = stats.tx_packets,
		.ifi_oerrors = stats.tx_errors,
		.ifi_collisions = stats.collisions,
		.ifi_ibytes = stats.rx_bytes,
		.ifi_obytes = stats.tx_bytes,
		.ifi_imcasts = stats.multicast,
		.ifi_iqdrops = stats.rx_dropped,
		.ifi_noproto = stats.rx_nohandler,
	};
	put(out, &msg, sizeof(msg));
	put(out, &sa, sa.len);
}

static void put_address(struct output *out, const struct net_device *dev,
			const struct address *address)
{
	struct darwin_ifa_msghdr msg = {
		.ifam_version = DARWIN_RTM_VERSION,
		.ifam_type = DARWIN_RTM_NEWADDR,
		.ifam_addrs = DARWIN_RTA_NETMASK | DARWIN_RTA_IFA,
		.ifam_flags = DARWIN_RTF_UP,
		.ifam_index = dev->ifindex,
	};

	if (out->family && out->family != address->addr.family)
		return;
	if (out->ifconf) {
		put_ifreq(out, dev, &address->addr);
		return;
	}
	msg.ifam_msglen = sizeof(msg) + address->mask.len + address->addr.len +
			  address->other.len;
	if (address->other.len)
		msg.ifam_addrs |= DARWIN_RTA_BRD;
	put(out, &msg, sizeof(msg));
	/* In the order of the bits */
	put(out, &address->mask, address->mask.len);
	put(out, &address->addr, address->addr.len);
	put(out, &address->other, address->other.len);
}

static void put_in6(struct output *out, const struct net_device *dev)
{
	struct inet6_dev *idev = IS_ENABLED(CONFIG_IPV6) ? __in6_dev_get(dev) : NULL;
	const struct inet6_ifaddr *ifa;
	struct in6_addr mask;
	struct address address;

	if (!idev)
		return;
	read_lock_bh(&idev->lock);
	list_for_each_entry(ifa, &idev->addr_list, if_list) {
		bool local = ipv6_addr_type(&ifa->addr) & IPV6_ADDR_LINKLOCAL;
		static const u8 ones[16] = { [0 ... 15] = 0xff };

		ipv6_addr_prefix(&mask, (const struct in6_addr *)ones, ifa->prefix_len);
		fill_in6(&address.addr, &ifa->addr, local ? dev->ifindex : 0);
		fill_in6(&address.mask, &mask, 0);
		address.other.len = 0;
		if (!ipv6_addr_any(&ifa->peer_addr))
			fill_in6(&address.other, &ifa->peer_addr, 0);
		put_address(out, dev, &address);
	}
	read_unlock_bh(&idev->lock);
}

static void put_all(struct output *out, struct net *net, int index)
{
	const struct in_ifaddr *ifa;
	struct in_device *in_dev;
	struct address address;
	struct net_device *dev;

	ASSERT_RTNL();
	for_each_netdev(net, dev) {
		if (index && index != dev->ifindex)
			continue;
		put_interface(out, dev);
		in_dev = __in_dev_get_rtnl(dev);
		if (in_dev) {
			in_dev_for_each_ifa_rtnl(ifa, in_dev) {
				fill_ifa(&address, dev, ifa);
				put_address(out, dev, &address);
			}
		}
		put_in6(out, dev);
	}
}

/* Returns a buffer to free with kvfree() */
static void *list_all(struct output *out, struct net *net, int index)
{
	rtnl_lock();
	put_all(out, net, index);
	/* IPv6 addresses can change without this lock: leave some room */
	out->size = out->used + 1024;
	out->used = 0;
	out->buf = kvzalloc(out->size, GFP_KERNEL_ACCOUNT);
	if (out->buf)
		put_all(out, net, index);
	rtnl_unlock();
	if (!out->buf)
		return ERR_PTR(-ENOMEM);
	if (out->used > out->size) {
		kvfree(out->buf);
		return ERR_PTR(-EAGAIN);
	}
	return out->buf;
}

/* A list is { CTL_NET, AF_ROUTE, 0, family, NET_RT_IFLIST, index of an interface } */
s64 darwin_netif_sysctl(struct darwin_call *call)
{
	struct output out = {};
	int name[6];
	void *buf;
	s64 ret;

	if (call->args[1] != ARRAY_SIZE(name))
		return -ENOENT;
	if (copy_from_user(name, (void __user *)(unsigned long)call->args[0], sizeof(name)))
		return -EFAULT;
	if (name[1] != DARWIN_AF_ROUTE || name[4] != DARWIN_NET_RT_IFLIST)
		return -ENOENT;
	if (call->args[4])
		return -EPERM;

	out.family = name[3];
	buf = list_all(&out, current->nsproxy->net_ns, name[5]);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	ret = darwin_sysctl_result(call, buf, out.used);
	kvfree(buf);
	return ret;
}

static s64 get_ifconf(struct darwin_call *call, struct net *net)
{
	u32 __user *uconf = (u32 __user *)(unsigned long)call->args[2];
	struct output out = { .ifconf = true };
	u32 fields[3] = {};		/* length, address */
	void __user *uaddr;
	void *buf;
	s64 ret = 0;
	size_t len;

	if (copy_from_user(fields, uconf, call->abi32 ? 8 : 12))
		return -EFAULT;
	uaddr = (void __user *)(unsigned long)(fields[1] | (u64)fields[2] << 32);
	if ((s32)fields[0] < 0)
		return -EINVAL;

	buf = list_all(&out, net, 0);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	/* Only whole entries */
	for (len = 0; len < out.used;) {
		size_t next = len + IFNAMSIZ + max_t(u8, *((u8 *)buf + len + IFNAMSIZ), 16);

		if (next > fields[0])
			break;
		len = next;
	}
	if (copy_to_user(uaddr, buf, len) || put_user((u32)len, uconf))
		ret = -EFAULT;
	kvfree(buf);
	return ret;
}

/* The first IPv4 address of an interface */
static int get_ifreq_address(struct darwin_ifreq *req, struct net_device *dev, u32 cmd)
{
	const struct darwin_sockaddr *sa;
	const struct in_ifaddr *ifa;
	struct in_device *in_dev;
	struct address address;

	in_dev = __in_dev_get_rtnl(dev);
	ifa = in_dev ? rtnl_dereference(in_dev->ifa_list) : NULL;
	if (!ifa)
		return -EADDRNOTAVAIL;
	fill_ifa(&address, dev, ifa);

	switch (cmd & 0xff) {
	case 33:
		sa = &address.addr;
		break;
	case 34:
		if (!(dev->flags & IFF_POINTOPOINT))
			return -EINVAL;
		sa = &address.other;
		break;
	case 35:
		if (!(dev->flags & IFF_BROADCAST))
			return -EINVAL;
		sa = &address.other;
		break;
	default:
		sa = &address.mask;
	}
	memcpy(req->addr, sa, sizeof(req->addr));
	return 0;
}

static int get_ifreq(struct darwin_ifreq *req, struct net *net, u32 cmd)
{
	struct net_device *dev;

	ASSERT_RTNL();
	req->name[IFNAMSIZ - 1] = 0;
	dev = __dev_get_by_name(net, req->name);
	if (!dev)
		return -ENXIO;

	switch (cmd & 0xff) {
	case 17:
		req->flags = get_flags(dev);
		return 0;
	case 23:
		req->value = 0;
		return 0;
	case 51:
		req->value = dev->mtu;
		return 0;
	default:
		return get_ifreq_address(req, dev, cmd);
	}
}

s64 darwin_netif_ioctl(struct darwin_call *call)
{
	void __user *uaddr = (void __user *)(unsigned long)call->args[2];
	u32 cmd = call->args[1];
	struct darwin_ifreq req;
	struct socket *sock;
	struct net *net;
	int ret;

	CLASS(fd, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (!sock)
		return -ENOTTY;
	net = sock_net(sock->sk);

	switch (cmd) {
	case D_IOWR('i', 17, sizeof(req)):	/* SIOCGIFFLAGS */
	case D_IOWR('i', 23, sizeof(req)):	/* SIOCGIFMETRIC */
	case D_IOWR('i', 33, sizeof(req)):	/* SIOCGIFADDR */
	case D_IOWR('i', 34, sizeof(req)):	/* SIOCGIFDSTADDR */
	case D_IOWR('i', 35, sizeof(req)):	/* SIOCGIFBRDADDR */
	case D_IOWR('i', 37, sizeof(req)):	/* SIOCGIFNETMASK */
	case D_IOWR('i', 51, sizeof(req)):	/* SIOCGIFMTU */
		break;
	case D_IOWR('i', 36, 8):		/* SIOCGIFCONF */
	case D_IOWR('i', 36, 12):
		if ((cmd >> 16 & 0x1fff) != (call->abi32 ? 8 : 12))
			return -ENOTTY;
		return get_ifconf(call, net);
	default:
		return -ENOIOCTLCMD;
	}

	if (copy_from_user(&req, uaddr, sizeof(req)))
		return -EFAULT;
	rtnl_lock();
	ret = get_ifreq(&req, net, cmd);
	rtnl_unlock();
	if (ret)
		return ret;
	return copy_to_user(uaddr, &req, sizeof(req)) ? -EFAULT : 0;
}
