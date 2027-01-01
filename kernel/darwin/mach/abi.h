/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The Mach interface as i386 and x86_64 programs for Mac OS X see it. This
 * restates the documented user space ABI; no XNU source is included.
 */
#ifndef _DARWIN_MACH_ABI_H
#define _DARWIN_MACH_ABI_H

#include <linux/bits.h>
#include <linux/types.h>

/* kern_return_t */
#define KERN_SUCCESS			0
#define KERN_INVALID_ADDRESS		1
#define KERN_PROTECTION_FAILURE		2
#define KERN_NO_SPACE			3
#define KERN_INVALID_ARGUMENT		4
#define KERN_FAILURE			5
#define KERN_RESOURCE_SHORTAGE		6
#define KERN_MEMORY_ERROR		10
#define KERN_ALREADY_IN_SET		11
#define KERN_NOT_IN_SET			12
#define KERN_NAME_EXISTS		13
#define KERN_ABORTED			14
#define KERN_INVALID_NAME		15
#define KERN_INVALID_RIGHT		17
#define KERN_INVALID_VALUE		18
#define KERN_UREFS_OVERFLOW		19
#define KERN_INVALID_CAPABILITY		20
#define KERN_RIGHT_EXISTS		21
#define KERN_INVALID_POLICY		28
#define KERN_INVALID_OBJECT		29
#define KERN_TERMINATED			37
#define KERN_NOT_SUPPORTED		46
#define KERN_OPERATION_TIMED_OUT	49
#define KERN_DENIED			53

#define MIG_BAD_ID			(-303)
#define MIG_BAD_ARGUMENTS		(-304)
#define MIG_ARRAY_TOO_LARGE		(-307)
#define IO_RETURN_BAD_ARGUMENT		((int)0xe00002c2)
#define IO_RETURN_UNSUPPORTED		((int)0xe00002c7)
#define IO_RETURN_NOT_FOUND		((int)0xe00002f0)
#define IO_RETURN_NO_DEVICE		((int)0xe00002c0)

/* mach_msg_return_t */
#define MACH_MSG_SUCCESS		0
#define MACH_MSG_IPC_SPACE		0x00002000
#define MACH_MSG_VM_SPACE		0x00001000
#define MACH_SEND_INVALID_DATA		0x10000002
#define MACH_SEND_INVALID_DEST		0x10000003
#define MACH_SEND_TIMED_OUT		0x10000004
#define MACH_SEND_INVALID_VOUCHER	0x10000005
#define MACH_SEND_INTERRUPTED		0x10000007
#define MACH_SEND_MSG_TOO_SMALL		0x10000008
#define MACH_SEND_INVALID_REPLY		0x10000009
#define MACH_SEND_INVALID_RIGHT		0x1000000a
#define MACH_SEND_INVALID_MEMORY	0x1000000c
#define MACH_SEND_NO_BUFFER		0x1000000d
#define MACH_SEND_TOO_LARGE		0x1000000e
#define MACH_SEND_INVALID_TYPE		0x1000000f
#define MACH_SEND_INVALID_HEADER	0x10000010
#define MACH_SEND_INVALID_OPTIONS	0x10000013
#define MACH_SEND_AUX_TOO_SMALL		0x10000018
#define MACH_SEND_AUX_TOO_LARGE		0x10000019
#define MACH_RCV_INVALID_NAME		0x10004002
#define MACH_RCV_TIMED_OUT		0x10004003
#define MACH_RCV_TOO_LARGE		0x10004004
#define MACH_RCV_INTERRUPTED		0x10004005
#define MACH_RCV_PORT_CHANGED		0x10004006
#define MACH_RCV_INVALID_DATA		0x10004008
#define MACH_RCV_PORT_DIED		0x10004009
#define MACH_RCV_BODY_ERROR		0x1000400c
#define MACH_RCV_INVALID_ARGUMENTS	0x10004013

/* mach_msg_option_t */
#define MACH_SEND_MSG			0x00000001
#define MACH_RCV_MSG			0x00000002
#define MACH_RCV_LARGE			0x00000004
#define MACH_RCV_LARGE_IDENTITY		0x00000008
#define MACH_SEND_TIMEOUT		0x00000010
#define MACH_SEND_NOTIFY		0x00000080
#define MACH_RCV_TIMEOUT		0x00000100
#define MACH_RCV_VOUCHER		0x00000800
#define MACH_RCV_GUARDED_DESC		0x00001000
#define MACH_RCV_TRAILER_ELEMENTS(opt)	(((opt) >> 24) & 0xf)

/* Those that only mach_msg2_trap() has */
#define MACH64_MSG_VECTOR		BIT_ULL(32)
/* What the destination is: a kernel object, a queue, either, or a driver */
#define MACH64_SEND_KOBJECT_CALL	BIT_ULL(33)
#define MACH64_SEND_MQ_CALL		BIT_ULL(34)
#define MACH64_SEND_ANY			BIT_ULL(35)
#define MACH64_SEND_DK_CALL		BIT_ULL(36)
#define MACH64_SEND_DEST_MASK		GENMASK_ULL(36, 33)

#define MACH_PORT_NULL			0
#define MACH_PORT_DEAD			(~0U)

/* mach_port_right_t */
#define MACH_PORT_RIGHT_SEND		0
#define MACH_PORT_RIGHT_RECEIVE		1
#define MACH_PORT_RIGHT_SEND_ONCE	2
#define MACH_PORT_RIGHT_PORT_SET	3
#define MACH_PORT_RIGHT_DEAD_NAME	4
#define MACH_PORT_RIGHT_NUMBER		5

/* mach_port_type_t */
#define MACH_PORT_TYPE(right)		BIT(16 + (right))
#define MACH_PORT_TYPE_SEND		MACH_PORT_TYPE(MACH_PORT_RIGHT_SEND)
#define MACH_PORT_TYPE_RECEIVE		MACH_PORT_TYPE(MACH_PORT_RIGHT_RECEIVE)
#define MACH_PORT_TYPE_SEND_ONCE	MACH_PORT_TYPE(MACH_PORT_RIGHT_SEND_ONCE)
#define MACH_PORT_TYPE_PORT_SET		MACH_PORT_TYPE(MACH_PORT_RIGHT_PORT_SET)
#define MACH_PORT_TYPE_DEAD_NAME	MACH_PORT_TYPE(MACH_PORT_RIGHT_DEAD_NAME)
/* Not a right: that a name has a request for a notification */
#define MACH_PORT_TYPE_DNREQUEST	0x80000000

#define MACH_PORT_UREFS_MAX		0xffff
#define MACH_PORT_QLIMIT_DEFAULT	5
#define MACH_PORT_QLIMIT_MAX		1024

/* mach_port_flavor_t */
#define MACH_PORT_RECEIVE_STATUS		2
#define MACH_PORT_RECEIVE_STATUS_COUNT	10
#define MACH_PORT_LIMITS_INFO		1
#define MACH_PORT_TEMPOWNER		4	/* These three only to set them */
#define MACH_PORT_IMPORTANCE_RECEIVER	5
#define MACH_PORT_DENAP_RECEIVER	6
#define MACH_PORT_GUARD_INFO		8	/* Only to check it */
#define MACH_PORT_GUARD_INFO_COUNT	2
/* The longest of them, in words */
#define MACH_PORT_INFO_MAX		17U

/* Flags of the status */
#define MACH_PORT_STATUS_FLAG_GUARDED	0x02
#define MACH_PORT_STATUS_FLAG_STRICT_GUARD 0x04
#define MACH_PORT_STATUS_FLAG_GUARD_IMMOVABLE_RECEIVE 0x40

/* A new port. The other flags are about priorities. */
struct mach_port_options {
	u32	flags;
	u32	limit;		/* Of its queue */
	u64	reserved[2];
};

#define MPO_CONTEXT_AS_GUARD		0x01
#define MPO_QLIMIT			0x02
#define MPO_INSERT_SEND_RIGHT		0x10
#define MPO_STRICT			0x20
#define MPO_IMMOVABLE_RECEIVE		0x80
#define MPO_TG_BLOCK_TRACKING		0x200
#define MPO_SERVICE_PORT		0x400
#define MPO_CONNECTION_PORT		0x800
#define MPO_REPLY_PORT			0x1000
#define MPO_ENFORCE_REPLY_PORT_SEMANTICS 0x2000
#define MPO_PROVISIONAL_REPLY_PORT	0x4000
#define MPO_PROVISIONAL_ID_PROT_OPTOUT	0x8000

/* Flags of a guard */
#define MPG_STRICT			0x01
#define MPG_IMMOVABLE_RECEIVE		0x02

/* Part of a voucher to create. What follows it has @size bytes. */
struct mach_voucher_recipe {
	u32	key;
	u32	command;
	u32	previous;	/* A voucher that it is taken from */
	u32	size;
};

#define MACH_VOUCHER_RECIPES_MAX	5120

#define MACH_ACTIVITY_ID_MAX		16

/* mach_msg_type_name_t. A right that has been taken is one of the MOVE ones. */
#define MACH_MSG_TYPE_MOVE_RECEIVE	16
#define MACH_MSG_TYPE_MOVE_SEND		17
#define MACH_MSG_TYPE_MOVE_SEND_ONCE	18
#define MACH_MSG_TYPE_COPY_SEND		19
#define MACH_MSG_TYPE_MAKE_SEND		20
#define MACH_MSG_TYPE_MAKE_SEND_ONCE	21

struct mach_msg_header {
	u32	bits;
	u32	size;
	u32	remote_port;
	u32	local_port;
	u32	voucher;	/* A reserved field before OS X 10.10 */
	u32	id;
};

#define MACH_MSGH_BITS_COMPLEX		0x80000000U
#define MACH_MSGH_BITS_VOUCHER_MASK	0x001f0000U
#define MACH_MSGH_BITS_USER		0x801fffffU
#define MACH_MSGH_BITS_USER2		0x801f1f1fU	/* For mach_msg2_trap() */
#define MACH_MSGH_BITS(remote, local)	((remote) | (local) << 8)
#define MACH_MSGH_BITS_REMOTE(bits)	((bits) & 0xff)
#define MACH_MSGH_BITS_LOCAL(bits)	(((bits) >> 8) & 0xff)
#define MACH_MSGH_BITS_VOUCHER(bits)	(((bits) >> 16) & 0x1f)

/*
 * With MACH64_MSG_VECTOR, the first of these is for the message and the second for
 * data that goes along with it, which the kernel does not look at
 */
struct mach_msg_vector {
	u64	data;
	u64	rcv_data;	/* Where to receive, if it is not the same */
	u32	send_size;
	u32	rcv_size;
};

struct mach_msg_aux_header {
	u32	size;		/* With this header, or 0 if there was no such data */
	u32	reserved;
};

#define MACH_MSG_AUX_MAX		1024

#define MACH_MSG_PORT_DESCRIPTOR	0
#define MACH_MSG_OOL_DESCRIPTOR		1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR	2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR 3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR 4

/*
 * In a complex message: a count after the header, then the descriptors. The type
 * is always in the upper byte of the third word. Descriptors of memory are longer
 * in 64-bit programs, but not those of a port.
 */
struct mach_msg_descriptor {
	u32	address;	/* Or a port name */
	u32	size;		/* In bytes, or a number of ports */
	u32	flags;
};

struct mach_msg_descriptor64 {
	u32	address[2];
	u32	flags;
	u32	size;
};

/*
 * A receive right with a guard looks like memory in these: the address is the
 * guard and the size is the name. These flags take the place of the first two.
 */
#define MACH_MSG_GUARD_FLAGS_IMMOVABLE_RECEIVE	1	/* It gets a guard again */
#define MACH_MSG_GUARD_FLAGS_UNGUARDED_ON_SEND	2	/* It has none before */

/* How memory is to be copied. The kernel does as it likes. */
#define MACH_MSG_VIRTUAL_COPY		1

#define MACH_MSG_FLAGS(deallocate, copy, disposition, type) \
	((deallocate) | (copy) << 8 | (disposition) << 16 | (u32)(type) << 24)

/*
 * The receiver chooses how much of the trailer it gets, from the start. This is
 * the layout since Mac OS X 10.6. Before that there was no context, so that the
 * full trailer was as long as the one with the context is, and what follows the
 * audit token was 0 without a security policy.
 */
struct mach_msg_trailer {
	u32	type;
	u32	size;
	u32	seqno;
	u32	sender[2];	/* effective uid and gid */
	u32	audit[8];	/* audit id, euid, egid, uid, gid, pid, session, 0 */
	u32	context[2];
	u32	allowed;	/* By a security policy, if there is one */
	u32	sender_label;
};

/* How messages of the interface generator describe their data */
struct mig_ndr_record {
	u8	mig_vers;
	u8	if_vers;
	u8	reserved1;
	u8	mig_encoding;
	u8	int_rep;	/* 1 is little endian */
	u8	char_rep;
	u8	float_rep;
	u8	reserved2;
};

/* Ids of the messages about a port, which use the send-once right given for it */
#define MACH_NOTIFY_PORT_DELETED	65
#define MACH_NOTIFY_SEND_POSSIBLE	66
#define MACH_NOTIFY_PORT_DESTROYED	69
#define MACH_NOTIFY_NO_SENDERS		70
#define MACH_NOTIFY_SEND_ONCE		71
#define MACH_NOTIFY_DEAD_NAME		72

/* What a task port is for, from the most to the least powerful */
#define TASK_FLAVOR_CONTROL		0
#define TASK_FLAVOR_NAME		3

/* mach_port_t of task_get_special_port() */
#define TASK_KERNEL_PORT		1
#define TASK_HOST_PORT			2
#define TASK_BOOTSTRAP_PORT		4
/* These are only kept, for programs that ask for them */
#define TASK_ACCESS_PORT		9
#define TASK_DEBUG_CONTROL_PORT		10
#define TASK_RESOURCE_NOTIFY_PORT	11
#define NR_TASK_SPECIAL_PORTS		(TASK_RESOURCE_NOTIFY_PORT - TASK_ACCESS_PORT + 1)

#define TASK_PORT_REGISTER_MAX		3

/* policy_t */
/* thread_info(): flavor, size in words, states */
#define THREAD_BASIC_INFO		3
#define THREAD_BASIC_INFO_COUNT		10
#define THREAD_IDENTIFIER_INFO		4
#define THREAD_IDENTIFIER_INFO_COUNT	6
#define THREAD_EXTENDED_INFO		5
#define THREAD_EXTENDED_INFO_COUNT	28	/* With a name of 64 bytes */
#define THREAD_SCHED_TIMESHARE_INFO	10
#define THREAD_SCHED_TIMESHARE_INFO_COUNT 5
#define THREAD_SCHED_RR_INFO		11
#define THREAD_SCHED_FIFO_INFO		12
#define TH_USAGE_SCALE			1000
#define TH_STATE_RUNNING		1
#define TH_STATE_STOPPED		2
#define TH_STATE_WAITING		3
#define TH_STATE_UNINTERRUPTIBLE	4

/* task_info() */
#define TASK_ABSOLUTETIME_INFO		1
#define TASK_EVENTS_INFO		2
#define TASK_THREAD_TIMES_INFO		3
#define TASK_BASIC_INFO_32		4
#define TASK_BASIC_INFO_64		5
#define TASK_BASIC2_INFO_32		6
#define TASK_SECURITY_TOKEN		13
#define TASK_AUDIT_TOKEN		15
#define TASK_DYLD_INFO			17
#define TASK_BASIC_INFO_64_2		18	/* What arm64 uses instead of 5 */
#define MACH_TASK_BASIC_INFO		20
#define TASK_VM_INFO			22
#define TASK_VM_INFO_PURGEABLE		23
#define TASK_FLAGS_INFO			28
#define TF_LP64				0x1	/* 64-bit addresses */
#define TF_64B_DATA			0x2	/* 64-bit registers */
/* The sizes that TASK_VM_INFO has had */
#define TASK_VM_INFO_REV0_COUNT		36
#define TASK_VM_INFO_REV1_COUNT		38	/* What the memory costs */
#define TASK_VM_INFO_REV2_COUNT		42	/* Limits of the addresses */
#define TASK_VM_INFO_REV3_COUNT		84	/* Accounts by kind of memory */
#define TASK_VM_INFO_REV4_COUNT		86	/* Before the limit is reached */
#define TASK_VM_INFO_REV5_COUNT		87	/* Pages that were decompressed */
#define TASK_VM_INFO_REV6_COUNT		89	/* Or came back from swap */

/* host_request_notification() */
#define HOST_NOTIFY_TYPE_MAX		1

/* task_restartable_ranges_register() */
#define TASK_RESTARTABLE_MAX		64
#define TASK_RESTARTABLE_OFFSET_MAX	4096

/* host_statistics() */
#define HOST_LOAD_INFO			1
#define HOST_LOAD_INFO_COUNT		6
#define LOAD_SCALE			1000
#define HOST_VM_INFO			2
#define HOST_VM_INFO_REV0_COUNT		12
#define HOST_VM_INFO_REV1_COUNT		14
#define HOST_VM_INFO_COUNT		15
#define HOST_CPU_LOAD_INFO		3
#define HOST_VM_INFO64			4
#define HOST_VM_INFO64_COUNT		24

#define POLICY_TIMESHARE		1
#define POLICY_RR			2
#define POLICY_FIFO			4

#define VM_FLAGS_ANYWHERE		0x0001
#define VM_FLAGS_OVERWRITE		0x4000
#define VM_FLAGS_RETURN_DATA_ADDR	0x100000
#define VM_PROT_ALL			7	/* Same bits as PROT_* */
#define VM_PROT_WX			6	/* At once, which macOS 13 refuses */
#define VM_PROT_COPY			0x10
/* Only take what is allowed of the other bits */
#define VM_PROT_IS_MASK			0x40
#define MAP_MEM_FLAGS			0x00ff0000
#define MAP_MEM_ONLY			0x00010000	/* Change how it is cached */
#define MAP_MEM_NAMED_CREATE		0x00020000	/* New memory */
#define MAP_MEM_PURGABLE		0x00040000
#define MAP_MEM_NAMED_REUSE		0x00080000	/* Give the parent, if it is the same */
#define MAP_MEM_USE_DATA_ADDR		0x00100000	/* Keep where the data is in its page */
#define MAP_MEM_VM_COPY			0x00200000	/* What is there now */
#define MAP_MEM_VM_SHARE		0x00400000	/* Share it, whatever it is */
/* vm_region(): flavor, size in words, how memory is shared */
#define VM_REGION_BASIC_INFO_64		9
#define VM_REGION_BASIC_INFO_COUNT_64	9
#define VM_REGION_BASIC_INFO		10	/* With 32 bits for the offset */
#define VM_REGION_BASIC_INFO_COUNT	8
#define VM_REGION_EXTENDED_INFO		11
#define VM_REGION_EXTENDED_INFO_COUNT	8
#define VM_REGION_TOP_INFO		12
#define VM_REGION_TOP_INFO_COUNT	5
#define SM_COW				1
#define SM_PRIVATE			2
#define SM_SHARED			4

/* thread_policy_set() and task_policy_set() */
#define THREAD_EXTENDED_POLICY		1
#define THREAD_TIME_CONSTRAINT_POLICY	2
#define THREAD_PRECEDENCE_POLICY	3
#define THREAD_AFFINITY_POLICY		4
#define TASK_CATEGORY_POLICY		1

/* vm_msync() */
#define VM_SYNC_ASYNCHRONOUS		0x01
#define VM_SYNC_SYNCHRONOUS		0x02
#define VM_SYNC_KILLPAGES		0x08
#define VM_SYNC_DEACTIVATE		0x10
#define VM_SYNC_CONTIGUOUS		0x20
#define VM_PURGABLE_GET_STATE		1
#define VM_PURGABLE_PURGE_ALL		2
#define VM_PURGABLE_NONVOLATILE		0
#define VM_INHERIT_SHARE		0
#define VM_INHERIT_COPY			1
#define VM_INHERIT_NONE			2

#define EXC_MASK_VALID			0x7fe
#define EXC_TYPES_MAX			32
#define EXCEPTION_DEFAULT		1
#define EXCEPTION_STATE_IDENTITY	3
#define MACH_EXCEPTION_CODES		0x80000000	/* Added to one of these */

#define SWITCH_OPTION_NONE		0
#define SWITCH_OPTION_DEPRESS		1
#define SWITCH_OPTION_WAIT		2

#define SYNC_POLICY_MAX			7

#define HOST_BASIC_INFO			1
#define HOST_SCHED_INFO			3
#define HOST_PRIORITY_INFO		5
#define HOST_SEMAPHORE_TRAPS		7
#define HOST_MACH_MSG_TRAP		8
#define HOST_BASIC_INFO_OLD_COUNT	5
#define CPU_TYPE_I386			7
#define CPU_SUBTYPE_X86_ARCH1		4
#define CPU_TYPE_ARM64			0x0100000c
#define CPU_SUBTYPE_ARM64_ALL		0
#define CPU_THREADTYPE_NONE		0
#define CPU_THREADTYPE_INTEL_HTT	1

#define SYSTEM_CLOCK			0
#define CALENDAR_CLOCK			1

#endif /* _DARWIN_MACH_ABI_H */
