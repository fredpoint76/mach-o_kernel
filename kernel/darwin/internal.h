/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Darwin side of the system call interface.
 *
 * The values and layouts below are the documented user space ABI of Darwin,
 * restated here. No XNU source code is included.
 */
#ifndef _KERNEL_DARWIN_INTERNAL_H
#define _KERNEL_DARWIN_INTERNAL_H

#include <linux/build_bug.h>
#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/hashtable.h>
#include <linux/ktime.h>
#include <linux/limits.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/signal_types.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include <linux/workqueue.h>

struct darwin_mach_ops;
struct file;
struct kstat;
struct ktermios;
struct path;
struct pid;
struct rusage;
struct super_block;
struct task_struct;

#define DARWIN_MAX_ARGS		8

struct darwin_call {
	unsigned int	nr;
	bool		abi32;		/* i386 caller, as opposed to x86_64 */
	bool		keep_regs;	/* the handler has set the registers */
	u64		args[DARWIN_MAX_ARGS];
	u64		rval2;		/* second return register */
	u32		error_flags;	/* added to the error number */
};

struct darwin_sysent {
	/*
	 * One character per argument:
	 *  'i': int, sign extended
	 *  'p': pointer or size, as wide as the caller's long
	 *  'q': 64-bit integer, two stack slots on i386
	 */
	const char	*args;
	/* Either a handler, or the equivalent Linux system calls */
	s64		(*fn)(struct darwin_call *call);
	short		linux32;
	short		linux64;
};

#define HANDLER(types, handler)	{ .args = types, .fn = handler }
#define LINUX2(types, name32, name64) \
	{ .args = types, .linux32 = DARWIN_NR32(name32), .linux64 = DARWIN_NR64(name64) }
#define LINUX(types, name)	LINUX2(types, name, name)

/* Whether programs are for macOS 11, as opposed to Mac OS X 10.4 to 10.7 */
#define DARWIN_MACOS11		IS_ENABLED(CONFIG_DARWIN_MACOS11)

const struct darwin_sysent *darwin_sysent_lookup(unsigned int nr);
/* macos11.c: the ones that Mac OS X 10.7 does not have, or not in the same way */
const struct darwin_sysent *darwin_macos11_lookup(unsigned int nr);
s64 darwin_macos11_fcntl(struct darwin_call *call);
/* region.c: also only for macOS 11 */
s64 darwin_shared_region_check(struct darwin_call *call);
s64 darwin_shared_region_map(struct darwin_call *call);
/* attrs.c, likewise */
s64 darwin_getattrlistbulk(struct darwin_call *call);
long darwin_mach_trap(unsigned int nr, struct pt_regs *regs);
int darwin_mach_semwait(u32 wait, u32 signal, const ktime_t *timeout);
void darwin_mach_thread_exit(u32 port, u32 sem);
struct pid *darwin_mach_thread_pid(u32 port);
int darwin_mach_thread_suspend(u32 port);
/* With a reference on the module, or NULL */
const struct darwin_mach_ops *darwin_mach_ops_get(void);

/* threads.c */
#define WORKQ_PRIORITIES	4
#define WORKQ_QUEUES		6	/* there are more priorities since OS X 10.10 */
#define WORKQ_MAX_ITEMS		64

struct darwin_workq_items {
	unsigned int		first;
	unsigned int		count;
	unsigned int		cooperative;	/* how many of them are */
	u64			item[WORKQ_MAX_ITEMS];
};

/*
 * A queue of events asks for a thread that takes them. Unlike the items, which
 * are only counted, such a thread stays bound to the queue it is for.
 */
struct darwin_thread_request {
	struct list_head	link;		/* in one of the lists of the pool */
	struct workq_thread	*thread;	/* once it has one */
	u8			queue;		/* of the pool */
	bool			overcommit;
	u32			upcall;		/* more flags for Libc */
};

struct darwin_workq {
	bool			open;
	bool			requests;	/* items are requests for a thread */
	bool			has_events;	/* keep a thread for the next event */
	spinlock_t		lock;
	struct darwin_workq_items items[WORKQ_QUEUES];
	unsigned int		concurrency[WORKQ_QUEUES];
	unsigned int		nr_items;	/* sum of the ones above */
	unsigned int		nr_threads;
	unsigned int		nr_starting;	/* created, not idle yet */
	unsigned int		nr_idle;
	unsigned int		nr_active;	/* without the overcommitted ones */
	/* Requests of queues of events, the highest priority first */
	struct list_head	events;		/* counted in nr_items */
	struct list_head	overcommit_events;
	unsigned int		nr_overcommit;
	struct list_head	idle;
	DECLARE_HASHTABLE(threads, 6);
	struct delayed_work	check;
};

/*
 * State of a Darwin process, made when it first needs one. A child process starts
 * without any.
 */
struct darwin_process {
	refcount_t		ref;
	struct mutex		lock;		/* protects the list of kqueues */
	struct list_head	kqueues;
	u64			thread_start;	/* 0 until registered */
	u64			workq_start;
	u32			pthread_size;
	u32			dispatch_queue;	/* offset in the data of a thread */
	/* Since OS X 10.10. The second one is an offset in what the first one is for. */
	u32			tsd_offset;	/* of the data, in struct _pthread, or 0 */
	u32			port_offset;	/* where the port of the thread goes, or 0 */
	struct darwin_workq	workq;
	bool			resolver;	/* of identities */
	wait_queue_head_t	resolver_wait;
	spinlock_t		psynch_lock;	/* protects what follows */
	DECLARE_HASHTABLE(psynchs, 6);
	/* Set once, for darwin_restart_range() */
	struct darwin_restart_ranges *restart;
};

#define DARWIN_WORKQ_MAX_THREADS	512
#define DARWIN_WORKQ_MAX_ACTIVE		64	/* unless they overcommit */

struct darwin_process *darwin_process_get(void);
void darwin_process_put(struct darwin_process *process);
void darwin_process_release(void);
/* Before the current thread goes on in user space with registers from there */
void darwin_restart_range(struct pt_regs *regs);
s64 darwin_bsdthread_register(struct darwin_call *call);
s64 darwin_bsdthread_create(struct darwin_call *call);
s64 darwin_bsdthread_terminate(struct darwin_call *call);
s64 darwin_workq_open(struct darwin_call *call);
s64 darwin_workq_kernreturn(struct darwin_call *call);
s64 darwin_workq_start(struct darwin_call *call);

/* What Libc is told, for a thread that a queue of events has asked for */
#define DARWIN_UPCALL_KEVENT	0x00080000
#define DARWIN_UPCALL_MANAGER	0x00100000
#define DARWIN_UPCALL_WORKLOOP	0x00400000

/* The quality of service in a priority as a queue of the pool, or -1 if none */
int darwin_priority_queue(u32 priority);
u32 darwin_priority_normalize(u32 priority);
bool darwin_priority_overcommit(u32 priority);
int darwin_workq_use_events(struct darwin_process *process);
void darwin_workq_request(struct darwin_process *process, struct darwin_thread_request *request,
			  unsigned int queue, bool overcommit);
void darwin_workq_withdraw(struct darwin_process *process, struct darwin_thread_request *request);
void darwin_workq_unbind(struct darwin_process *process, struct darwin_thread_request *request);
bool darwin_workq_serves(struct darwin_process *process, struct darwin_thread_request *request,
			 struct pid *thread);
struct darwin_thread_request *darwin_workq_bound(struct darwin_process *process);
s64 darwin_bsdthread_ctl(struct darwin_call *call);
struct pid *darwin_own_thread_pid(u32 port);

/* ulock.c */
s64 darwin_ulock_wait(struct darwin_call *call);
s64 darwin_ulock_wait2(struct darwin_call *call);
s64 darwin_ulock_wake(struct darwin_call *call);

/* psynch.c */
void darwin_psynch_init(struct darwin_process *process);
void darwin_psynch_release(struct darwin_process *process);
s64 darwin_psynch_mutexwait(struct darwin_call *call);
s64 darwin_psynch_mutexdrop(struct darwin_call *call);
s64 darwin_psynch_cvbroad(struct darwin_call *call);
s64 darwin_psynch_cvsignal(struct darwin_call *call);
s64 darwin_psynch_cvwait(struct darwin_call *call);
s64 darwin_psynch_cvclrprepost(struct darwin_call *call);
s64 darwin_psynch_rw_rdlock(struct darwin_call *call);
s64 darwin_psynch_rw_wrlock(struct darwin_call *call);
s64 darwin_psynch_rw_unlock(struct darwin_call *call);

/* socket.c */
s64 darwin_socket(struct darwin_call *call);
s64 darwin_socketpair(struct darwin_call *call);
s64 darwin_bind(struct darwin_call *call);
s64 darwin_connect(struct darwin_call *call);
s64 darwin_accept(struct darwin_call *call);
s64 darwin_getsockname(struct darwin_call *call);
s64 darwin_getpeername(struct darwin_call *call);
s64 darwin_sendto(struct darwin_call *call);
s64 darwin_recvfrom(struct darwin_call *call);
s64 darwin_sendmsg(struct darwin_call *call);
s64 darwin_recvmsg(struct darwin_call *call);
s64 darwin_setsockopt(struct darwin_call *call);
s64 darwin_getsockopt(struct darwin_call *call);
s64 darwin_sendfile(struct darwin_call *call);

/* netif.c */
#ifdef CONFIG_INET
s64 darwin_netif_ioctl(struct darwin_call *call);
s64 darwin_netif_sysctl(struct darwin_call *call);
#else
static inline s64 darwin_netif_ioctl(struct darwin_call *call)
{
	return -ENOIOCTLCMD;
}

static inline s64 darwin_netif_sysctl(struct darwin_call *call)
{
	return -ENOENT;
}
#endif

/* syscalls.c */
s64 darwin_open_at(struct darwin_call *call, int dfd, u64 path, int dflags, umode_t mode);
int darwin_get_fstat(int fd, struct kstat *stat);
s64 darwin_put_stat(struct darwin_call *call, const struct kstat *stat, u64 uaddr, bool ino64);
s64 darwin_gettimeofday(struct darwin_call *call);
s64 darwin_close(struct darwin_call *call);
s64 darwin_csops(struct darwin_call *call);

/* spawn.c */
s64 darwin_posix_spawn(struct darwin_call *call);

/* shm.c */
s64 darwin_shm_open(struct darwin_call *call);
s64 darwin_shm_unlink(struct darwin_call *call);

/* sem.c */
s64 darwin_sem_open(struct darwin_call *call);
s64 darwin_sem_close(struct darwin_call *call);
s64 darwin_sem_unlink(struct darwin_call *call);
s64 darwin_sem_wait(struct darwin_call *call);
s64 darwin_sem_trywait(struct darwin_call *call);
s64 darwin_sem_post(struct darwin_call *call);

/* login.c */
void darwin_login_fork(struct task_struct *child);
s64 darwin_getlogin(struct darwin_call *call);
s64 darwin_setlogin(struct darwin_call *call);
s64 darwin_auditon(struct darwin_call *call);
s64 darwin_identitysvc(struct darwin_call *call);
s64 darwin_getauid(struct darwin_call *call);
s64 darwin_setauid(struct darwin_call *call);
s64 darwin_getaudit(struct darwin_call *call);
s64 darwin_setaudit(struct darwin_call *call);
s64 darwin_getaudit_addr(struct darwin_call *call);
s64 darwin_setaudit_addr(struct darwin_call *call);
s64 darwin_audit_session_self(struct darwin_call *call);
s64 darwin_audit_session_join(struct darwin_call *call);
s64 darwin_audit_session_port(struct darwin_call *call);
s64 darwin_fileport_makeport(struct darwin_call *call);
s64 darwin_fileport_makefd(struct darwin_call *call);

/* kqueue.c */
void darwin_kqueue_note(u32 note);
s64 darwin_kqueue(struct darwin_call *call);
s64 darwin_kevent(struct darwin_call *call);
void darwin_kqueue_fd_closed(int fd);
void darwin_kqueue_release(struct darwin_process *process);
bool is_file_kqueue(struct file *file);

/* workloop.c */
#define DARWIN_KEVENT_LIST	16	/* events that a thread of the pool starts with */
s64 darwin_kevent64(struct darwin_call *call);
s64 darwin_kevent_qos(struct darwin_call *call);
s64 darwin_kevent_id(struct darwin_call *call);
int darwin_kqueue_deliver(struct darwin_process *process, struct darwin_thread_request *request,
			  u64 changes, int nr_changes, u64 events);
void darwin_kqueue_unbind(struct darwin_process *process, struct darwin_thread_request *request);

/* Provided by the architecture */
s64 darwin_linux_syscall(bool abi32, unsigned int nr, const u64 *args);
s64 darwin_arch_fork(bool vfork);
int darwin_arch_setup_mm(void);
s64 darwin_sys_sigreturn(struct darwin_call *call);

/* Where a thread starts, with arguments in registers */
struct darwin_thread_regs {
	u64	ip;
	u64	sp;		/* top of the stack */
	u64	args[6];
	u64	data;		/* of the thread, or 0 if it gives it itself */
};

void darwin_arch_start_thread(const struct darwin_thread_regs *start, bool abi32);
u64 darwin_arch_thread_data(struct task_struct *task);
int darwin_arch_thread_state(struct task_struct *task, u32 flavor, u32 *state, u32 *count);
void darwin_arch_start_workq(struct task_struct *task, bool abi32);

/* Results of Mach traps and machine dependent calls */
#define KERN_SUCCESS		0
#define KERN_INVALID_ADDRESS	1
#define KERN_INVALID_ARGUMENT	4
#define KERN_ABORTED		14
#define KERN_OPERATION_TIMED_OUT 49

/* sysctl.c, ioctl.c and files.c */
s64 darwin_sysctl(struct darwin_call *call);
s64 darwin_sysctlbyname(struct darwin_call *call);
s64 darwin_gethostuuid(struct darwin_call *call);
int darwin_sysctl_result(struct darwin_call *call, const void *data, size_t size);
s64 darwin_ioctl(struct darwin_call *call);
bool darwin_pty_ended(int fd);
s64 darwin_getdirentries(struct darwin_call *call);
s64 darwin_getdirentries64(struct darwin_call *call);
s64 darwin_statfs(struct darwin_call *call);
s64 darwin_fstatfs(struct darwin_call *call);
s64 darwin_statfs64(struct darwin_call *call);
s64 darwin_fstatfs64(struct darwin_call *call);
s64 darwin_getfsstat(struct darwin_call *call);
s64 darwin_access_extended(struct darwin_call *call);
s64 darwin_getfsstat64(struct darwin_call *call);
s64 darwin_getattrlist(struct darwin_call *call);
s64 darwin_getattrlist_at(struct darwin_call *call, int dfd);
s64 darwin_fgetattrlist(struct darwin_call *call);
s64 darwin_setattrlist(struct darwin_call *call);
s64 darwin_setattrlist_at(struct darwin_call *call, int dfd);
s64 darwin_fsetattrlist(struct darwin_call *call);
s64 darwin_chflags(struct darwin_call *call);
s64 darwin_fchflags(struct darwin_call *call);
s64 darwin_getxattr(struct darwin_call *call);
s64 darwin_fgetxattr(struct darwin_call *call);
s64 darwin_setxattr(struct darwin_call *call);
s64 darwin_fsetxattr(struct darwin_call *call);
s64 darwin_removexattr(struct darwin_call *call);
s64 darwin_fremovexattr(struct darwin_call *call);
s64 darwin_listxattr(struct darwin_call *call);
s64 darwin_flistxattr(struct darwin_call *call);
s64 darwin_mkfifo(struct darwin_call *call);
s64 darwin_mknod(struct darwin_call *call);
s64 darwin_pathconf(struct darwin_call *call);
s64 darwin_fpathconf(struct darwin_call *call);
s64 darwin_unlink(struct darwin_call *call);
s64 darwin_delete(struct darwin_call *call);
s64 darwin_quotactl(struct darwin_call *call);
s64 darwin_proc_info(struct darwin_call *call);
s64 darwin_issetugid(struct darwin_call *call);
s64 darwin_amfi(struct darwin_call *call);
s64 darwin_stat64(struct darwin_call *call);
s64 darwin_lstat64(struct darwin_call *call);
s64 darwin_fstat64(struct darwin_call *call);
s64 darwin_chmod_extended(struct darwin_call *call);
s64 darwin_fchmod_extended(struct darwin_call *call);
s64 darwin_utimes(struct darwin_call *call);
s64 darwin_futimes(struct darwin_call *call);
int darwin_get_path(int fd, u64 uaddr);
bool darwin_has_xattrs(const struct super_block *sb);

/* Error numbers */
#define DARWIN_EAGAIN		35
#define DARWIN_ENOTSUP		45
#define DARWIN_ENOSYS		78
#define DARWIN_ELAST		107

/* open() flags */
#define DARWIN_O_ACCMODE	0x00000003
#define DARWIN_O_NONBLOCK	0x00000004
#define DARWIN_O_APPEND		0x00000008
#define DARWIN_O_SHLOCK		0x00000010
#define DARWIN_O_EXLOCK		0x00000020
#define DARWIN_O_ASYNC		0x00000040
#define DARWIN_O_SYNC		0x00000080
#define DARWIN_O_NOFOLLOW	0x00000100
#define DARWIN_O_CREAT		0x00000200
#define DARWIN_O_TRUNC		0x00000400
#define DARWIN_O_EXCL		0x00000800
#define DARWIN_O_EVTONLY	0x00008000
#define DARWIN_O_NOCTTY		0x00020000
#define DARWIN_O_DIRECTORY	0x00100000
#define DARWIN_O_SYMLINK	0x00200000
#define DARWIN_O_DSYNC		0x00400000
#define DARWIN_O_CLOEXEC	0x01000000

/* mmap() flags */
#define DARWIN_MAP_SHARED	0x0001
#define DARWIN_MAP_PRIVATE	0x0002
#define DARWIN_MAP_FIXED	0x0010
#define DARWIN_MAP_NORESERVE	0x0040
#define DARWIN_MAP_ANON		0x1000
#define DARWIN_MAP_32BIT	0x8000

/* msync() flags */
#define DARWIN_MS_ASYNC		0x0001
#define DARWIN_MS_INVALIDATE	0x0002
#define DARWIN_MS_SYNC		0x0010

/* fcntl() commands */
#define DARWIN_F_DUPFD		0
#define DARWIN_F_GETFD		1
#define DARWIN_F_SETFD		2
#define DARWIN_F_GETFL		3
#define DARWIN_F_SETFL		4
#define DARWIN_F_GETOWN		5
#define DARWIN_F_SETOWN		6
#define DARWIN_F_GETLK		7
#define DARWIN_F_SETLK		8
#define DARWIN_F_SETLKW		9
#define DARWIN_F_RDADVISE	44
#define DARWIN_F_RDAHEAD	45
#define DARWIN_F_NOCACHE	48
#define DARWIN_F_GETPATH	50
#define DARWIN_F_FULLFSYNC	51
#define DARWIN_F_ADDSIGS	59
#define DARWIN_F_ADDFILESIGS	61
#define DARWIN_F_SETNOSIGPIPE	73
#define DARWIN_F_GETNOSIGPIPE	74
#define DARWIN_F_DUPFD_CLOEXEC	67

#define DARWIN_F_RDLCK		1
#define DARWIN_F_UNLCK		2
#define DARWIN_F_WRLCK		3

/* lseek(): the last two are swapped compared with Linux */
#define DARWIN_SEEK_HOLE	3
#define DARWIN_SEEK_DATA	4

/* wait4(). The others are for waitid(). */
#define DARWIN_WNOHANG		0x01
#define DARWIN_WUNTRACED	0x02
#define DARWIN_WCONTINUED	0x10
#define DARWIN_WEXITED		0x04
#define DARWIN_WSTOPPED		0x08
#define DARWIN_WNOWAIT		0x20

/* madvise(). DONTNEED does not lose the contents, unlike the Linux one. */
#define DARWIN_MADV_NORMAL	0
#define DARWIN_MADV_WILLNEED	3
#define DARWIN_MADV_DONTNEED	4
#define DARWIN_MADV_FREE	5
#define DARWIN_MADV_FREE_REUSABLE	7
#define DARWIN_MADV_FREE_REUSE	8
#define DARWIN_MADV_CAN_REUSE	9

/* getrlimit(). The numbers before RLIMIT_AS are the Linux ones. */
#define DARWIN_RLIMIT_AS	5
#define DARWIN_RLIMIT_MEMLOCK	6
#define DARWIN_RLIMIT_NPROC	7
#define DARWIN_RLIMIT_NOFILE	8
#define DARWIN_RLIMIT_POSIX_FLAG	0x1000
#define DARWIN_RLIM_INFINITY	S64_MAX

/* Flags of statfs() */
#define DARWIN_MNT_RDONLY	0x00000001
#define DARWIN_MNT_NOEXEC	0x00000004
#define DARWIN_MNT_NOSUID	0x00000008
#define DARWIN_MNT_NODEV	0x00000010
#define DARWIN_MNT_LOCAL	0x00001000
#define DARWIN_MNT_ROOTFS	0x00004000
#define DARWIN_MNT_NOATIME	0x10000000

/* Signals */
#define DARWIN_SIGEMT		7
#define DARWIN_SIGBUS		10
#define DARWIN_SIGSYS		12
#define DARWIN_SIGURG		16
#define DARWIN_SIGSTOP		17
#define DARWIN_SIGTSTP		18
#define DARWIN_SIGCONT		19
#define DARWIN_SIGCHLD		20
#define DARWIN_SIGIO		23
#define DARWIN_SIGINFO		29
#define DARWIN_SIGUSR1		30
#define DARWIN_SIGUSR2		31
#define DARWIN_NSIG		32

#define DARWIN_SA_ONSTACK	0x0001
#define DARWIN_SA_RESTART	0x0002
#define DARWIN_SA_RESETHAND	0x0004
#define DARWIN_SA_NOCLDSTOP	0x0008
#define DARWIN_SA_NODEFER	0x0010
#define DARWIN_SA_NOCLDWAIT	0x0020
#define DARWIN_SA_SIGINFO	0x0040

#define DARWIN_SS_ONSTACK	0x0001
#define DARWIN_SS_DISABLE	0x0004
#define DARWIN_MINSIGSTKSZ	8192

#define DARWIN_SI_USER		0x10001
#define DARWIN_SI_QUEUE		0x10002
#define DARWIN_SI_TIMER		0x10003
#define DARWIN_SI_ASYNCIO	0x10004
#define DARWIN_SI_MESGQ		0x10005

#define DARWIN_SIG_BLOCK	1
#define DARWIN_SIG_UNBLOCK	2
#define DARWIN_SIG_SETMASK	3

/*
 * Structures. The 32 suffix is the i386 layout, where 64-bit integers are only
 * aligned on four bytes.
 */
struct darwin_timespec32 {
	s32	tv_sec;
	s32	tv_nsec;
};

struct darwin_timespec64 {
	s64	tv_sec;
	s64	tv_nsec;
};

struct darwin_timeval32 {
	s32	tv_sec;
	s32	tv_usec;
};

struct darwin_timeval64 {
	s64	tv_sec;
	s32	tv_usec;
	u32	pad;
};

#define FILL_TIMEVAL(dst, src) do {	\
	(dst).tv_sec = (src).tv_sec;	\
	(dst).tv_usec = (src).tv_usec;	\
} while (0)

#define DARWIN_STAT_TAIL			\
	s64	st_size;			\
	s64	st_blocks;			\
	s32	st_blksize;			\
	u32	st_flags;			\
	u32	st_gen;				\
	s32	st_lspare;			\
	s64	st_qspare[2]

/* stat(), with 32-bit inode numbers */
#define DARWIN_STAT(timespec) {			\
	s32	st_dev;				\
	u32	st_ino;				\
	u16	st_mode;			\
	u16	st_nlink;			\
	u32	st_uid;				\
	u32	st_gid;				\
	s32	st_rdev;			\
	timespec st_atimespec;			\
	timespec st_mtimespec;			\
	timespec st_ctimespec;			\
	DARWIN_STAT_TAIL;			\
}

/* stat64(), with 64-bit inode numbers and a birth time */
#define DARWIN_STAT64(timespec) {		\
	s32	st_dev;				\
	u16	st_mode;			\
	u16	st_nlink;			\
	u64	st_ino;				\
	u32	st_uid;				\
	u32	st_gid;				\
	s32	st_rdev;			\
	timespec st_atimespec;			\
	timespec st_mtimespec;			\
	timespec st_ctimespec;			\
	timespec st_birthtimespec;		\
	DARWIN_STAT_TAIL;			\
}

struct darwin_stat_ino32_i386
	DARWIN_STAT(struct darwin_timespec32) __packed __aligned(4);
struct darwin_stat_ino32_x86_64
	DARWIN_STAT(struct darwin_timespec64) __aligned(8);
struct darwin_stat_ino64_i386
	DARWIN_STAT64(struct darwin_timespec32) __packed __aligned(4);
struct darwin_stat_ino64_x86_64
	DARWIN_STAT64(struct darwin_timespec64) __aligned(8);

static_assert(sizeof(struct darwin_stat_ino32_i386) == 96);
static_assert(sizeof(struct darwin_stat_ino32_x86_64) == 120);
static_assert(sizeof(struct darwin_stat_ino64_i386) == 108);
static_assert(sizeof(struct darwin_stat_ino64_x86_64) == 144);

union darwin_stat_buf {
	struct darwin_stat_ino32_i386	ino32_i386;
	struct darwin_stat_ino32_x86_64	ino32_x86_64;
	struct darwin_stat_ino64_i386	ino64_i386;
	struct darwin_stat_ino64_x86_64	ino64_x86_64;
};

/* Numbers of ioctl(): they hold the size of the argument */
#define D_IOC(dir, group, nr, size)	((dir) | (size) << 16 | (group) << 8 | (nr))
#define D_IO(group, nr)			D_IOC(0x20000000U, group, nr, 0U)
#define D_IOR(group, nr, size)		D_IOC(0x40000000U, group, nr, (u32)(size))
#define D_IOW(group, nr, size)		D_IOC(0x80000000U, group, nr, (u32)(size))
#define D_IOWR(group, nr, size)		D_IOC(0xc0000000U, group, nr, (u32)(size))

/* Same layout for both ABIs */
struct darwin_flock {
	s64	l_start;
	s64	l_len;
	s32	l_pid;
	s16	l_type;
	s16	l_whence;
};
static_assert(sizeof(struct darwin_flock) == 24);

struct darwin_rusage32 {
	struct darwin_timeval32	ru_utime;
	struct darwin_timeval32	ru_stime;
	s32	ru_long[14];
};

struct darwin_rusage64 {
	struct darwin_timeval64	ru_utime;
	struct darwin_timeval64	ru_stime;
	s64	ru_long[14];
};

#define DARWIN_NCCS		20
#define DARWIN_VDISABLE		0xff

struct darwin_termios32 {
	u32	c_iflag;
	u32	c_oflag;
	u32	c_cflag;
	u32	c_lflag;
	u8	c_cc[DARWIN_NCCS];
	u32	c_ispeed;
	u32	c_ospeed;
};
static_assert(sizeof(struct darwin_termios32) == 44);

struct darwin_termios64 {
	u64	c_iflag;
	u64	c_oflag;
	u64	c_cflag;
	u64	c_lflag;
	u8	c_cc[DARWIN_NCCS];
	u32	pad;
	u64	c_ispeed;
	u64	c_ospeed;
};
static_assert(sizeof(struct darwin_termios64) == 72);

/* The header of directory entries, with 32-bit then 64-bit inode numbers */
struct darwin_dirent32 {
	u32	d_ino;
	u16	d_reclen;
	u8	d_type;
	u8	d_namlen;
	char	d_name[];
};
static_assert(offsetof(struct darwin_dirent32, d_name) == 8);

struct darwin_dirent64 {
	u64	d_ino;
	u64	d_seekoff;
	u16	d_reclen;
	u16	d_namlen;
	u8	d_type;
	char	d_name[];
};
static_assert(offsetof(struct darwin_dirent64, d_name) == 21);

/* statfs(). The layout with 64-bit inode numbers is the same for both ABIs. */
struct darwin_statfs64 {
	u32	f_bsize;
	s32	f_iosize;
	u64	f_blocks;
	u64	f_bfree;
	u64	f_bavail;
	u64	f_files;
	u64	f_ffree;
	s32	f_fsid[2];
	u32	f_owner;
	u32	f_type;
	u32	f_flags;
	u32	f_fssubtype;
	char	f_fstypename[16];
	char	f_mntonname[1024];
	char	f_mntfromname[1024];
	u32	f_reserved[8];
};
static_assert(sizeof(struct darwin_statfs64) == 2168);
#define DARWIN_MAXPATHLEN	1024

int darwin_put_path(const struct path *path, u64 uaddr);
int darwin_fill_statfs(struct darwin_statfs64 *out, const struct path *path);

#define DARWIN_STATFS(slong) {			\
	s16	f_otype;			\
	s16	f_oflags;			\
	slong	f_bsize __aligned(sizeof(slong)); \
	slong	f_iosize;			\
	slong	f_blocks;			\
	slong	f_bfree;			\
	slong	f_bavail;			\
	slong	f_files;			\
	slong	f_ffree;			\
	s32	f_fsid[2];			\
	u32	f_owner;			\
	s16	f_reserved1;			\
	s16	f_type;				\
	slong	f_flags;			\
	slong	f_reserved2[2];			\
	char	f_fstypename[15];		\
	char	f_mntonname[90];		\
	char	f_mntfromname[90];		\
	char	f_reserved3;			\
	slong	f_reserved4[4] __aligned(sizeof(slong)); \
}

struct darwin_statfs_i386 DARWIN_STATFS(s32);
struct darwin_statfs_x86_64 DARWIN_STATFS(s64);
static_assert(sizeof(struct darwin_statfs_i386) == 272);
static_assert(sizeof(struct darwin_statfs_x86_64) == 336);

/* sigaction(): what is passed in has a trampoline, what is returned has not */
struct darwin_sigaction_in32 {
	u32	handler;
	u32	tramp;
	u32	mask;
	s32	flags;
};

struct darwin_sigaction_in64 {
	u64	handler;
	u64	tramp;
	u32	mask;
	s32	flags;
};

struct darwin_sigaction_out32 {
	u32	handler;
	u32	mask;
	s32	flags;
};

struct darwin_sigaction_out64 {
	u64	handler;
	u32	mask;
	s32	flags;
};

struct darwin_sigaltstack32 {
	u32	sp;
	u32	size;
	s32	flags;
};

struct darwin_sigaltstack64 {
	u64	sp;
	u64	size;
	s32	flags;
	u32	pad;
};

/* kevent() */
#define DARWIN_EVFILT_READ	(-1)
#define DARWIN_EVFILT_WRITE	(-2)
#define DARWIN_EVFILT_PROC	(-5)
#define DARWIN_EVFILT_SIGNAL	(-6)
#define DARWIN_EVFILT_TIMER	(-7)
#define DARWIN_EVFILT_MACHPORT	(-8)
#define DARWIN_EVFILT_USER	(-10)
#define DARWIN_EVFILT_LAST	(-12)
/* Since OS X 10.10 */
#define DARWIN_EVFILT_MEMORYSTATUS (-14)
#define DARWIN_EVFILT_WORKLOOP	(-17)

#define DARWIN_EV_ADD		0x0001
#define DARWIN_EV_DELETE	0x0002
#define DARWIN_EV_ENABLE	0x0004
#define DARWIN_EV_DISABLE	0x0008
#define DARWIN_EV_ONESHOT	0x0010
#define DARWIN_EV_CLEAR		0x0020
#define DARWIN_EV_RECEIPT	0x0040
#define DARWIN_EV_DISPATCH	0x0080
#define DARWIN_EV_UDATA_SPECIFIC 0x0100
#define DARWIN_EV_DISPATCH2	(DARWIN_EV_DISPATCH | DARWIN_EV_UDATA_SPECIFIC)
#define DARWIN_EV_VANISHED	0x0200
#define DARWIN_EV_SYSFLAGS	0xf000
#define DARWIN_EV_ERROR		0x4000
#define DARWIN_EV_EOF		0x8000

/* EVFILT_READ and EVFILT_WRITE */
#define DARWIN_NOTE_LOWAT	0x00000001
/* EVFILT_PROC */
#define DARWIN_NOTE_EXIT	0x80000000
#define DARWIN_NOTE_FORK	0x40000000
#define DARWIN_NOTE_EXEC	0x20000000
#define DARWIN_NOTE_EXITSTATUS	0x04000000
/* EVFILT_TIMER */
#define DARWIN_NOTE_SECONDS	0x00000001
#define DARWIN_NOTE_USECONDS	0x00000002
#define DARWIN_NOTE_NSECONDS	0x00000004
#define DARWIN_NOTE_ABSOLUTE	0x00000008
#define DARWIN_NOTE_LEEWAY	0x00000010
#define DARWIN_NOTE_CONTINUOUS	0x00000080
#define DARWIN_NOTE_MACHTIME	0x00000100
/* EVFILT_USER */
#define DARWIN_NOTE_TRIGGER	0x01000000
#define DARWIN_NOTE_FFAND	0x40000000
#define DARWIN_NOTE_FFOR	0x80000000
#define DARWIN_NOTE_FFCOPY	0xc0000000
#define DARWIN_NOTE_FFCTRLMASK	0xc0000000
#define DARWIN_NOTE_FFLAGSMASK	0x00ffffff

/* Not a user space layout */
struct darwin_kevent {
	u64	ident;
	s16	filter;
	u16	flags;
	u32	fflags;
	s64	data;
	u64	udata;
	/* Since OS X 10.10 */
	u32	qos;
	u64	ext[4];
};

struct darwin_kevent32 {
	u32	ident;
	s16	filter;
	u16	flags;
	u32	fflags;
	s32	data;
	u32	udata;
};
static_assert(sizeof(struct darwin_kevent32) == 20);

struct darwin_kevent64 {
	u64	ident;
	s16	filter;
	u16	flags;
	u32	fflags;
	s64	data;
	u64	udata;
};
static_assert(sizeof(struct darwin_kevent64) == 32);

/* For kevent64(), which 32-bit programs can use as well */
struct darwin_kevent64_ext {
	u64	ident;
	s16	filter;
	u16	flags;
	u32	fflags;
	s64	data;
	u64	udata;
	u64	ext[2];
};
static_assert(sizeof(struct darwin_kevent64_ext) == 48);

struct darwin_kevent_qos {
	u64	ident;
	s16	filter;
	u16	flags;
	u32	qos;
	u64	udata;
	u32	fflags;
	u32	xflags;
	s64	data;
	u64	ext[4];
};
static_assert(sizeof(struct darwin_kevent_qos) == 72);

#define DARWIN_SIGINFO_FIELDS(ulong, slong) {	\
	s32	signo;				\
	s32	errno;				\
	s32	code;				\
	s32	pid;				\
	u32	uid;				\
	s32	status;				\
	ulong	addr;				\
	ulong	value;				\
	slong	band;				\
	ulong	pad[7];	/* the first one is the stack pointer */ \
}

union darwin_siginfo {
	struct darwin_siginfo32 DARWIN_SIGINFO_FIELDS(u32, s32) si32;
	struct darwin_siginfo64 DARWIN_SIGINFO_FIELDS(u64, s64) si64;
};
static_assert(sizeof(struct darwin_siginfo32) == 64);
static_assert(sizeof(struct darwin_siginfo64) == 104);

/* convert.c */
int darwin_errno(int linux_errno);
int darwin_to_linux_open_flags(int flags);
int linux_to_darwin_open_flags(int flags);
int darwin_to_linux_mmap_flags(int flags);
int darwin_to_linux_msync_flags(int flags);
int darwin_to_linux_signal(int sig);
int linux_to_darwin_signal(int sig);
void darwin_to_linux_sigset(sigset_t *set, u32 mask);
u32 linux_to_darwin_sigset(sigset_t *set);
int linux_to_darwin_wait_status(int status);
size_t darwin_fill_siginfo(union darwin_siginfo *out,
			   const struct kernel_siginfo *info, bool abi32,
			   unsigned long sp, unsigned long ip);
u32 darwin_dev(dev_t dev);
void linux_to_darwin_termios(struct darwin_termios64 *out,
			     const struct ktermios *in);
void darwin_to_linux_termios(struct ktermios *out,
			     const struct darwin_termios64 *in);
size_t darwin_fill_stat(union darwin_stat_buf *buf, const struct kstat *stat,
			bool abi32, bool ino64);

/* ioctl() of /dev/fsevents */
#define D_FSEVENTS_CLONE	0x80187301U
#define D_FSEVENTS_FILTER	0x800c7364U
#define D_FSEVENTS_COMPACT	0x20007365U
#define D_FSEVENTS_EXTENDED	0x20007366U

#endif /* _KERNEL_DARWIN_INTERNAL_H */
