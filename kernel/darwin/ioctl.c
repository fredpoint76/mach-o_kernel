// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin ioctl(): terminals and the calls that work on any descriptor. The ones
 * about network interfaces are in netif.c.
 *
 * As on the BSDs, the number holds the size of the argument, so that it is not
 * the same for i386 and x86_64 when the structure is not.
 */
#include <linux/array_size.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/major.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/sockios.h>
#include <linux/termios.h>
#include <linux/tty.h>
#include <linux/tty_driver.h>
#include <linux/uaccess.h>

#include <asm/darwin.h>

#include "../../drivers/tty/tty.h"
#include "internal.h"

/* What does not depend on the ABI. The arguments have the same layout. */
static const struct {
	u32 darwin;
	u32 native;
	s32 arg;	/* what to pass when there is no argument on Darwin */
} same_arg[] = {
	{ D_IO('f', 1),		FIOCLEX },
	{ D_IO('f', 2),		FIONCLEX },
	{ D_IOR('f', 127, 4),	FIONREAD },
	{ D_IOW('f', 126, 4),	FIONBIO },
	{ D_IOW('f', 125, 4),	FIOASYNC },
	{ D_IOW('f', 124, 4),	FIOSETOWN },
	{ D_IOR('f', 123, 4),	FIOGETOWN },
	{ D_IOR('s', 7, 4),	SIOCATMARK },
	{ D_IO('t', 13),	TIOCEXCL },
	{ D_IO('t', 14),	TIOCNXCL },
	{ D_IO('t', 94),	TCSBRK, 1 },	/* TIOCDRAIN */
	{ D_IO('t', 97),	TIOCSCTTY },
	{ D_IOW('t', 103, 8),	TIOCSWINSZ },
	{ D_IOR('t', 104, 8),	TIOCGWINSZ },
	/* The modem bits are the same ones */
	{ D_IOR('t', 106, 4),	TIOCMGET },
	{ D_IOW('t', 107, 4),	TIOCMBIC },
	{ D_IOW('t', 108, 4),	TIOCMBIS },
	{ D_IOW('t', 109, 4),	TIOCMSET },
	{ D_IO('t', 110),	TCXONC, TCOON },	/* TIOCSTART */
	{ D_IO('t', 111),	TCXONC, TCOOFF },	/* TIOCSTOP */
	{ D_IOW('t', 112, 4),	TIOCPKT },
	{ D_IOW('t', 114, 1),	TIOCSTI },
	{ D_IOR('t', 115, 4),	TIOCOUTQ },
	{ D_IOW('t', 118, 4),	TIOCSPGRP },
	{ D_IOR('t', 119, 4),	TIOCGPGRP },
	{ D_IO('t', 122),	TIOCCBRK },
	{ D_IO('t', 123),	TIOCSBRK },
};

#define D_TIOCFLUSH		D_IOW('t', 16, 4)
#define D_FREAD			1
#define D_FWRITE		2

#define D_TIOCNOTTY		D_IO('t', 113)
#define D_TIOCPTYUNLK		D_IO('t', 82)
#define D_TIOCPTYGNAME		D_IOR('t', 83, 128)
#define D_TIOCPTYGRANT		D_IO('t', 84)

#define D_FIODTYPE		D_IOR('f', 122, 4)
#define D_DISK			2
#define D_TTY			3

#define D_TIOCGETA		19
#define D_TIOCSETA		20
#define D_TIOCSETAW		21
#define D_TIOCSETAF		22

static s64 linux_ioctl(struct darwin_call *call, unsigned int cmd, u64 arg)
{
	call->args[1] = cmd;
	call->args[2] = arg;
	if (call->abi32)
		return darwin_linux_syscall(true, DARWIN_NR32(ioctl), call->args);
	return darwin_linux_syscall(false, DARWIN_NR64(ioctl), call->args);
}

static s64 tty_flush(struct darwin_call *call)
{
	int which;

	if (get_user(which, (int __user *)(unsigned long)call->args[2]))
		return -EFAULT;

	switch (which & (D_FREAD | D_FWRITE)) {
	case D_FREAD:
		return linux_ioctl(call, TCFLSH, TCIFLUSH);
	case D_FWRITE:
		return linux_ioctl(call, TCFLSH, TCOFLUSH);
	}
	return linux_ioctl(call, TCFLSH, TCIOFLUSH);
}

static s64 get_termios(struct tty_struct *tty, struct darwin_call *call)
{
	void __user *uaddr = (void __user *)(unsigned long)call->args[2];
	struct darwin_termios64 t64;
	struct darwin_termios32 t32;
	struct ktermios kterm;

	down_read(&tty->termios_rwsem);
	kterm = tty->termios;
	up_read(&tty->termios_rwsem);

	linux_to_darwin_termios(&t64, &kterm);
	if (!call->abi32)
		return copy_to_user(uaddr, &t64, sizeof(t64)) ? -EFAULT : 0;

	t32 = (struct darwin_termios32){
		.c_iflag = t64.c_iflag,
		.c_oflag = t64.c_oflag,
		.c_cflag = t64.c_cflag,
		.c_lflag = t64.c_lflag,
		.c_ispeed = t64.c_ispeed,
		.c_ospeed = t64.c_ospeed,
	};
	memcpy(t32.c_cc, t64.c_cc, sizeof(t32.c_cc));
	return copy_to_user(uaddr, &t32, sizeof(t32)) ? -EFAULT : 0;
}

static s64 set_termios(struct tty_struct *tty, struct darwin_call *call, int nr)
{
	void __user *uaddr = (void __user *)(unsigned long)call->args[2];
	struct darwin_termios64 t64 = {};
	struct darwin_termios32 t32;
	struct ktermios kterm;
	int ret;

	if (call->abi32) {
		if (copy_from_user(&t32, uaddr, sizeof(t32)))
			return -EFAULT;
		t64.c_iflag = t32.c_iflag;
		t64.c_oflag = t32.c_oflag;
		t64.c_cflag = t32.c_cflag;
		t64.c_lflag = t32.c_lflag;
		t64.c_ispeed = t32.c_ispeed;
		t64.c_ospeed = t32.c_ospeed;
		memcpy(t64.c_cc, t32.c_cc, sizeof(t64.c_cc));
	} else if (copy_from_user(&t64, uaddr, sizeof(t64))) {
		return -EFAULT;
	}

	ret = tty_check_change(tty);
	if (ret)
		return ret;

	if (nr != D_TIOCSETA) {
		tty_wait_until_sent(tty, 0);
		if (signal_pending(current))
			return -ERESTARTSYS;
	}
	if (nr == D_TIOCSETAF) {
		ret = tty_perform_flush(tty, TCIFLUSH);
		if (ret)
			return ret;
	}

	/* Keep the settings that Darwin does not have */
	down_read(&tty->termios_rwsem);
	kterm = tty->termios;
	up_read(&tty->termios_rwsem);
	darwin_to_linux_termios(&kterm, &t64);
	return tty_set_termios(tty, &kterm);
}

/* The terminal of an open file, or NULL */
static struct tty_struct *file_tty_struct(struct file *file)
{
	if (!IS_ENABLED(CONFIG_TTY) || file->f_op->unlocked_ioctl != tty_ioctl)
		return NULL;
	return ((struct tty_file_private *)file->private_data)->tty;
}

/* stdio asks whether something is a terminal before the first line of the output */
static s64 device_type(struct darwin_call *call)
{
	CLASS(fd, f)(call->args[0]);
	int type = 0;
	umode_t mode;

	if (fd_empty(f))
		return -EBADF;
	mode = file_inode(fd_file(f))->i_mode;
	if (S_ISBLK(mode))
		type = D_DISK;
	else if (!S_ISCHR(mode))
		return -ENOTTY;
	else if (file_tty_struct(fd_file(f)))
		type = D_TTY;
	return put_user(type, (int __user *)(unsigned long)call->args[2]);
}

/* Whether this is what opening /dev/ptmx gives */
static bool is_ptmx(const struct tty_struct *tty)
{
	return tty && tty->driver->type == TTY_DRIVER_TYPE_PTY &&
	       tty->driver->major == UNIX98_PTY_MASTER_MAJOR;
}

/*
 * grantpt(), unlockpt() and ptsname(), on the master of a pseudo-terminal.
 *
 * The slaves are /dev/ttysNNN in XNU, and those of devpts here.
 */
static s64 ptmx_ioctl(struct darwin_call *call, u32 cmd)
{
	struct tty_struct *tty;
	char name[128] = {};

	CLASS(fd, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	tty = file_tty_struct(fd_file(f));
	if (!is_ptmx(tty))
		return -ENOTTY;

	switch (cmd) {
	case D_TIOCPTYGRANT:
		/* devpts has given the slave to who opened the master */
		return 0;
	case D_TIOCPTYUNLK:
		clear_bit(TTY_PTY_LOCK, &tty->flags);
		return 0;
	default:
		snprintf(name, sizeof(name), "/dev/pts/%d", tty->index);
		return copy_to_user((void __user *)(unsigned long)call->args[2],
				    name, sizeof(name)) ? -EFAULT : 0;
	}
}

/*
 * Whether a read() that fails with EIO is at the end of what a pseudo-terminal
 * had to say, because its slave is closed. XNU returns 0 there.
 */
bool darwin_pty_ended(int fd)
{
	struct tty_struct *tty;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return false;
	tty = file_tty_struct(fd_file(f));
	return is_ptmx(tty) && test_bit(TTY_OTHER_CLOSED, &tty->flags);
}

/* The leader of a session cannot give up its terminal */
static s64 give_up_tty(struct darwin_call *call)
{
	if (current->signal->leader) {
		CLASS(fd, f)(call->args[0]);

		if (!fd_empty(f) && file_tty_struct(fd_file(f)))
			return -EINVAL;
	}
	return linux_ioctl(call, TIOCNOTTY, 0);
}

/* Libc uses the first of these for isatty() */
static s64 termios_ioctl(struct darwin_call *call, int nr)
{
	struct tty_struct *tty;
	struct file *file;
	int ret;

	CLASS(fd, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);

	ret = security_file_ioctl(file, nr == D_TIOCGETA ? TCGETS : TCSETS,
				  call->args[2]);
	if (ret)
		return ret;

	tty = file_tty_struct(file);
	if (!tty)
		return -ENOTTY;
	if (tty->driver->type == TTY_DRIVER_TYPE_PTY &&
	    tty->driver->subtype == PTY_TYPE_MASTER)
		tty = tty->link;

	return nr == D_TIOCGETA ? get_termios(tty, call) : set_termios(tty, call, nr);
}

s64 darwin_ioctl(struct darwin_call *call)
{
	size_t termios_size = call->abi32 ? sizeof(struct darwin_termios32) :
					    sizeof(struct darwin_termios64);
	u32 cmd = call->args[1];

	for (int i = 0; i < ARRAY_SIZE(same_arg); i++) {
		if (same_arg[i].darwin != cmd)
			continue;
		if (cmd & 0x20000000U)
			call->args[2] = same_arg[i].arg;
		return linux_ioctl(call, same_arg[i].native, call->args[2]);
	}

	switch (cmd) {
	case D_TIOCFLUSH:
		return tty_flush(call);
	case D_TIOCNOTTY:
		return give_up_tty(call);
	case D_TIOCPTYGRANT:
	case D_TIOCPTYUNLK:
	case D_TIOCPTYGNAME:
		return ptmx_ioctl(call, cmd);
	case D_FSEVENTS_CLONE:
	case D_FSEVENTS_FILTER:
	case D_FSEVENTS_COMPACT:
	case D_FSEVENTS_EXTENDED:
		/* See fsevents.c */
		return linux_ioctl(call, cmd, call->args[2]);
	case D_FIODTYPE:
		if (DARWIN_MACOS11)
			return device_type(call);
		break;
	}
	if (cmd == D_IOR('t', D_TIOCGETA, termios_size))
		return termios_ioctl(call, D_TIOCGETA);
	for (int nr = D_TIOCSETA; nr <= D_TIOCSETAF; nr++)
		if (cmd == D_IOW('t', nr, termios_size))
			return termios_ioctl(call, nr);

	if ((cmd >> 8 & 0xff) == 'i') {
		s64 ret = darwin_netif_ioctl(call);

		if (ret != -ENOIOCTLCMD)
			return ret;
	}

	/* A descriptor that is not open comes before an unknown number */
	CLASS(fd_raw, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	pr_debug_ratelimited("%s[%d]: Darwin ioctl %#x is missing\n",
			     current->comm, task_pid_nr(current), cmd);
	return -ENOTTY;
}
