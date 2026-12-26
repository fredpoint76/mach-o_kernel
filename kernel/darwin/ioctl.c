// SPDX-License-Identifier: GPL-2.0
/*
 * Darwin ioctl(): terminals and the calls that work on any descriptor.
 *
 * As on the BSDs, the number holds the size of the argument, so that it is not
 * the same for i386 and x86_64 when the structure is not.
 */
#include <linux/array_size.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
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

#define D_IOC(dir, group, nr, size)	((dir) | (size) << 16 | (group) << 8 | (nr))
#define D_IO(group, nr)			D_IOC(0x20000000U, group, nr, 0U)
#define D_IOR(group, nr, size)		D_IOC(0x40000000U, group, nr, (u32)(size))
#define D_IOW(group, nr, size)		D_IOC(0x80000000U, group, nr, (u32)(size))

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
	{ D_IO('t', 113),	TIOCNOTTY },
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

	if (!IS_ENABLED(CONFIG_TTY) || file->f_op->unlocked_ioctl != tty_ioctl)
		return -ENOTTY;
	tty = ((struct tty_file_private *)file->private_data)->tty;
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

	if (cmd == D_TIOCFLUSH)
		return tty_flush(call);
	if (cmd == D_IOR('t', D_TIOCGETA, termios_size))
		return termios_ioctl(call, D_TIOCGETA);
	for (int nr = D_TIOCSETA; nr <= D_TIOCSETAF; nr++)
		if (cmd == D_IOW('t', nr, termios_size))
			return termios_ioctl(call, nr);

	/* A descriptor that is not open comes before an unknown number */
	CLASS(fd_raw, f)(call->args[0]);
	if (fd_empty(f))
		return -EBADF;
	pr_debug_ratelimited("%s[%d]: Darwin ioctl %#x is missing\n",
			     current->comm, task_pid_nr(current), cmd);
	return -ENOTTY;
}
