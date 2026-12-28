// SPDX-License-Identifier: GPL-2.0
/*
 * What a program keeps of its Mach ports when it starts another one. Only a
 * Mach-O program can do that: this one makes its own header, as the start of a
 * file that has everything in one segment.
 */
#define start_c mach_test_start_c
#include "mach_test.c"
#undef start_c

#define STR_(x) #x
#define STR(x) STR_(x)

#ifdef __i386__
#define PATH "/exec32"
asm(".section .macho, \"a\"\n"
    "	.long 0xfeedface, 7, 3, 2, 2, 56 + 80, 1\n"
    "	.long 1, 56, 0x45545f5f, 0x5458, 0, 0\n"	/* __TEXT */
    "	.long " STR(BASE) ", image_size, 0, image_size, 7, 7, 0, 0\n"
    /* The state of the thread has only a program counter */
    "	.long 5, 80, 1, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, _start, 0, 0, 0, 0, 0\n"
    ".previous");
#elif defined(__aarch64__)
#define PATH "/exec64"
asm(".section .macho, \"a\"\n"
    "	.long 0xfeedfacf, 0x0100000c, 0, 2, 2, 72 + 288, 1, 0\n"
    "	.long 0x19, 72, 0x45545f5f, 0x5458, 0, 0\n"
    "	.quad " STR(BASE) ", image_size, 0, image_size\n"
    "	.long 7, 7, 0, 0\n"
    "	.long 5, 288, 6, 68\n"
    "	.fill 32, 8, 0\n"
    "	.quad _start, 0\n"
    ".previous");
#else
#define PATH "/exec64"
asm(".section .macho, \"a\"\n"
    "	.long 0xfeedfacf, 0x01000007, 0x80000003, 2, 2, 72 + 184, 1, 0\n"
    "	.long 0x19, 72, 0x45545f5f, 0x5458, 0, 0\n"
    "	.quad " STR(BASE) ", image_size, 0, image_size\n"
    "	.long 7, 7, 0, 0\n"
    "	.long 5, 184, 4, 42\n"
    "	.fill 16, 8, 0\n"
    "	.quad _start\n"
    "	.fill 4, 8, 0\n"
    ".previous");
#endif

/* The program that the child starts */
static void new_program(u32 parent)
{
	const u32 *names;
	u32 port;

	/* This name existed before */
	check("exec, first name", parent >> 8 < 10, 1);
	check("exec, lookup", rpc_port(task, 3404, 0, 0, 0, 0), 0);
	names = (const u32 *)OOL_ADDRESS(&reply.body[1]);
	check("exec, registered port", names[0], parent);
	check("exec, port type", port_type(parent), TYPE(SEND));
	port = new_port();
	check("exec, new port", port_type(port), TYPE(RECEIVE));
	check("exec, tell the parent", send_simple(parent, COPY_SEND, failures ? 6 : 5, 0, 0), 0);
	do_exit(failures);
}

void start_c(void)
{
	static const char *const args[] = { PATH, 0 };
	u32 port, theirs, version, array[1];
	struct msg msg;

	variant = PATH;
#ifdef __i386__
	trap = trap_int81;
#else
	trap = UNIX_TRAP;
#endif
	start_task();
	port = bootstrap();
	if (port)
		new_program(port);

	port = new_port();
	RPC_RIGHT(task, 3214, MAKE_SEND, port, port);
	check("set bootstrap", RPC_RIGHT(task, 3410, COPY_SEND, port, 4), 0);
	array[0] = port;
	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8 | COMPLEX, .remote = task,
			    .local = reply_port, .id = 3403,
			    .body = { 1, OOL(array, 1, COPY_SEND << 16 | 2 << 24), 0, 1, 1 } };
	check("ports_register", mach_msg(&msg, SEND_MSG | RCV_MSG, 40 + 4 * OOL_WORDS,
					 sizeof(msg), reply_port, 0), 0);
	check("ports_register, result", msg.body[2], 0);

	if (!do_fork()) {
		start_task();
		theirs = new_port();
		new_semaphore(0);
		msg = (struct msg){ .bits = COMPLEX | COPY_SEND, .remote = bootstrap(), .id = 1,
				    .body = { 1, theirs, 0, MAKE_SEND << 16 } };
		mach_msg(&msg, SEND_MSG, 40, 0, 0, 0);
		msleep(100);
		UNIX(59, P(PATH), P(args), P(&args[1]));
		do_exit(100);
	}
	check("message before exec", receive(port, RCV_TIMEOUT | RCV_AUDIT, sizeof(in), 5000), 0);
	version = PID_VERSION;
	check("version of the pid", version && version != (RPC(task, 3405, 15, 8) ?: RESULT(8)), 1);
	theirs = in.body[1];
	check("port of the child", port_type(theirs), TYPE(SEND));
	check("message after exec", receive(port, RCV_TIMEOUT | RCV_AUDIT, sizeof(in), 5000), 0);
	check("version of the pid after exec", PID_VERSION != version, 1);
	check("message after exec, id", in.id, 5);
	check("port from before exec", port_type(theirs), TYPE(DEAD_NAME));
	check("exit of the child", wait_for(-1), 0);

	/* Nothing is left of the child: only the rights of this task */
	RPC_RIGHT(task, 3410, COPY_SEND, 0, 4);
	msg = (struct msg){ .bits = COPY_SEND | MAKE_SEND_ONCE << 8 | COMPLEX, .remote = task,
			    .local = reply_port, .id = 3403,
			    .body = { 1, OOL(array, 0, COPY_SEND << 16 | 2 << 24), 0, 1, 0 } };
	mach_msg(&msg, SEND_MSG | RCV_MSG, 40 + 4 * OOL_WORDS, sizeof(msg), reply_port, 0);
	RPC(task, 3206, port);
	request(port, 70, 0, port);
	check("no senders after exit", receive(port, RCV_TIMEOUT, sizeof(in), 1000), 0);
	check("no senders after exit, id", in.id, 70);
	do_exit(failures ? 1 : 0);
}
