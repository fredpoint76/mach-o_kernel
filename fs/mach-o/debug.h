#ifndef  _MACHO_DEBUG_H
# define _MACHO_DEBUG_H 1

# include <linux/kernel.h>	/* For printk()	*/

extern bool macho_debug;	/* "debug" module parameter */

# define macho_dbg(x, args...) do {					\
	if (macho_debug)						\
		printk(KERN_DEBUG "binfmt_mach-o: " x, ##args);		\
} while (0)

#endif /* not _MACHO_DEBUG_H */
