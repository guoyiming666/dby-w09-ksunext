/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_SUSFS_DISPATCH_H
#define __KSU_SUSFS_DISPATCH_H

#ifdef CONFIG_KSU_SUSFS
/* prctl(KERNEL_SU_OPTION, cmd, arg3, arg4, arg5) -> susfs */
int ksu_handle_susfs_prctl(unsigned long cmd, unsigned long arg3,
			   unsigned long arg5);
void ksu_susfs_init(void);
#else
static inline int ksu_handle_susfs_prctl(unsigned long cmd, unsigned long arg3,
					 unsigned long arg5)
{
	return 0;
}
static inline void ksu_susfs_init(void)
{
}
#endif

#endif /* __KSU_SUSFS_DISPATCH_H */
