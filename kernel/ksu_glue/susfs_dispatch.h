/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_SUSFS_DISPATCH_H
#define __KSU_SUSFS_DISPATCH_H

#ifdef CONFIG_KSU_SUSFS
/* prctl(KERNEL_SU_OPTION, cmd, arg3, arg4, arg5) -> susfs */
int ksu_handle_susfs_prctl(unsigned long cmd, unsigned long arg3,
			   unsigned long arg5);
void ksu_susfs_init(void);
/* mark current task as a plain (non-root, non-allowlisted) app process so that
 * fs/readdir.c hides sus_path entries from it */
void ksu_susfs_mark_non_root_app(void);
#else
static inline int ksu_handle_susfs_prctl(unsigned long cmd, unsigned long arg3,
					 unsigned long arg5)
{
	return 0;
}
static inline void ksu_susfs_init(void)
{
}
static inline void ksu_susfs_mark_non_root_app(void)
{
}
#endif

#endif /* __KSU_SUSFS_DISPATCH_H */
