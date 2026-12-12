// SPDX-License-Identifier: GPL-2.0
/*
 * KSU-Next <-> susfs4ksu(4.19) glue.
 *
 * The susfs userspace tool (ksu_susfs) and the KSU-Next manager talk to the
 * kernel through prctl(KERNEL_SU_OPTION, CMD_SUSFS_*, arg3, arg4, arg5).
 * Legacy KernelSU handled that inside ksu_handle_prctl(); KSU-Next dropped
 * the prctl hook entirely, so we re-expose it from the syscall entry
 * tracepoint (see hook/hook_manager.c) and forward the commands to susfs.
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/string.h>

#include "susfs_dispatch.h"

#ifdef CONFIG_KSU_SUSFS

#include <linux/susfs.h>
#include <linux/susfs_def.h>
#include "selinux/selinux.h"
#include "klog.h" // IWYU pragma: keep

bool susfs_is_current_ksu_domain(void)
{
	return is_ksu_domain();
}

/*
 * fs/namespace.c (from the 4.19 susfs patch) calls this under
 * CONFIG_KSU_SUSFS_SUS_MOUNT to decide whether it has to reorder the mnt_id of
 * a freshly cloned namespace. Legacy KernelSU answered it by comparing the
 * current SID against the cached zygote SID; KSU-Next does not cache SIDs, so
 * we fall back to the task name, which is exactly what the zygote processes
 * are called before they fork an app.
 */
bool susfs_is_current_zygote_domain(void)
{
	const char *name = current->comm;

	return !strcmp(name, "zygote") || !strcmp(name, "zygote64") ||
	       !strcmp(name, "webview_zygote") || !strcmp(name, "usap32") ||
	       !strcmp(name, "usap64");
}

/*
 * susfs only hides sus_path entries from tasks flagged with
 * TASK_STRUCT_NON_ROOT_USER_APP_PROC: fs/readdir.c does
 *     if (likely(current->susfs_task_state & TASK_STRUCT_NON_ROOT_USER_APP_PROC)
 *         && susfs_sus_ino_for_filldir64(ino))
 * except without the flag nothing is ever filtered. Legacy KernelSU set it in
 * ksu_handle_setuid() for app uids; KSU-Next has no equivalent, so we set it
 * from ksu_handle_setresuid() (see hook/setuid_hook.c).
 */
void ksu_susfs_mark_non_root_app(void)
{
	struct task_struct *tsk = current;

	task_lock(tsk);
	tsk->susfs_task_state |= TASK_STRUCT_NON_ROOT_USER_APP_PROC;
	task_unlock(tsk);
}

static bool ksu_susfs_ok(unsigned long ptr, size_t size)
{
	if (!ptr)
		return false;
	return access_ok(VERIFY_WRITE, (void __user *)ptr, size);
}

#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/path.h>

/*
 * Backported 5.9 path_umount(), brought in by
 * kernel/patches/0001-fs-namespace-add-path_umount.patch.
 */
extern int path_umount(struct path *path, int flags);

/*
 * susfs4ksu asks the KSU side to detach a mount so that it disappears from
 * /proc/self/mountinfo. Legacy KernelSU implemented this in ksu.c on top of
 * path_umount(); KSU-Next has no such helper, so we provide it here.
 *
 * path_umount() always drops the references it was given (dput() +
 * mntput_no_expire()), so the caller must not path_put() afterwards.
 */
void ksu_try_umount(const char *mnt, bool check_mnt, int flags, uid_t uid)
{
	struct path path;
	int err;

	if (!mnt || !mnt[0])
		return;

	err = kern_path(mnt, LOOKUP_FOLLOW, &path);
	if (err) {
		pr_info("susfs: try_umount(%s) kern_path -> %d\n", mnt, err);
		return;
	}

	if (path.dentry != path.mnt->mnt_root) {
		pr_info("susfs: try_umount(%s) is not a mount root\n", mnt);
		path_put(&path);
		return;
	}

	err = path_umount(&path, flags | MNT_DETACH);
	pr_info("susfs: try_umount(%s) check_mnt=%d uid=%d -> %d\n", mnt,
		check_mnt, uid, err);
}

/*
 * Defined by the 4.19 susfs patch at the tail of fs/namespace.c. It walks the
 * current mount namespace, makes every sus mount MS_PRIVATE and then asks us to
 * detach the configured try_umount entries for this uid.
 */
extern void susfs_run_try_umount_for_current_mnt_ns(void);

/*
 * Legacy KernelSU implemented this in kernel/ksu.c: susfs_run_try_umount_for_
 * current_mnt_ns() calls it right after locking/unlocking the namespace, and
 * legacy ksu_handle_setresuid() calls it for the app uid. All it has to do is
 * replay the configured try_umount list for the given uid.
 */
void susfs_try_umount_all(uid_t uid)
{
	susfs_try_umount(uid);
}
#endif /* CONFIG_KSU_SUSFS_TRY_UMOUNT */

static void ksu_susfs_reply(unsigned long err_ptr, int error)
{
	if (!ksu_susfs_ok(err_ptr, sizeof(error)))
		return;
	if (copy_to_user((void __user *)err_ptr, &error, sizeof(error)))
		pr_info("susfs: copy_to_user() failed\n");
}

#define KSU_SUSFS_ARG(cmd_name, struct_type, fn)                              \
	do {                                                                  \
		int error = 0;                                                \
		if (cmd == cmd_name) {                                        \
			if (!ksu_susfs_ok(arg3, sizeof(struct_type))) {       \
				pr_err("susfs: " #cmd_name                    \
				       " -> arg3 is not accessible\n");       \
				return 0;                                     \
			}                                                     \
			error = fn((struct_type __user *)arg3);                \
			pr_info("susfs: " #cmd_name " -> ret: %d\n", error);  \
			ksu_susfs_reply(arg5, error);                         \
			return 0;                                             \
		}                                                             \
	} while (0)

int ksu_handle_susfs_prctl(unsigned long cmd, unsigned long arg3,
			   unsigned long arg5)
{
	if (current_uid().val != 0)
		return 0;

#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	KSU_SUSFS_ARG(CMD_SUSFS_ADD_SUS_PATH, struct st_susfs_sus_path,
		      susfs_add_sus_path);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	KSU_SUSFS_ARG(CMD_SUSFS_ADD_SUS_MOUNT, struct st_susfs_sus_mount,
		      susfs_add_sus_mount);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	KSU_SUSFS_ARG(CMD_SUSFS_ADD_SUS_KSTAT, struct st_susfs_sus_kstat,
		      susfs_add_sus_kstat);
	KSU_SUSFS_ARG(CMD_SUSFS_UPDATE_SUS_KSTAT, struct st_susfs_sus_kstat,
		      susfs_update_sus_kstat);
	KSU_SUSFS_ARG(CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY,
		      struct st_susfs_sus_kstat, susfs_add_sus_kstat);
#endif
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
	KSU_SUSFS_ARG(CMD_SUSFS_ADD_TRY_UMOUNT, struct st_susfs_try_umount,
		      susfs_add_try_umount);
	if (cmd == CMD_SUSFS_RUN_UMOUNT_FOR_CURRENT_MNT_NS) {
		susfs_run_try_umount_for_current_mnt_ns();
		ksu_susfs_reply(arg5, 0);
		return 0;
	}
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	KSU_SUSFS_ARG(CMD_SUSFS_SET_UNAME, struct st_susfs_uname,
		      susfs_set_uname);
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	if (cmd == CMD_SUSFS_ENABLE_LOG) {
		if (arg3 != 0 && arg3 != 1) {
			pr_err("susfs: CMD_SUSFS_ENABLE_LOG -> arg3 can only be 0 or 1\n");
			return 0;
		}
		susfs_set_log(arg3);
		ksu_susfs_reply(arg5, 0);
		return 0;
	}
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	if (cmd == CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG) {
		int error;
		if (!ksu_susfs_ok(arg3, SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE)) {
			pr_err("susfs: CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG -> arg3 is not accessible\n");
			return 0;
		}
		error = susfs_set_cmdline_or_bootconfig((char __user *)arg3);
		pr_info("susfs: CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG -> ret: %d\n",
			error);
		ksu_susfs_reply(arg5, error);
		return 0;
	}
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	KSU_SUSFS_ARG(CMD_SUSFS_ADD_OPEN_REDIRECT,
		      struct st_susfs_open_redirect, susfs_add_open_redirect);
#endif

	/*
	 * sus_su: susfs.c needs ksu_susfs_enable_sus_su()/disable(), which only
	 * legacy KernelSU provides. KSU-Next does not, so CONFIG_KSU_SUSFS_SUS_SU
	 * stays off and we answer the query commands with the disabled state
	 * instead of leaving the whole command family unanswered (which makes the
	 * ksu_susfs tool print "operation not supported").
	 */
	if (cmd == CMD_SUSFS_SHOW_SUS_SU_WORKING_MODE) {
		int mode = 0;
		int error;
#ifdef CONFIG_KSU_SUSFS_SUS_SU
		mode = susfs_get_sus_su_working_mode();
#endif
		if (!ksu_susfs_ok(arg3, sizeof(mode))) {
			pr_err("susfs: CMD_SUSFS_SHOW_SUS_SU_WORKING_MODE -> arg3 is not accessible\n");
			return 0;
		}
		error = copy_to_user((void __user *)arg3, &mode, sizeof(mode));
		ksu_susfs_reply(arg5, error);
		return 0;
	}

	if (cmd == CMD_SUSFS_IS_SUS_SU_READY) {
		bool ready = false;
		int error;
#ifdef CONFIG_KSU_SUSFS_SUS_SU
		ready = susfs_is_sus_su_hooks_enabled;
#endif
		if (!ksu_susfs_ok(arg3, sizeof(ready))) {
			pr_err("susfs: CMD_SUSFS_IS_SUS_SU_READY -> arg3 is not accessible\n");
			return 0;
		}
		error = copy_to_user((void __user *)arg3, &ready, sizeof(ready));
		ksu_susfs_reply(arg5, error);
		return 0;
	}

	if (cmd == CMD_SUSFS_SUS_SU) {
		pr_info("susfs: CMD_SUSFS_SUS_SU -> not available on KSU-Next (no sus_su hooks)\n");
		ksu_susfs_reply(arg5, -EOPNOTSUPP);
		return 0;
	}

	if (cmd == CMD_SUSFS_SHOW_VERSION) {
		int len = strlen(SUSFS_VERSION);
		int error;
		if (!ksu_susfs_ok(arg3, len + 1)) {
			pr_err("susfs: CMD_SUSFS_SHOW_VERSION -> arg3 is not accessible\n");
			return 0;
		}
		error = copy_to_user((void __user *)arg3, (void *)SUSFS_VERSION,
				     len + 1);
		ksu_susfs_reply(arg5, error);
		return 0;
	}

	if (cmd == CMD_SUSFS_SHOW_ENABLED_FEATURES) {
		u64 features = 0;
		int error;
		if (!ksu_susfs_ok(arg3, sizeof(features))) {
			pr_err("susfs: CMD_SUSFS_SHOW_ENABLED_FEATURES -> arg3 is not accessible\n");
			return 0;
		}
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
		features |= (1 << 0);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
		features |= (1 << 1);
#endif
#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT
		features |= (1 << 2);
#endif
#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT
		features |= (1 << 3);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
		features |= (1 << 4);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_OVERLAYFS
		features |= (1 << 5);
#endif
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
		features |= (1 << 6);
#endif
#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT
		features |= (1 << 7);
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
		features |= (1 << 8);
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
		features |= (1 << 9);
#endif
#ifdef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
		features |= (1 << 10);
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
		features |= (1 << 11);
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
		features |= (1 << 12);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_SU
		features |= (1 << 13);
#endif
#ifdef CONFIG_KSU_SUSFS_HAS_MAGIC_MOUNT
		features |= (1 << 14);
#endif
		error = copy_to_user((void __user *)arg3, &features,
				     sizeof(features));
		pr_info("susfs: CMD_SUSFS_SHOW_ENABLED_FEATURES -> ret: %d\n",
			error);
		ksu_susfs_reply(arg5, error);
		return 0;
	}

	if (cmd == CMD_SUSFS_SHOW_VARIANT) {
		int len = strlen(SUSFS_VARIANT);
		int error;
		if (!ksu_susfs_ok(arg3, len + 1)) {
			pr_err("susfs: CMD_SUSFS_SHOW_VARIANT -> arg3 is not accessible\n");
			return 0;
		}
		error = copy_to_user((void __user *)arg3, (void *)SUSFS_VARIANT,
				     len + 1);
		ksu_susfs_reply(arg5, error);
		return 0;
	}

	return 0;
}

void ksu_susfs_init(void)
{
	susfs_init();
	pr_info("susfs: glue init done\n");
}

#endif /* CONFIG_KSU_SUSFS */
