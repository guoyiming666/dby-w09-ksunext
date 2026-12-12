# -*- coding: utf-8 -*-
"""Generate the KSU-Next <-> susfs glue patch from a pristine legacy clone."""
import io, os, subprocess, sys

G = r"C:\Users\Administrator\Desktop\华为鸿蒙2.0解锁\10_内核编译\ksu-legacy"
REPO = r"C:\Users\Administrator\Desktop\华为鸿蒙2.0解锁\10_内核编译\repo"
GLUE = os.path.join(REPO, "kernel", "ksu_glue")
OUT_DIR = os.path.join(REPO, "kernel", "ksu_patches")
K = os.path.join(G, "kernel")

def read(p):
    # universal newlines: worktree may be CRLF (core.autocrlf=true)
    with io.open(p, "r", encoding="utf-8", newline=None) as f:
        return f.read()

def write(p, s):
    with io.open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)

def must(cond, msg):
    if not cond:
        print("FAIL: " + msg); sys.exit(1)

# 1. copy glue sources
for name in ("susfs_dispatch.c", "susfs_dispatch.h"):
    write(os.path.join(K, "feature", name), read(os.path.join(GLUE, name)))

# 2. Kbuild
p = os.path.join(K, "Kbuild"); s = read(p)
anchor = "kernelsu-objs += feature/sucompat.o\n"
must(anchor in s, "Kbuild anchor")
s = s.replace(anchor, anchor + "kernelsu-objs += feature/susfs_dispatch.o\n", 1)
write(p, s)

# 3. Kconfig
p = os.path.join(K, "Kconfig"); s = read(p)
menu = read(os.path.join(GLUE, "susfs_kconfig.txt"))
if "KernelSU - SUSFS" not in s:
    s = s.rstrip("\n") + "\n\n" + menu
write(p, s)

# 4. hook_manager.c: include + prctl dispatch
p = os.path.join(K, "hook", "hook_manager.c"); s = read(p)
if "susfs_dispatch.h" not in s:
    inc = '#include "feature/susfs_dispatch.h"\n'
    # 顶部 include 块（hook_manager.h 之后）；不能用"最后一个 #include"，
    # 那会落进 #ifdef KSU_KPROBES_HOOK/#else 分支导致声明不可见
    anchor = '#include "hook_manager.h"\n'
    must(anchor in s, "hook_manager.c include anchor")
    s = s.replace(anchor, anchor + inc, 1)

sig = "static void ksu_sys_enter_handler(void *data, struct pt_regs *regs, long id)\n{\n"
must(sig in s, "ksu_sys_enter_handler signature")
branch = (
'\t/* susfs: legacy KernelSU exposed prctl(KERNEL_SU_OPTION, CMD_SUSFS_*) from\n'
'\t * its prctl hook; KSU-Next has none, so route it from sys_enter instead. */\n'
'#ifdef CONFIG_KSU_SUSFS\n'
'\tif (id == __NR_prctl) {\n'
'\t\tif ((unsigned long)PT_REGS_PARM1(regs) == 0xdeadbeefUL)\n'
'\t\t\tksu_handle_susfs_prctl((unsigned long)PT_REGS_PARM2(regs),\n'
'\t\t\t\t\t       (unsigned long)PT_REGS_PARM3(regs),\n'
'\t\t\t\t\t       (unsigned long)PT_REGS_PARM5(regs));\n'
'\t\treturn;\n'
'\t}\n'
'#endif\n'
)
s = s.replace(sig, sig + branch, 1)
write(p, s)

# 5. core/init.c: init call
p = os.path.join(K, "core", "init.c"); s = read(p)
if "susfs_dispatch.h" not in s:
    anchor2 = '#include <linux/workqueue.h>\n'
    must(anchor2 in s, "init.c include anchor")
    s = s.replace(anchor2, anchor2 + '#include "feature/susfs_dispatch.h"\n', 1)
anchor = "\tksu_supercalls_init();\n"
must(anchor in s, "init.c anchor")
if "ksu_susfs_init();" not in s:
    s = s.replace(anchor, anchor + "\n\tksu_susfs_init();\n", 1)
write(p, s)

# 6. rename KSU's SELinux domain / file type / LSM name.
#    Probe apps fingerprint the literal "u:r:ksu:s0" and "u:object_r:ksu_file:s0"
#    (SELinuxFS same-FD timing, per-type batch timing, policy label dump).
#    The rule text in selinux/sepolicy.c is built from these macros, so both
#    the policy and the runtime context follow the rename automatically.
p = os.path.join(K, "selinux", "selinux.h"); s = read(p)
must('#define KERNEL_SU_DOMAIN "ksu"' in s, "selinux.h KERNEL_SU_DOMAIN")
must('#define KERNEL_SU_FILE "ksu_file"' in s, "selinux.h KERNEL_SU_FILE")
s = s.replace('#define KERNEL_SU_DOMAIN "ksu"',
              '#define KERNEL_SU_DOMAIN "su_daemon"')
s = s.replace('#define KERNEL_SU_FILE "ksu_file"',
              '#define KERNEL_SU_FILE "su_helper_file"')
write(p, s)

p = os.path.join(K, "hook", "lsm_hooks.c"); s = read(p)
anchor_lsm = 'security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "ksu");'
if anchor_lsm in s:
    s = s.replace(anchor_lsm,
                  'security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "su_daemon");', 1)
    write(p, s)

# 6.5 hook/setuid_hook.c: flag plain app processes so fs/readdir.c hides sus_path.
#     susfs checks current->susfs_task_state & TASK_STRUCT_NON_ROOT_USER_APP_PROC
#     before filtering a dentry; legacy KernelSU set it in ksu_handle_setuid()
#     for app uids, KSU-Next has no such path. Mirror it in the "not allowlisted"
#     branch of ksu_handle_setresuid().
p = os.path.join(K, "hook", "setuid_hook.c"); s = read(p)
if "susfs_dispatch.h" not in s:
    anchor_inc = '#include "feature/kernel_umount.h"\n'
    must(anchor_inc in s, "setuid_hook.c include anchor")
    s = s.replace(anchor_inc, anchor_inc + '#include "feature/susfs_dispatch.h"\n', 1)
if "ksu_susfs_mark_non_root_app" not in s:
    import re as _re
    pat = r"(\n    \}\n\n    // Handle kernel umount\n)"
    rep = "\n\tksu_susfs_mark_non_root_app();\n    }\n\n    // Handle kernel umount\n"
    s, n = _re.subn(pat, rep, s, count=1)
    must(n == 1, "setuid_hook.c else-branch anchor")
write(p, s)

# 6.6 side-channel fix: is_ksu_transition() runs on EVERY setuid transition
#     (security_task_fix_setuid). Upstream does security_secid_to_secctx() ->
#     strcmp("u:r:init:s0") -> security_release_secctx() => one kmalloc/kfree and
#     one string compare per process setuid. That allocation is measurable
#     (Duck "xxksu same-FD early return" / "ksu_types timing", Maple "侧信道运行时
#     特征"). Replace with a cached sid + integer compare: normal processes pay
#     nothing but one compare.
p = os.path.join(K, "selinux", "selinux.c"); s = read(p)
OLD_FN = (
'bool __maybe_unused\n'
'is_ksu_transition(const struct task_security_struct *old_tsec,\n'
'\t\t  const struct task_security_struct *new_tsec)\n'
'{\n'
'\tstatic u32 ksu_sid;\n'
'\tchar *secdata;\n'
'\tu32 seclen;\n'
'\tbool allowed = false;\n'
'\n'
'\tif (!ksu_sid)\n'
'\t\tsecurity_secctx_to_secid(KERNEL_SU_CONTEXT,\n'
'\t\t\t\t\t strlen(KERNEL_SU_CONTEXT), &ksu_sid);\n'
'\n'
'\tif (security_secid_to_secctx(old_tsec->sid, &secdata, &seclen))\n'
'\t\treturn false;\n'
'\n'
'\tallowed = (!strcmp("u:r:init:s0", secdata) && new_tsec->sid == ksu_sid);\n'
'\tsecurity_release_secctx(secdata, seclen);\n'
'\treturn allowed;\n'
'}\n'
)
NEW_FN = (
'bool __maybe_unused\n'
'is_ksu_transition(const struct task_security_struct *old_tsec,\n'
'\t\t  const struct task_security_struct *new_tsec)\n'
'{\n'
'\tstatic u32 ksu_sid;\n'
'\tstatic u32 init_sid;\n'
'\n'
'\t/* No secid_to_secctx()/strcmp()/release here: this runs on every task\n'
'\t * setuid transition, and the per-call allocation+compare was observable\n'
'\t * as a timing side channel. Compare cached sids instead. */\n'
'\tif (!init_sid) {\n'
'\t\tif (security_secctx_to_secid("u:r:init:s0", 12, &init_sid) || !init_sid)\n'
'\t\t\tinit_sid = (u32)-1;\n'
'\t}\n'
'\n'
'\tif (old_tsec->sid != init_sid)\n'
'\t\treturn false;\n'
'\n'
'\tif (!ksu_sid)\n'
'\t\tsecurity_secctx_to_secid(KERNEL_SU_CONTEXT,\n'
'\t\t\t\t\t strlen(KERNEL_SU_CONTEXT), &ksu_sid);\n'
'\n'
'\treturn new_tsec->sid == ksu_sid;\n'
'}\n'
)
if OLD_FN in s:
    s = s.replace(OLD_FN, NEW_FN, 1)
    write(p, s)
elif NEW_FN not in s:
    must(False, "selinux.c is_ksu_transition anchor")

# 7. produce patch
subprocess.check_call(["git", "-C", G, "add", "-N",
                       "kernel/feature/susfs_dispatch.c",
                       "kernel/feature/susfs_dispatch.h"])
diff = subprocess.check_output(["git", "-C", G, "diff"], text=True, encoding="utf-8")
os.makedirs(OUT_DIR, exist_ok=True)
out = os.path.join(OUT_DIR, "80_ksu_next_susfs_glue.patch")
write(out, diff)
print("patch bytes:", len(diff))
print("files:", [l for l in diff.split("\n") if l.startswith("+++")])
