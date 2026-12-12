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
if '#define KERNEL_SU_DOMAIN "ksu"' in s or '#define KERNEL_SU_FILE "ksu_file"' in s:
    must('#define KERNEL_SU_DOMAIN "ksu"' in s, "selinux.h KERNEL_SU_DOMAIN")
    must('#define KERNEL_SU_FILE "ksu_file"' in s, "selinux.h KERNEL_SU_FILE")
    s = s.replace('#define KERNEL_SU_DOMAIN "ksu"',
                  '#define KERNEL_SU_DOMAIN "su_daemon"')
    s = s.replace('#define KERNEL_SU_FILE "ksu_file"',
                  '#define KERNEL_SU_FILE "su_helper_file"')
    write(p, s)
else:
    must('#define KERNEL_SU_DOMAIN "su_daemon"' in s, "selinux.h renamed domain")
    must('#define KERNEL_SU_FILE "su_helper_file"' in s, "selinux.h renamed file ctx")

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

# 6.7 hybrid hook: keep the kprobes/tracepoint path for prctl + setresuid (it is
#     the only place the supercall and the app marking live), and let it also keep
#     serving the per-exec syscalls UNTIL the sys_call_table hook has really taken
#     over at runtime (ksu_sth_active). Rationale: a kretprobe entry/exit on every
#     exec is what a timing probe can feel, so exec should eventually run through
#     the plain table wrapper -- but a previous attempt wrapped the tracepoint
#     su_compat block in `#ifndef KSU_SYSCALL_TABLE_HOOK`, and when the table patch
#     silently failed at boot nobody handled execve, so `su` disappeared entirely.
#     Kconfig gates the two schemes with a `choice`, so first turn it into two
#     independent bools.
p = os.path.join(K, "Kconfig"); s = read(p)
OLD_CHOICE = ('choice\n'
              '\tprompt "KernelSU dynamic hook mode"\n'
              '\tdepends on KSU && !KSU_MANUAL_HOOK\n'
              '\tdefault KSU_KPROBES_HOOK\n')
NEW_CHOICE = 'if KSU && !KSU_MANUAL_HOOK\n'
if OLD_CHOICE in s:
    s = s.replace(OLD_CHOICE, NEW_CHOICE, 1)
    must('\nendchoice\n' in s, "Kconfig endchoice")
    s = s.replace('\nendchoice\n', '\nendif # KSU && !KSU_MANUAL_HOOK\n', 1)
    write(p, s)
else:
    must(NEW_CHOICE in s, "Kconfig hook mode choice anchor")

p = os.path.join(K, "hook", "hook_manager.c"); s = read(p)
if "hook/syscall_table_hook.h" not in s:
    anchor_h = '#include "hook_manager.h"\n'
    must(anchor_h in s, "hook_manager.c hook_manager.h include")
    s = s.replace(anchor_h, anchor_h + '#include "hook/syscall_table_hook.h"\n', 1)

# The tracepoint su_compat block stays compiled in, but yields at RUNTIME once
# the table hook has really taken over (ksu_sth_active). Never gate this with a
# compile-time #ifdef: if the table patch fails at boot, su must still work.
HEAD_OLD = '\t\tif (ksu_su_compat_enabled) {\n'
HEAD_NEW = '\t\tif (ksu_su_compat_enabled && !ksu_sth_active) {\n'
if HEAD_OLD in s:
    must(s.count(HEAD_OLD) == 1, "hook_manager.c su_compat block anchor")
    s = s.replace(HEAD_OLD, HEAD_NEW, 1)
else:
    must(HEAD_NEW in s, "hook_manager.c su_compat runtime gate")

# 进入 init 的 pr_err 标记：pr_info 在部分华为内核日志通道里会被吞，
# 用 pr_err 保证不管走哪个分支都能在 dmesg 看到。
ENTRY_OLD = '\tpr_info("hook_manager: ksu_hook_manager_init called\\n");\n'
ENTRY_NEW = ('\tpr_err("hybridglue: hook manager init entered\\n");\n')
if ENTRY_NEW not in s:
    must(ENTRY_OLD in s, "hook_manager.c init entry anchor")
    s = s.replace(ENTRY_OLD, ENTRY_OLD + ENTRY_NEW, 1)

INIT_TAIL = ('\tksu_setuid_hook_init();\n'
             '\tksu_sucompat_init();\n'
             '\tksu_avc_spoof_init();\n')
# 无条件调用：不依赖 KSU_SYSCALL_TABLE_HOOK 宏是否可见（宏由 kernel/Kbuild 的
# ccflags-y 提供，一旦作用域有偏差调用点就会被裁掉，表现为"代码在、init 不跑"）。
INIT_MARK = '/* hybridglue: table hook call */\n'
INIT_CALL = ('\tksu_syscall_table_hook_init();\n'
             '\tpr_err("hybridglue: table hook call returned\\n");\n')
GATED_BLOCK = (INIT_TAIL + '#ifdef KSU_SYSCALL_TABLE_HOOK\n' +
               '\tksu_syscall_table_hook_init();\n#endif\n')
if GATED_BLOCK in s:
    # 先前的编译期门控版本（含重复运行留下的残留），原地换成无条件调用
    s = s.replace(GATED_BLOCK, INIT_TAIL + INIT_MARK + INIT_CALL, 1)
elif INIT_MARK not in s:
    must(INIT_TAIL in s, "hook_manager.c init tail anchor")
    s = s.replace(INIT_TAIL, INIT_TAIL + INIT_MARK + INIT_CALL, 1)

EXIT_ANCHOR = ('\tdestroy_kretprobe(&syscall_regfunc_rp);\n'
               '\tdestroy_kretprobe(&syscall_unregfunc_rp);\n'
               '#endif\n')
EXIT_MARK = EXIT_ANCHOR + '#ifdef KSU_SYSCALL_TABLE_HOOK\n'
if EXIT_MARK not in s:
    must(EXIT_ANCHOR in s, "hook_manager.c kretprobe destroy anchor")
    s = s.replace(EXIT_ANCHOR,
                  EXIT_ANCHOR + '#ifdef KSU_SYSCALL_TABLE_HOOK\n'
                  '\tksu_syscall_table_hook_exit();\n'
                  '#endif\n', 1)
write(p, s)

# table wrappers must honour the su_compat feature switch
p = os.path.join(K, "hook", "syscall_table_hook.c"); s = read(p)
PAIRS = [
    ('\t} else {\n\t\tksu_handle_execve_sucompat(filename_user, __NR_execve, regs);\n\t}\n',
     '\t} else if (ksu_su_compat_enabled) {\n\t\tksu_handle_execve_sucompat(filename_user, __NR_execve, regs);\n\t}\n'),
    ('\t\t} else {\n\t\t\tksu_handle_execveat_sucompat_user(filename_user,\n\t\t\t\t\t\t\t  __NR_execveat, regs);\n\t\t}\n',
     '\t\t} else if (ksu_su_compat_enabled) {\n\t\t\tksu_handle_execveat_sucompat_user(filename_user,\n\t\t\t\t\t\t\t  __NR_execveat, regs);\n\t\t}\n'),
]
for old, new in PAIRS:
    if old in s:
        s = s.replace(old, new, 1)
    else:
        must(new in s, "syscall_table_hook execve gate anchor")
GATES = [
    ('\tksu_handle_faccessat(dfd, filename_user, mode, NULL);\n',
     '\tif (ksu_su_compat_enabled)\n\t\tksu_handle_faccessat(dfd, filename_user, mode, NULL);\n'),
    ('\tksu_handle_stat(dfd, filename_user, flags);\n',
     '\tif (ksu_su_compat_enabled)\n\t\tksu_handle_stat(dfd, filename_user, flags);\n'),
]
for old, new in GATES:
    if old in s:
        s = s.replace(old, new, 1)
    else:
        must(new in s, "syscall_table_hook stat/faccessat gate anchor")
write(p, s)

# 6.8 Runtime takeover flag + write-back verification.
# Why: a compile-time gate (#ifndef KSU_SYSCALL_TABLE_HOOK around the tracepoint
# su_compat block) removed the fallback, so when sys_call_table resolution or the
# text patch did not really work the execve path was handled by nobody and `su`
# vanished. The flag below is set only after the sys_call_table slot is read back
# and really points at our wrapper, so the tracepoint keeps serving execve until
# then.
p = os.path.join(K, "hook", "syscall_table_hook.c"); s = read(p)

OLD_REC = '''static void ksu_sth_record(int nr, ksu_syscall_fn_t orig)
{
	int i;
	for (i = 0; i < ksu_sth_count; i++) {
		if (ksu_sth_entries[i].nr == nr)
			return;
	}
	if (ksu_sth_count >= KSU_STH_MAX_HOOKS) {
		pr_err("sth: entry table full, cannot track syscall %d\\n", nr);
		return;
	}'''
NEW_REC = '''static int ksu_sth_record(int nr, ksu_syscall_fn_t orig)
{
	int i;
	for (i = 0; i < ksu_sth_count; i++) {
		if (ksu_sth_entries[i].nr == nr)
			return 0;
	}
	if (ksu_sth_count >= KSU_STH_MAX_HOOKS) {
		pr_err("sth: entry table full, cannot track syscall %d\\n", nr);
		return -ENOMEM;
	}'''
if OLD_REC in s:
    s = s.replace(OLD_REC, NEW_REC, 1)
else:
    must('static int ksu_sth_record(int nr' in s, "syscall_table_hook.c record proto")

OLD_REC_TAIL = '''	ksu_sth_entries[ksu_sth_count].wrapper = NULL;
	ksu_sth_count++;
}'''
NEW_REC_TAIL = '''	ksu_sth_entries[ksu_sth_count].wrapper = NULL;
	ksu_sth_count++;
	return 0;
}'''
if OLD_REC_TAIL in s:
    s = s.replace(OLD_REC_TAIL, NEW_REC_TAIL, 1)
else:
    must('return 0;\n}\n\n// init exec tracker' in s, "syscall_table_hook.c record tail")

GLOB_OLD = 'static int ksu_sth_count = 0;\n'
if 'bool ksu_sth_active' not in s:
    must(GLOB_OLD in s, "syscall_table_hook.c count global")
    s = s.replace(GLOB_OLD, GLOB_OLD + '\n// true only when the sys_call_table slot for execve was patched AND\n// read back as our wrapper; hook_manager.c yields to this at runtime.\nbool ksu_sth_active = false;\n', 1)

LOOP_OLD = '''		ksu_sth_record(hooks[i].nr, orig);
		if (!ksu_sth_patch(hooks[i].nr, hooks[i].wrapper))
			patched++;'''
LOOP_NEW = '''		if (ksu_sth_record(hooks[i].nr, orig))
			continue;
		if (ksu_sth_patch(hooks[i].nr, hooks[i].wrapper))
			continue;
		if (READ_ONCE(ksu_sth_syscall_table[hooks[i].nr]) ==
		    hooks[i].wrapper)
			patched++;
		else
			pr_err("sth: syscall %d write-back mismatch, not hooked\\n",
			       hooks[i].nr);'''
if LOOP_OLD in s:
    s = s.replace(LOOP_OLD, LOOP_NEW, 1)
else:
    must('write-back mismatch' in s, "syscall_table_hook.c patch loop")

ACT_OLD = '''	mutex_unlock(&ksu_sth_lock);

	pr_info("sth: %d/%ld syscalls hooked\\n", patched,
		(long)ARRAY_SIZE(hooks));'''
ACT_NEW = '''	mutex_unlock(&ksu_sth_lock);

	// Take over execve from the tracepoint only if the slot really reads back
	// as our wrapper. Otherwise the tracepoint keeps handling su_compat, which
	// is what keeps `su` alive when the text patch silently did nothing.
	ksu_sth_active = ksu_sth_syscall_table && ksu_sth_get_orig(__NR_execve) &&
			 READ_ONCE(ksu_sth_syscall_table[__NR_execve]) ==
				 ksu_sth_execve;
	pr_info("sth: active=%d\\n", (int)ksu_sth_active);

	pr_info("sth: %d/%ld syscalls hooked\\n", patched,
		(long)ARRAY_SIZE(hooks));'''
if ACT_OLD in s:
    s = s.replace(ACT_OLD, ACT_NEW, 1)
else:
    must('sth: active=%d' in s, "syscall_table_hook.c active assignment")

EXIT_OLD = '''void __exit ksu_syscall_table_hook_exit(void)
{
	int i;

	if (!ksu_sth_syscall_table)
		return;
'''
EXIT_NEW = '''void __exit ksu_syscall_table_hook_exit(void)
{
	int i;

	ksu_sth_active = false;

	if (!ksu_sth_syscall_table)
		return;
'''
if EXIT_OLD in s:
    s = s.replace(EXIT_OLD, EXIT_NEW, 1)
else:
    must('ksu_sth_active = false;\n\n\tif (!ksu_sth_syscall_table)' in s, "syscall_table_hook.c exit flag")

STUB_OLD = '''#include "hook/syscall_table_hook.h"

void __init ksu_syscall_table_hook_init(void)
{
}
'''
STUB_NEW = '''#include "hook/syscall_table_hook.h"

// The tracepoint path reads this unconditionally, so the symbol must exist in
// both configurations.
bool ksu_sth_active = false;

void __init ksu_syscall_table_hook_init(void)
{
}
'''
if STUB_OLD in s:
    s = s.replace(STUB_OLD, STUB_NEW, 1)
else:
    # 树里可能已经带过 STUB_NEW（含 init_ran 标记），两种形态都算通过
    must(('bool ksu_sth_active = false;\n\nvoid __init' in s) or
         ('bool ksu_sth_active = false;\nint ksu_sth_init_ran;\n' in s) or
         ('ksu_sth_init_ran = 1;' in s),
         "syscall_table_hook.c stub flag")
write(p, s)

# header: export the flag
p = os.path.join(K, "hook", "syscall_table_hook.h"); s = read(p)
H_OLD = 'void __init ksu_syscall_table_hook_init(void);\n'
must(H_OLD in s, "syscall_table_hook.h init decl")
if 'extern bool ksu_sth_active' not in s:
    s = s.replace(H_OLD,
                  '// set only after the execve slot is verified to point at our wrapper\n'
                  'extern bool ksu_sth_active;\n\n' + H_OLD, 1)
    if '#include <linux/types.h>' not in s:
        s = s.replace('#include <linux/init.h>\n',
                      '#include <linux/init.h>\n#include <linux/types.h>\n', 1)
        must('#include <linux/types.h>' in s, "syscall_table_hook.h types include")
    write(p, s)
must('extern bool ksu_sth_active' in s, "syscall_table_hook.h flag export")

# 6.9 pr_err 观测点：华为内核日志通道会吞掉部分 pr_info（dmesg 里连
# "hook_manager: ksu_hook_manager_init called" 都看不到），所以关键节点一律
# 用 pr_err 打标记，确保能判定表钩到底有没有执行。
p = os.path.join(K, "hook", "syscall_table_hook.c"); s = read(p)
MARK_ENTRY_OLD = '\tksu_init_symbol_resolver();\n'
if 'hybridglue: sth init entered' not in s:
    must(MARK_ENTRY_OLD in s, "syscall_table_hook init entry anchor")
    s = s.replace(MARK_ENTRY_OLD,
                  '\tpr_err("hybridglue: sth init entered\\n");\n' + MARK_ENTRY_OLD, 1)
ACT_OLD = '\tpr_info("sth: active=%d\\n", (int)ksu_sth_active);\n'
if 'hybridglue: sth active=' not in s:
    must(ACT_OLD in s, "syscall_table_hook active print anchor")
    s = s.replace(ACT_OLD,
                  ACT_OLD + '\tpr_err("hybridglue: sth active=%d\\n", (int)ksu_sth_active);\n', 1)
write(p, s)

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
