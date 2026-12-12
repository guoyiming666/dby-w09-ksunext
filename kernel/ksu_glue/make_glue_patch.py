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
    # put next to the other includes at the top
    lines = s.split("\n")
    idx = 0
    for i, ln in enumerate(lines):
        if ln.startswith("#include"):
            idx = i
    lines.insert(idx + 1, inc.rstrip("\n"))
    s = "\n".join(lines)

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
    lines = s.split("\n")
    idx = 0
    for i, ln in enumerate(lines):
        if ln.startswith("#include"):
            idx = i
    lines.insert(idx + 1, '#include "feature/susfs_dispatch.h"')
    s = "\n".join(lines)
anchor = "\tksu_supercalls_init();\n"
must(anchor in s, "init.c anchor")
if "ksu_susfs_init();" not in s:
    s = s.replace(anchor, anchor + "\n\tksu_susfs_init();\n", 1)
write(p, s)

# 6. produce patch
subprocess.check_call(["git", "-C", G, "add", "-N",
                       "kernel/feature/susfs_dispatch.c",
                       "kernel/feature/susfs_dispatch.h"])
diff = subprocess.check_output(["git", "-C", G, "diff"], text=True, encoding="utf-8")
os.makedirs(OUT_DIR, exist_ok=True)
out = os.path.join(OUT_DIR, "80_ksu_next_susfs_glue.patch")
write(out, diff)
print("patch bytes:", len(diff))
print("files:", [l for l in diff.split("\n") if l.startswith("+++")])
