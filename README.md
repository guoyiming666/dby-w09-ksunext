# dby-w09-ksunext

HUAWEI MatePad 11 (DBY-W09) / HarmonyOS 4.2 / 内核 4.19.157 的 KernelSU-Next 内核构建。

- 内核源码：运行时从 https://github.com/yunsmall/dby-w09-4.0 拉取（华为 4.0 开源包内核，4.19.157）
- 集成：KernelSU-Next `legacy` 分支，`drivers/kernelsu` 符号链接 + Kconfig/Makefile 挂接
- hook 模式：`CONFIG_KSU_SYSCALL_TABLE_HOOK`（4.19 无 kprobes，不用 kprobe hook）
- 内核补丁：path_umount / selinux avtab 原子分配 / 华为源码 build fixes / 4.2 模块 CRC 放宽 / selinux rticdata
- 工具链：clang 11.1.0 + binutils-aarch64
- 产物：`Image.gz`，由本地用原厂 4.2 boot.img 重新打包整分区（96 MiB，偏移 24449024 清 vbmeta）

参考：CoWave-Fall/KernelSU-matepad11（官方 KernelSU v3.3.1 版本）
