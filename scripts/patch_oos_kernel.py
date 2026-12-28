#!/usr/bin/env python3
"""Patch OnePlusOSS SM8250 OOS 13.1 (4.19.157) with KernelSU-Next legacy (manual hooks) and SUSFS v2.3.0."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess


def run(*args: object, cwd: pathlib.Path | None = None) -> None:
    print("+", " ".join(map(str, args)), flush=True)
    subprocess.run(list(map(str, args)), cwd=cwd, check=True)


def replace_once(path: pathlib.Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"{path}: expected 1 match for {label}, found {count}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def append_line_if_missing(path: pathlib.Path, line: str) -> None:
    text = path.read_text(encoding="utf-8")
    if line.strip() not in text:
        if not text.endswith("\n"):
            text += "\n"
        text += line.strip() + "\n"
        path.write_text(text, encoding="utf-8")


def split_git_diff_by_file(patch_text: str) -> dict[str, str]:
    parts: dict[str, str] = {}
    current_file: str | None = None
    buf: list[str] = []
    for line in patch_text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current_file is not None:
                parts[current_file] = "".join(buf)
            m = re.match(r"diff --git a/\S+ b/(\S+)", line.strip())
            if not m:
                raise ValueError(f"Malformed diff header: {line!r}")
            current_file = m.group(1)
            buf = [line]
        elif current_file is not None:
            buf.append(line)
    if current_file is not None:
        parts[current_file] = "".join(buf)
    return parts


def apply_patch_text(repo: pathlib.Path, patch_text: str, name: str) -> None:
    proc = subprocess.run(
        ["git", "apply", "--check", "-"],
        input=patch_text.encode("utf-8"),
        cwd=repo,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Patch {name} failed --check:\n{proc.stderr.decode(errors='replace')}"
        )
    subprocess.run(
        ["git", "apply", "-"],
        input=patch_text.encode("utf-8"),
        cwd=repo,
        check=True,
    )


def apply_manual_hooks(source: pathlib.Path) -> None:
    # 1. drivers/Kconfig & drivers/Makefile
    drivers_kconfig = source / "drivers/Kconfig"
    kconfig_text = drivers_kconfig.read_text(encoding="utf-8")
    if 'source "drivers/kernelsu/Kconfig"' not in kconfig_text:
        idx = kconfig_text.rfind("endmenu")
        if idx == -1:
            raise RuntimeError("drivers/Kconfig missing endmenu")
        kconfig_text = kconfig_text[:idx] + 'source "drivers/kernelsu/Kconfig"\n' + kconfig_text[idx:]
        drivers_kconfig.write_text(kconfig_text, encoding="utf-8")

    append_line_if_missing(source / "drivers/Makefile", "obj-$(CONFIG_KSU) += kernelsu/")

    # 2. fs/exec.c (64-bit + compat execve / execveat)
    replace_once(
        source / "fs/exec.c",
        "SYSCALL_DEFINE3(execve,\n"
        "\t\tconst char __user *, filename,\n"
        "\t\tconst char __user *const __user *, argv,\n"
        "\t\tconst char __user *const __user *, envp)\n"
        "{\n"
        "\treturn do_execve(getname(filename), argv, envp);\n"
        "}",
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "__attribute__((hot))\n"
        "extern int ksu_handle_execve_ksud(const char __user *filename_user,\n"
        "\t\t\t\t  const char __user *const __user *argv);\n"
        "extern long ksu_handle_execve_sucompat_manual(const char __user **filename_user,\n"
        "\t\t\t\t\t      const char __user *const __user *argv_user,\n"
        "\t\t\t\t\t      bool execveat, int fd, int flags);\n"
        "#endif\n\n"
        "SYSCALL_DEFINE3(execve,\n"
        "\t\tconst char __user *, filename,\n"
        "\t\tconst char __user *const __user *, argv,\n"
        "\t\tconst char __user *const __user *, envp)\n"
        "{\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tksu_handle_execve_ksud(filename, argv);\n"
        "\tksu_handle_execve_sucompat_manual(&filename, argv, false, AT_FDCWD, 0);\n"
        "#endif\n"
        "\treturn do_execve(getname(filename), argv, envp);\n"
        "}",
        "SYSCALL_DEFINE3(execve)",
    )

    replace_once(
        source / "fs/exec.c",
        "SYSCALL_DEFINE5(execveat,\n"
        "\t\tint, fd, const char __user *, filename,\n"
        "\t\tconst char __user *const __user *, argv,\n"
        "\t\tconst char __user *const __user *, envp,\n"
        "\t\tint, flags)\n"
        "{\n"
        "\tint lookup_flags = (flags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;\n\n"
        "\treturn do_execveat(fd,",
        "SYSCALL_DEFINE5(execveat,\n"
        "\t\tint, fd, const char __user *, filename,\n"
        "\t\tconst char __user *const __user *, argv,\n"
        "\t\tconst char __user *const __user *, envp,\n"
        "\t\tint, flags)\n"
        "{\n"
        "\tint lookup_flags = (flags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tif (fd == AT_FDCWD && flags == 0) {\n"
        "\t\tksu_handle_execve_ksud(filename, argv);\n"
        "\t\tksu_handle_execve_sucompat_manual(&filename, argv, true, fd, flags);\n"
        "\t}\n"
        "#endif\n"
        "\treturn do_execveat(fd,",
        "SYSCALL_DEFINE5(execveat)",
    )

    replace_once(
        source / "fs/exec.c",
        "#ifdef CONFIG_COMPAT\n"
        "COMPAT_SYSCALL_DEFINE3(execve, const char __user *, filename,\n"
        "\tconst compat_uptr_t __user *, argv,\n"
        "\tconst compat_uptr_t __user *, envp)\n"
        "{\n"
        "\treturn compat_do_execve(getname(filename), argv, envp);\n"
        "}",
        "#ifdef CONFIG_COMPAT\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "extern int ksu_handle_compat_execve_ksud(const char __user *filename_user,\n"
        "\t\t\t\t       const compat_uptr_t __user *argv);\n"
        "#endif\n\n"
        "COMPAT_SYSCALL_DEFINE3(execve, const char __user *, filename,\n"
        "\tconst compat_uptr_t __user *, argv,\n"
        "\tconst compat_uptr_t __user *, envp)\n"
        "{\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tksu_handle_compat_execve_ksud(filename, argv);\n"
        "\tksu_handle_execve_sucompat_manual(&filename, NULL, false, AT_FDCWD, 0);\n"
        "#endif\n"
        "\treturn compat_do_execve(getname(filename), argv, envp);\n"
        "}",
        "COMPAT_SYSCALL_DEFINE3(execve)",
    )

    replace_once(
        source / "fs/exec.c",
        "COMPAT_SYSCALL_DEFINE5(execveat, int, fd,\n"
        "\t\t       const char __user *, filename,\n"
        "\t\t       const compat_uptr_t __user *, argv,\n"
        "\t\t       const compat_uptr_t __user *, envp,\n"
        "\t\t       int,  flags)\n"
        "{\n"
        "\tint lookup_flags = (flags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;\n\n"
        "\treturn compat_do_execveat(fd,",
        "COMPAT_SYSCALL_DEFINE5(execveat, int, fd,\n"
        "\t\t       const char __user *, filename,\n"
        "\t\t       const compat_uptr_t __user *, argv,\n"
        "\t\t       const compat_uptr_t __user *, envp,\n"
        "\t\t       int,  flags)\n"
        "{\n"
        "\tint lookup_flags = (flags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tif (fd == AT_FDCWD && flags == 0) {\n"
        "\t\tksu_handle_compat_execve_ksud(filename, argv);\n"
        "\t\tksu_handle_execve_sucompat_manual(&filename, NULL, true, fd, flags);\n"
        "\t}\n"
        "#endif\n"
        "\treturn compat_do_execveat(fd,",
        "COMPAT_SYSCALL_DEFINE5(execveat)",
    )

    # 3. fs/open.c (faccessat)
    replace_once(
        source / "fs/open.c",
        "SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)\n"
        "{\n"
        "\treturn do_faccessat(dfd, filename, mode);\n"
        "}",
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n"
        "\t\t\t\tint *mode, int *flags);\n"
        "#endif\n\n"
        "SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)\n"
        "{\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n"
        "#endif\n"
        "\treturn do_faccessat(dfd, filename, mode);\n"
        "}",
        "SYSCALL_DEFINE3(faccessat)",
    )

    # 4. fs/stat.c (newfstatat, fstatat64, compat newfstatat)
    replace_once(
        source / "fs/stat.c",
        "#include <linux/uaccess.h>\n#include <asm/unistd.h>\n",
        "#include <linux/uaccess.h>\n#include <asm/unistd.h>\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "__attribute__((hot))\n"
        "extern int ksu_handle_stat(int *dfd, const char __user **filename_user,\n"
        "\t\t\t   int *flags);\n"
        "#endif\n",
        "fs/stat.c ksu_handle_stat decl",
    )

    replace_once(
        source / "fs/stat.c",
        "SYSCALL_DEFINE4(newfstatat, int, dfd, const char __user *, filename,\n"
        "\t\tstruct stat __user *, statbuf, int, flag)\n"
        "{\n"
        "\tstruct kstat stat;\n"
        "\tint error;\n\n"
        "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
        "SYSCALL_DEFINE4(newfstatat, int, dfd, const char __user *, filename,\n"
        "\t\tstruct stat __user *, statbuf, int, flag)\n"
        "{\n"
        "\tstruct kstat stat;\n"
        "\tint error;\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tksu_handle_stat(&dfd, &filename, &flag);\n"
        "#endif\n"
        "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
        "SYSCALL_DEFINE4(newfstatat)",
    )

    replace_once(
        source / "fs/stat.c",
        "SYSCALL_DEFINE4(fstatat64, int, dfd, const char __user *, filename,\n"
        "\t\tstruct stat64 __user *, statbuf, int, flag)\n"
        "{\n"
        "\tstruct kstat stat;\n"
        "\tint error;\n\n"
        "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
        "SYSCALL_DEFINE4(fstatat64, int, dfd, const char __user *, filename,\n"
        "\t\tstruct stat64 __user *, statbuf, int, flag)\n"
        "{\n"
        "\tstruct kstat stat;\n"
        "\tint error;\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tksu_handle_stat(&dfd, &filename, &flag);\n"
        "#endif\n"
        "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
        "SYSCALL_DEFINE4(fstatat64)",
    )

    replace_once(
        source / "fs/stat.c",
        "COMPAT_SYSCALL_DEFINE4(newfstatat, unsigned int, dfd,\n"
        "\t\t       const char __user *, filename,\n"
        "\t\t       struct compat_stat __user *, statbuf, int, flag)\n"
        "{\n"
        "\tstruct kstat stat;\n"
        "\tint error;\n\n"
        "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
        "COMPAT_SYSCALL_DEFINE4(newfstatat, unsigned int, dfd,\n"
        "\t\t       const char __user *, filename,\n"
        "\t\t       struct compat_stat __user *, statbuf, int, flag)\n"
        "{\n"
        "\tstruct kstat stat;\n"
        "\tint error;\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tint ksu_dfd = (int)dfd;\n"
        "#endif\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tksu_handle_stat(&ksu_dfd, &filename, &flag);\n"
        "\tdfd = ksu_dfd;\n"
        "#endif\n"
        "\terror = vfs_fstatat(dfd, filename, &stat, flag);",
        "COMPAT_SYSCALL_DEFINE4(newfstatat)",
    )

    # 5. fs/read_write.c (sys_read)
    replace_once(
        source / "fs/read_write.c",
        "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n"
        "{\n"
        "\treturn ksys_read(fd, buf, count);\n"
        "}",
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "extern bool ksu_init_rc_hook __read_mostly;\n"
        "extern void ksu_handle_sys_read(unsigned int fd);\n"
        "#endif\n\n"
        "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n"
        "{\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tif (unlikely(ksu_init_rc_hook))\n"
        "\t\tksu_handle_sys_read(fd);\n"
        "#endif\n"
        "\treturn ksys_read(fd, buf, count);\n"
        "}",
        "SYSCALL_DEFINE3(read)",
    )

    # 6. drivers/input/input.c (input_event)
    replace_once(
        source / "drivers/input/input.c",
        "void input_event(struct input_dev *dev,\n"
        "\t\t unsigned int type, unsigned int code, int value)\n"
        "{\n"
        "\tunsigned long flags;\n\n"
        "\tif (is_event_supported(type, dev->evbit, EV_MAX)) {",
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "extern bool ksu_input_hook __read_mostly;\n"
        "extern int ksu_handle_input_handle_event(unsigned int *type,\n"
        "\t\t\t\t\t unsigned int *code, int *value);\n"
        "#endif\n\n"
        "void input_event(struct input_dev *dev,\n"
        "\t\t unsigned int type, unsigned int code, int value)\n"
        "{\n"
        "\tunsigned long flags;\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tif (unlikely(ksu_input_hook))\n"
        "\t\tksu_handle_input_handle_event(&type, &code, &value);\n"
        "#endif\n\n"
        "\tif (is_event_supported(type, dev->evbit, EV_MAX)) {",
        "drivers/input/input.c input_event",
    )

    # 7. kernel/reboot.c (sys_reboot — also serves SUSFS CMD_SUSFS_*)
    replace_once(
        source / "kernel/reboot.c",
        "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n"
        "\t\tvoid __user *, arg)\n"
        "{\n"
        "\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);\n"
        "\tchar buffer[256];\n"
        "\tint ret = 0;\n\n"
        "\t/* We only trust the superuser with rebooting the system. */",
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\n"
        "\t\t\t\t void __user **arg);\n"
        "#endif\n\n"
        "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n"
        "\t\tvoid __user *, arg)\n"
        "{\n"
        "\tstruct pid_namespace *pid_ns;\n"
        "\tchar buffer[256];\n"
        "\tint ret = 0;\n\n"
        "\tpid_ns = task_active_pid_ns(current);\n\n"
        "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n"
        "\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n"
        "#endif\n\n"
        "\t/* We only trust the superuser with rebooting the system. */",
        "SYSCALL_DEFINE4(reboot)",
    )

    # 8. fs/namespace.c (path_umount backport) & include/linux/mount.h
    replace_once(
        source / "fs/namespace.c",
        "int ksys_umount(char __user *name, int flags)",
        "static int can_umount(const struct path *path, int flags)\n"
        "{\n"
        "\tstruct mount *mnt = real_mount(path->mnt);\n"
        "\tif (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))\n"
        "\t\treturn -EINVAL;\n"
        "\tif (!may_mount())\n"
        "\t\treturn -EPERM;\n"
        "\tif (path->dentry != path->mnt->mnt_root)\n"
        "\t\treturn -EINVAL;\n"
        "\tif (!check_mnt(mnt))\n"
        "\t\treturn -EINVAL;\n"
        "\tif (mnt->mnt.mnt_flags & MNT_LOCKED)\n"
        "\t\treturn -EINVAL;\n"
        "\treturn 0;\n"
        "}\n\n"
        "int path_umount(struct path *path, int flags)\n"
        "{\n"
        "\tstruct mount *mnt = real_mount(path->mnt);\n"
        "\tint ret;\n\n"
        "\tret = can_umount(path, flags);\n"
        "\tif (!ret)\n"
        "\t\tret = do_umount(mnt, flags);\n"
        "\tdput(path->dentry);\n"
        "\tmntput_no_expire(mnt);\n"
        "\treturn ret;\n"
        "}\n\n"
        "int ksys_umount(char __user *name, int flags)",
        "fs/namespace.c path_umount backport",
    )

    replace_once(
        source / "include/linux/mount.h",
        "extern void mark_mounts_for_expiry(struct list_head *mounts);",
        "extern int path_umount(struct path *path, int flags);\n"
        "extern void mark_mounts_for_expiry(struct list_head *mounts);",
        "include/linux/mount.h path_umount decl",
    )

    replace_once(
        source / "fs/internal.h",
        "extern void __init mnt_init(void);",
        "extern void __init mnt_init(void);\n"
        "int path_umount(struct path *path, int flags);",
        "fs/internal.h path_umount decl",
    )

    # 8b. Pre-add SELinux helpers for KernelSU-Next and disable Kbuild's mid-build
    # runtime `sed -i` header mutations. Modifying include/linux/seccomp.h during
    # parallel compilation shifts `struct task_struct` for later translation units
    # and broke 3,106 MODVERSIONS CRCs vs stock boot.img (filter_count is unused
    # on 4.19 since OOS 4.19 uses put_seccomp_filter).
    replace_once(
        source / "security/selinux/include/objsec.h",
        "#endif /* _SELINUX_OBJSEC_H_ */",
        "static inline struct inode_security_struct *selinux_inode(\n"
        "\t\t\t\t\t\tconst struct inode *inode)\n"
        "{\n"
        "\treturn inode->i_security;\n"
        "}\n\n"
        "static inline struct task_security_struct *selinux_cred(\n"
        "\t\t\t\t\t\tconst struct cred *cred)\n"
        "{\n"
        "\treturn cred->security;\n"
        "}\n\n"
        "#endif /* _SELINUX_OBJSEC_H_ */",
        "security/selinux/include/objsec.h selinux helpers",
    )

    kbuild_path = source / "KernelSU-Next/kernel/Kbuild"
    kbuild_text = kbuild_path.read_text(encoding="utf-8")
    kbuild_new, seccomp_cnt = re.subn(
        r'ifneq \(\$\(shell grep -q "atomic_t filter_count;"[^\n]*\)\n'
        r".*?\nendif\n",
        "# [disabled by patch_oos_kernel.py] filter_count breaks 4.19 MODVERSIONS\n",
        kbuild_text,
        count=1,
        flags=re.DOTALL,
    )
    if seccomp_cnt != 1:
        raise RuntimeError(f"{kbuild_path}: expected 1 filter_count block, got {seccomp_cnt}")
    kbuild_new, selinux_cnt = re.subn(
        r"# security/selinux backports\n.*?(?=# SELinux drivers check\n)",
        "# [applied pre-build by patch_oos_kernel.py]\n",
        kbuild_new,
        count=1,
        flags=re.DOTALL,
    )
    if selinux_cnt != 1:
        raise RuntimeError(f"{kbuild_path}: expected 1 selinux backports block, got {selinux_cnt}")
    kbuild_path.write_text(kbuild_new, encoding="utf-8")

    # 9. KernelSU-Next/kernel/compat/kernel_compat.h (__strscpy_pad fallback)
    # OOS 4.19.157 lacks the upstream 4.19.y strscpy_pad backport; use strscpy + memset.
    replace_once(
        source / "KernelSU-Next/kernel/compat/kernel_compat.h",
        "static inline ssize_t __strscpy_pad(char *dest, const char *src, size_t count)\n"
        "{\n"
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 222)",
        "static inline ssize_t __strscpy_pad(char *dest, const char *src, size_t count)\n"
        "{\n"
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)",
        "KernelSU-Next kernel_compat.h __strscpy_pad",
    )


def apply_oos_adapted_susfs(source: pathlib.Path, tb128fu: pathlib.Path) -> None:
    susfs_patch = (tb128fu / "patches/kernel/0002-susfs-v2.3.0-non-gki.patch").read_text(
        encoding="utf-8"
    )
    parts = split_git_diff_by_file(susfs_patch)

    # Files that differ between OOS 4.19.157 and 4.19.325 (handled explicitly below)
    custom_files = {
        "arch/arm64/configs/grass-perf_defconfig",
        "fs/Makefile",
        "fs/namespace.c",
        "fs/notify/fdinfo.c",
        "fs/proc/task_mmu.c",
        "fs/super.c",
        "kernel/sys.c",
        "mm/memory.c",
    }

    # Try clean git apply on every other SUSFS file, reporting any hunk drift clearly
    direct_files = [f for f in parts if f not in custom_files]
    failed: list[tuple[str, str]] = []
    for fname in direct_files:
        proc = subprocess.run(
            ["git", "apply", "--check", "-"],
            input=parts[fname].encode("utf-8"),
            cwd=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.returncode == 0:
            subprocess.run(
                ["git", "apply", "-"],
                input=parts[fname].encode("utf-8"),
                cwd=source,
                check=True,
            )
            print(f"[SUSFS] Applied cleanly: {fname}")
        else:
            failed.append((fname, proc.stderr.decode(errors="replace")))

    if failed:
        details = "\n".join(f"=== {f} ===\n{err}" for f, err in failed)
        raise RuntimeError(f"SUSFS v2.3.0 direct apply failed on:\n{details}")

    # Now apply OOS-adapted SUSFS v2.3.0 edits for the 3 files that differ from 4.19.325:
    # A. fs/super.c (no <linux/fs_context.h> in OOS 4.19.157)
    replace_once(
        source / "fs/super.c",
        '#include <linux/user_namespace.h>\n#include "internal.h"\n\nstatic int thaw_super_locked(struct super_block *sb);',
        '#include <linux/user_namespace.h>\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        '#endif\n'
        '#include "internal.h"\n\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        'extern bool susfs_is_current_ksu_domain(void);\n'
        'extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n'
        '#endif\n\n'
        'static int thaw_super_locked(struct super_block *sb);',
        "fs/super.c SUSFS headers",
    )
    replace_once(
        source / "fs/super.c",
        "int get_anon_bdev(dev_t *p)\n{\n\tint dev;\n\n\t/*",
        "int get_anon_bdev(dev_t *p)\n{\n\tint dev;\n\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {\n"
        "\t\tif (susfs_is_current_ksu_domain()) {\n"
        "\t\t\tdev = ida_alloc_range(&unnamed_dev_ida, DEFAULT_KSU_MNT_MINOR_DEV, (1 << MINORBITS) - 1,\n"
        "\t\t\t\tGFP_ATOMIC);\n"
        "\t\t\tif (dev == -ENOSPC)\n"
        "\t\t\t\tdev = -EMFILE;\n"
        "\t\t\tif (dev < 0)\n"
        "\t\t\t\treturn dev;\n\n"
        "\t\t\t*p = MKDEV(0, dev);\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "\t}\n"
        "#endif\n\n\t/*",
        "fs/super.c get_anon_bdev",
    )

    # B. fs/notify/fdinfo.c (OOS uses mark->mask & IN_ALL_EVENTS instead of inotify_mark_user_mask)
    fdinfo_path = source / "fs/notify/fdinfo.c"
    replace_once(
        fdinfo_path,
        '#include <linux/exportfs.h>\n\n#include "inotify/inotify.h"',
        '#include <linux/exportfs.h>\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        '#endif\n\n'
        '#include "inotify/inotify.h"',
        "fdinfo.c susfs_def.h",
    )
    replace_once(
        fdinfo_path,
        "#if defined(CONFIG_INOTIFY_USER) || defined(CONFIG_FANOTIFY)\n\n"
        "static void show_fdinfo(struct seq_file *m, struct file *f,\n"
        "\t\t\tvoid (*show)(struct seq_file *m,\n"
        "\t\t\t\t     struct fsnotify_mark *mark))\n"
        "{\n"
        "\tstruct fsnotify_group *group = f->private_data;\n"
        "\tstruct fsnotify_mark *mark;\n\n"
        "\tmutex_lock(&group->mark_mutex);\n"
        "\tlist_for_each_entry(mark, &group->marks_list, g_list) {\n"
        "\t\tshow(m, mark);\n"
        "\t\tif (seq_has_overflowed(m))\n"
        "\t\t\tbreak;\n"
        "\t}",
        "#if defined(CONFIG_INOTIFY_USER) || defined(CONFIG_FANOTIFY)\n\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n"
        "extern void susfs_sus_kstat_spoof_inotify_fdinfo(unsigned long *out_target_ino, dev_t *out_target_dev);\n"
        "#endif\n\n"
        "#if defined(CONFIG_KSU_SUSFS_SUS_MOUNT) || defined(CONFIG_KSU_SUSFS_SUS_KSTAT)\n"
        "static void show_fdinfo(struct seq_file *m, struct file *f,\n"
        "\t\t\tvoid (*show)(struct seq_file *m,\n"
        "\t\t\t\t     struct fsnotify_mark *mark,\n"
        "\t\t\t\t     struct file *file))\n"
        "#else\n"
        "static void show_fdinfo(struct seq_file *m, struct file *f,\n"
        "\t\t\tvoid (*show)(struct seq_file *m,\n"
        "\t\t\t\t     struct fsnotify_mark *mark))\n"
        "#endif\n"
        "{\n"
        "\tstruct fsnotify_group *group = f->private_data;\n"
        "\tstruct fsnotify_mark *mark;\n\n"
        "\tmutex_lock(&group->mark_mutex);\n"
        "\tlist_for_each_entry(mark, &group->marks_list, g_list) {\n"
        "#if defined(CONFIG_KSU_SUSFS_SUS_MOUNT) || defined(CONFIG_KSU_SUSFS_SUS_KSTAT)\n"
        "\t\tshow(m, mark, f);\n"
        "#else\n"
        "\t\tshow(m, mark);\n"
        "#endif\n"
        "\t\tif (seq_has_overflowed(m))\n"
        "\t\t\tbreak;\n"
        "\t}",
        "fdinfo.c show_fdinfo",
    )
    replace_once(
        fdinfo_path,
        "static void inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n"
        "{\n"
        "\tstruct inotify_inode_mark *inode_mark;\n"
        "\tstruct inode *inode;\n\n"
        "\tif (mark->connector->type != FSNOTIFY_OBJ_TYPE_INODE)\n"
        "\t\treturn;\n\n"
        "\tinode_mark = container_of(mark, struct inotify_inode_mark, fsn_mark);\n"
        "\tinode = igrab(fsnotify_conn_inode(mark->connector));\n"
        "\tif (inode) {\n"
        "\t\t/*\n"
        "\t\t * IN_ALL_EVENTS represents all of the mask bits\n"
        "\t\t * that we expose to userspace.  There is at\n"
        "\t\t * least one bit (FS_EVENT_ON_CHILD) which is\n"
        "\t\t * used only internally to the kernel.\n"
        "\t\t */\n"
        "\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n"
        "\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x \",\n"
        "\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n"
        "\t\t\t   mask, mark->ignored_mask);\n"
        "\t\tshow_mark_fhandle(m, inode);\n"
        "\t\tseq_putc(m, '\\n');\n"
        "\t\tiput(inode);\n"
        "\t}\n"
        "}",
        "#if defined(CONFIG_KSU_SUSFS_SUS_MOUNT) || defined(CONFIG_KSU_SUSFS_SUS_KSTAT)\n"
        "static void inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark, struct file *file)\n"
        "#else\n"
        "static void inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n"
        "#endif\n"
        "{\n"
        "\tstruct inotify_inode_mark *inode_mark;\n"
        "\tstruct inode *inode;\n\n"
        "\tif (mark->connector->type != FSNOTIFY_OBJ_TYPE_INODE)\n"
        "\t\treturn;\n\n"
        "\tinode_mark = container_of(mark, struct inotify_inode_mark, fsn_mark);\n"
        "\tinode = igrab(fsnotify_conn_inode(mark->connector));\n"
        "\tif (inode) {\n"
        "\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "\t\tif (susfs_is_current_app_uid()) {\n"
        "\t\t\tbool is_fuse = false;\n"
        "\t\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse)) {\n"
        "\t\t\t\tunsigned long ino = inode->i_ino;\n"
        "\t\t\t\tdev_t dev = inode->i_sb->s_dev;\n"
        "\t\t\t\tsusfs_sus_kstat_spoof_inotify_fdinfo(&ino, &dev);\n"
        "\t\t\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x \",\n"
        "\t\t\t\t\t   inode_mark->wd, ino, dev, mask, mark->ignored_mask);\n"
        "\t\t\t\tshow_mark_fhandle(m, inode);\n"
        "\t\t\t\tseq_putc(m, '\\n');\n"
        "\t\t\t\tiput(inode);\n"
        "\t\t\t\treturn;\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "#endif\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\t\tif (likely(susfs_is_current_proc_umounted())) {\n"
        "\t\t\tstruct mount *mnt = real_mount(file->f_path.mnt);\n"
        "\t\t\tif (mnt->mnt_id >= DEFAULT_KSU_MNT_ID) {\n"
        "\t\t\t\tstruct path path;\n"
        "\t\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);\n"
        "\t\t\t\tchar *dpath;\n"
        "\t\t\t\tif (!pathname)\n"
        "\t\t\t\t\tgoto orig_flow;\n"
        "\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\t\tif (IS_ERR(dpath))\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\tif (kern_path(dpath, 0, &path))\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\tif (!d_backing_inode(path.dentry))\n"
        "\t\t\t\t\tgoto out_path_put;\n"
        "\t\t\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x \",\n"
        "\t\t\t\t\t   inode_mark->wd, d_backing_inode(path.dentry)->i_ino,\n"
        "\t\t\t\t\t   d_backing_inode(path.dentry)->i_sb->s_dev,\n"
        "\t\t\t\t\t   mask, mark->ignored_mask);\n"
        "\t\t\t\tshow_mark_fhandle(m, d_backing_inode(path.dentry));\n"
        "\t\t\t\tseq_putc(m, '\\n');\n"
        "\t\t\t\tpath_put(&path);\n"
        "\t\t\t\tkfree(pathname);\n"
        "\t\t\t\tiput(inode);\n"
        "\t\t\t\treturn;\n"
        "out_path_put:\n"
        "\t\t\t\tpath_put(&path);\n"
        "out_kfree:\n"
        "\t\t\t\tkfree(pathname);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "orig_flow:\n"
        "#endif\n"
        "\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x \",\n"
        "\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n"
        "\t\t\t   mask, mark->ignored_mask);\n"
        "\t\tshow_mark_fhandle(m, inode);\n"
        "\t\tseq_putc(m, '\\n');\n"
        "\t\tiput(inode);\n"
        "\t}\n"
        "}",
        "fdinfo.c inotify_fdinfo",
    )
    replace_once(
        fdinfo_path,
        "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)",
        "#if defined(CONFIG_KSU_SUSFS_SUS_MOUNT) || defined(CONFIG_KSU_SUSFS_SUS_KSTAT)\n"
        "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark, struct file *file)\n"
        "#else\n"
        "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n"
        "#endif",
        "fdinfo.c fanotify_fdinfo",
    )

    # C. fs/namespace.c (OOS uses vfs_kern_mount + CONFIG_OPLUS_SECURE_GUARD)
    ns_path = source / "fs/namespace.c"
    replace_once(
        ns_path,
        '#include "pnode.h"\n#include "internal.h"\n',
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        '#endif\n\n'
        '#include "pnode.h"\n#include "internal.h"\n\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        'extern bool susfs_is_current_ksu_domain(void);\n'
        'extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n\n'
        '#define CL_COPY_MNT_NS BIT(25) /* used by copy_mnt_ns() */\n'
        '#endif\n',
        "fs/namespace.c SUSFS headers",
    )
    replace_once(
        ns_path,
        "static void mnt_free_id(struct mount *mnt)\n{\n\tida_free(&mnt_id_ida, mnt->mnt_id);\n}",
        "static void mnt_free_id(struct mount *mnt)\n{\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tif (mnt->mnt.mnt_flags & VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT)\n"
        "\t\treturn;\n"
        "#endif\n"
        "\tida_free(&mnt_id_ida, mnt->mnt_id);\n}",
        "fs/namespace.c mnt_free_id",
    )
    replace_once(
        ns_path,
        "static int mnt_alloc_group_id(struct mount *mnt)\n{\n\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);",
        "static int mnt_alloc_group_id(struct mount *mnt)\n{\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tint res;\n\n"
        "\tif (susfs_is_current_ksu_domain()) {\n"
        "\t\tres = ida_alloc_min(&mnt_group_ida, DEFAULT_KSU_MNT_GROUP_ID, GFP_KERNEL);\n"
        "\t\tgoto bypass_orig_flow;\n"
        "\t}\n"
        "\tres = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
        "bypass_orig_flow:\n"
        "#else\n"
        "\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
        "#endif",
        "fs/namespace.c mnt_alloc_group_id",
    )

    susfs_alloc_helpers = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "static struct mount *susfs_alloc_unshare_ksu_vfsmnt(const char *name, int old_mnt_id)\n"
        "{\n"
        "\tstruct mount *mnt = kmem_cache_zalloc(mnt_cache, GFP_KERNEL);\n\n"
        "\tif (mnt) {\n"
        "\t\tmnt->mnt_id = old_mnt_id;\n\n"
        "\t\tif (name) {\n"
        "\t\t\tmnt->mnt_devname = kstrdup_const(name, GFP_KERNEL_ACCOUNT);\n"
        "\t\t\tif (!mnt->mnt_devname)\n"
        "\t\t\t\tgoto out_free_cache;\n"
        "\t\t}\n\n"
        "#ifdef CONFIG_SMP\n"
        "\t\tmnt->mnt_pcp = alloc_percpu(struct mnt_pcp);\n"
        "\t\tif (!mnt->mnt_pcp)\n"
        "\t\t\tgoto out_free_devname;\n\n"
        "\t\tthis_cpu_add(mnt->mnt_pcp->mnt_count, 1);\n"
        "#else\n"
        "\t\tmnt->mnt_count = 1;\n"
        "\t\tmnt->mnt_writers = 0;\n"
        "#endif\n\n"
        "\t\tINIT_HLIST_NODE(&mnt->mnt_hash);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_child);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_mounts);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_list);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_expire);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_share);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_slave_list);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_slave);\n"
        "\t\tINIT_HLIST_NODE(&mnt->mnt_mp_list);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_umounting);\n"
        "\t\tinit_fs_pin(&mnt->mnt_umount, drop_mountpoint);\n"
        "\t}\n"
        "\treturn mnt;\n\n"
        "#ifdef CONFIG_SMP\n"
        "out_free_devname:\n"
        "\tkfree_const(mnt->mnt_devname);\n"
        "#endif\n"
        "out_free_cache:\n"
        "\tkmem_cache_free(mnt_cache, mnt);\n"
        "\treturn NULL;\n"
        "}\n\n"
        "static struct mount *susfs_alloc_non_unshare_ksu_vfsmnt(const char *name)\n"
        "{\n"
        "\tstruct mount *mnt = kmem_cache_zalloc(mnt_cache, GFP_KERNEL);\n"
        "\tint res;\n\n"
        "\tif (mnt) {\n"
        "\t\tres = ida_alloc_min(&mnt_id_ida, DEFAULT_KSU_MNT_ID, GFP_KERNEL);\n"
        "\t\tif (res < 0)\n"
        "\t\t\tgoto out_free_cache;\n\n"
        "\t\tmnt->mnt_id = res;\n\n"
        "\t\tif (name) {\n"
        "\t\t\tmnt->mnt_devname = kstrdup_const(name, GFP_KERNEL_ACCOUNT);\n"
        "\t\t\tif (!mnt->mnt_devname)\n"
        "\t\t\t\tgoto out_free_id;\n"
        "\t\t}\n\n"
        "#ifdef CONFIG_SMP\n"
        "\t\tmnt->mnt_pcp = alloc_percpu(struct mnt_pcp);\n"
        "\t\tif (!mnt->mnt_pcp)\n"
        "\t\t\tgoto out_free_devname;\n\n"
        "\t\tthis_cpu_add(mnt->mnt_pcp->mnt_count, 1);\n"
        "#else\n"
        "\t\tmnt->mnt_count = 1;\n"
        "\t\tmnt->mnt_writers = 0;\n"
        "#endif\n\n"
        "\t\tINIT_HLIST_NODE(&mnt->mnt_hash);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_child);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_mounts);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_list);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_expire);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_share);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_slave_list);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_slave);\n"
        "\t\tINIT_HLIST_NODE(&mnt->mnt_mp_list);\n"
        "\t\tINIT_LIST_HEAD(&mnt->mnt_umounting);\n"
        "\t\tinit_fs_pin(&mnt->mnt_umount, drop_mountpoint);\n"
        "\t}\n"
        "\treturn mnt;\n\n"
        "#ifdef CONFIG_SMP\n"
        "out_free_devname:\n"
        "\tkfree_const(mnt->mnt_devname);\n"
        "#endif\n"
        "out_free_id:\n"
        "\tmnt_free_id(mnt);\n"
        "out_free_cache:\n"
        "\tkmem_cache_free(mnt_cache, mnt);\n"
        "\treturn NULL;\n"
        "}\n"
        "#endif\n\n"
        "static struct mount *alloc_vfsmnt(const char *name)"
    )
    replace_once(ns_path, "static struct mount *alloc_vfsmnt(const char *name)", susfs_alloc_helpers, "fs/namespace.c alloc_vfsmnt helpers")

    replace_once(
        ns_path,
        "struct mount *__lookup_mnt(struct vfsmount *mnt, struct dentry *dentry)\n"
        "{\n"
        "\tstruct hlist_head *head = m_hash(mnt, dentry);\n"
        "\tstruct mount *p;\n\n"
        "\thlist_for_each_entry_rcu(p, head, mnt_hash)",
        "struct mount *__lookup_mnt(struct vfsmount *mnt, struct dentry *dentry)\n"
        "{\n"
        "\tstruct hlist_head *head = m_hash(mnt, dentry);\n"
        "\tstruct mount *p;\n\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tif (susfs_is_current_proc_umounted_for_zygote_next()) {\n"
        "\t\thlist_for_each_entry_rcu(p, head, mnt_hash)\n"
        "\t\t\tif (p->mnt_id < DEFAULT_KSU_MNT_ID && &p->mnt_parent->mnt == mnt && p->mnt_mountpoint == dentry)\n"
        "\t\t\t\treturn p;\n"
        "\t\treturn NULL;\n"
        "\t}\n"
        "#endif\n\n"
        "\thlist_for_each_entry_rcu(p, head, mnt_hash)",
        "fs/namespace.c __lookup_mnt",
    )

    replace_once(
        ns_path,
        "vfs_kern_mount(struct file_system_type *type, int flags, const char *name, void *data)\n"
        "{\n"
        "\tstruct mount *mnt;\n"
        "\tstruct dentry *root;\n\n"
        "\tif (!type)\n"
        "\t\treturn ERR_PTR(-ENODEV);\n\n"
        "\tmnt = alloc_vfsmnt(name);",
        "vfs_kern_mount(struct file_system_type *type, int flags, const char *name, void *data)\n"
        "{\n"
        "\tstruct mount *mnt;\n"
        "\tstruct dentry *root;\n\n"
        "\tif (!type)\n"
        "\t\treturn ERR_PTR(-ENODEV);\n\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted) &&\n"
        "\t    susfs_is_current_ksu_domain())\n"
        "\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(name ?:\"none\");\n"
        "\telse\n"
        "#endif\n"
        "\t\tmnt = alloc_vfsmnt(name);",
        "fs/namespace.c vfs_kern_mount",
    )

    replace_once(
        ns_path,
        "static struct mount *clone_mnt(struct mount *old, struct dentry *root,\n"
        "\t\t\t\t\tint flag)\n"
        "{\n"
        "\tstruct super_block *sb = old->mnt.mnt_sb;\n"
        "\tstruct mount *mnt;\n"
        "\tint err;\n\n"
        "\tmnt = alloc_vfsmnt(old->mnt_devname);",
        "static struct mount *clone_mnt(struct mount *old, struct dentry *root,\n"
        "\t\t\t\t\tint flag)\n"
        "{\n"
        "\tstruct super_block *sb = old->mnt.mnt_sb;\n"
        "\tstruct mount *mnt;\n"
        "\tint err;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tbool is_mnt_ksu_unshared = false;\n\n"
        "\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {\n"
        "\t\tif (susfs_is_current_ksu_domain()) {\n"
        "\t\t\tif (flag & CL_COPY_MNT_NS) {\n"
        "\t\t\t\tmnt = susfs_alloc_unshare_ksu_vfsmnt(old->mnt_devname, old->mnt_id);\n"
        "\t\t\t\tis_mnt_ksu_unshared = true;\n"
        "\t\t\t\tgoto bypass_orig_flow;\n"
        "\t\t\t}\n"
        "\t\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);\n"
        "\t\t\tgoto bypass_orig_flow;\n"
        "\t\t}\n"
        "\t}\n"
        "\tif (old->mnt_id >= DEFAULT_KSU_MNT_ID) {\n"
        "\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);\n"
        "\t\tgoto bypass_orig_flow;\n"
        "\t}\n"
        "#endif\n"
        "\tmnt = alloc_vfsmnt(old->mnt_devname);\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "bypass_orig_flow:\n"
        "#endif",
        "fs/namespace.c clone_mnt alloc",
    )

    replace_once(
        ns_path,
        "\tmnt->mnt.mnt_flags = old->mnt.mnt_flags;\n"
        "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);",
        "\tmnt->mnt.mnt_flags = old->mnt.mnt_flags;\n"
        "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tif (unlikely(is_mnt_ksu_unshared))\n"
        "\t\tmnt->mnt.mnt_flags |= VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;\n"
        "#endif",
        "fs/namespace.c clone_mnt flags",
    )

    replace_once(
        ns_path,
        "\tcopy_flags = CL_COPY_UNBINDABLE | CL_EXPIRE;\n"
        "\tif (user_ns != ns->user_ns)\n"
        "\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n"
        "\tnew = copy_tree(old, old->mnt.mnt_root, copy_flags);",
        "\tcopy_flags = CL_COPY_UNBINDABLE | CL_EXPIRE;\n"
        "\tif (user_ns != ns->user_ns)\n"
        "\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tcopy_flags |= CL_COPY_MNT_NS;\n"
        "#endif\n"
        "\tnew = copy_tree(old, old->mnt.mnt_root, copy_flags);",
        "fs/namespace.c copy_mnt_ns",
    )

    ns_tail = (
        "\n#ifdef CONFIG_KSU_SUSFS\n"
        "int susfs_get_non_sus_mnt_id_from_mnt(struct mount *orig_mnt) {\n"
        "\tstruct mount *mnt = orig_mnt;\n"
        "\tint mnt_id;\n\n"
        "\tif (mnt->mnt_id < DEFAULT_KSU_MNT_ID)\n"
        "\t\treturn mnt->mnt_id;\n\n"
        "\tlock_mount_hash();\n"
        "\tfor (; mnt && mnt->mnt_parent && mnt != mnt->mnt_parent && mnt->mnt_id >= DEFAULT_KSU_MNT_ID; mnt = mnt->mnt_parent) { }\n"
        "\tmnt_id = mnt->mnt_id;\n"
        "\tunlock_mount_hash();\n"
        "\treturn mnt_id;\n"
        "}\n\n"
        "struct vfsmount *susfs_get_non_sus_vfsmnt_from_vfsmnt(struct vfsmount *vfsmnt) {\n"
        "\tstruct mount *mnt = real_mount(vfsmnt);\n\n"
        "\tif (mnt->mnt_id < DEFAULT_KSU_MNT_ID) {\n"
        "\t\tmntget(&mnt->mnt);\n"
        "\t\tdget(mnt->mnt.mnt_root);\n"
        "\t\treturn &mnt->mnt;\n"
        "\t}\n\n"
        "\tlock_mount_hash();\n"
        "\tfor (; mnt && mnt->mnt_parent && mnt != mnt->mnt_parent && mnt->mnt_id >= DEFAULT_KSU_MNT_ID; mnt = mnt->mnt_parent) { }\n"
        "\tmntget(&mnt->mnt);\n"
        "\tif (!mnt->mnt.mnt_root || IS_ERR(mnt->mnt.mnt_root)) {\n"
        "\t\tmntput(&mnt->mnt);\n"
        "\t\tunlock_mount_hash();\n"
        "\t\treturn vfsmnt;\n"
        "\t}\n"
        "\tdget(mnt->mnt.mnt_root);\n"
        "\tunlock_mount_hash();\n"
        "\treturn &mnt->mnt;\n"
        "}\n"
        "#endif\n"
    )
    ns_path.write_text(ns_path.read_text(encoding="utf-8") + ns_tail, encoding="utf-8")

    # D. fs/Makefile
    replace_once(
        source / "fs/Makefile",
        "\t\tstack.o fs_struct.o statfs.o fs_pin.o nsfs.o\n",
        "\t\tstack.o fs_struct.o statfs.o fs_pin.o nsfs.o\n\n"
        "obj-$(CONFIG_KSU_SUSFS) += susfs.o\n",
        "fs/Makefile susfs.o",
    )

    # E. fs/proc/task_mmu.c (OOS uses down_read_killable/up_read on mmap_sem)
    mmu_path = source / "fs/proc/task_mmu.c"
    replace_once(
        mmu_path,
        "#include <linux/ctype.h>\n\n#include <asm/elf.h>",
        "#include <linux/ctype.h>\n"
        "#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
        "#include <linux/susfs_def.h>\n"
        "#endif\n\n"
        "#include <asm/elf.h>",
        "task_mmu.c susfs_def.h",
    )
    replace_once(
        mmu_path,
        "static void\nshow_map_vma(struct seq_file *m, struct vm_area_struct *vma)",
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "extern void susfs_sus_kstat_spoof_show_map_vma(struct inode *inode, dev_t *out_dev, unsigned long *out_ino);\n"
        "#endif\n"
        "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
        "extern struct srcu_struct susfs_srcu_open_redirect;\n"
        "extern int susfs_open_redirect_spoof_show_map_vma_srcu(struct inode *inode, unsigned long *out_ino, dev_t *out_dev, char **out_spoofed_name);\n"
        "#endif\n\n"
        "static void\nshow_map_vma(struct seq_file *m, struct vm_area_struct *vma)",
        "task_mmu.c show_map_vma decls",
    )
    replace_once(
        mmu_path,
        "\tif (file) {\n"
        "\t\tstruct inode *inode = file_inode(vma->vm_file);\n"
        "\t\tdev = inode->i_sb->s_dev;\n"
        "\t\tino = inode->i_ino;\n"
        "\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;\n"
        "\t}",
        "\tif (file) {\n"
        "\t\tstruct inode *inode = file_inode(vma->vm_file);\n"
        "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
        "\t\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n"
        "\t\t\tchar *spoofed_redirected_name = NULL;\n"
        "\t\t\tint srcu_idx = srcu_read_lock(&susfs_srcu_open_redirect);\n"
        "\t\t\tint ret = susfs_open_redirect_spoof_show_map_vma_srcu(inode, &ino, &dev, &spoofed_redirected_name);\n"
        "\t\t\tif (!ret) {\n"
        "\t\t\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;\n"
        "\t\t\t\tstart = vma->vm_start;\n"
        "\t\t\t\tend = vma->vm_end;\n"
        "\t\t\t\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);\n"
        "\t\t\t\tseq_pad(m, ' ');\n"
        "\t\t\t\tif (spoofed_redirected_name)\n"
        "\t\t\t\t\tseq_puts(m, spoofed_redirected_name);\n"
        "\t\t\t\tseq_putc(m, '\\n');\n"
        "\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\t\treturn;\n"
        "\t\t\t}\n"
        "\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t}\n"
        "#endif\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "\t\tif (SUSFS_IS_INODE_SUS_MAP(inode))\n"
        "\t\t\treturn;\n"
        "#endif\n"
        "\t\tdev = inode->i_sb->s_dev;\n"
        "\t\tino = inode->i_ino;\n"
        "\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "\t\tsusfs_sus_kstat_spoof_show_map_vma(inode, &dev, &ino);\n"
        "#endif\n"
        "\t}",
        "task_mmu.c show_map_vma",
    )
    replace_once(
        mmu_path,
        "static int show_smap(struct seq_file *m, void *v)\n"
        "{\n"
        "\tstruct vm_area_struct *vma = v;\n"
        "\tstruct mem_size_stats mss;\n\n"
        "\tmemset(&mss, 0, sizeof(mss));",
        "static int show_smap(struct seq_file *m, void *v)\n"
        "{\n"
        "\tstruct vm_area_struct *vma = v;\n"
        "\tstruct mem_size_stats mss;\n\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
        "\t\treturn 0;\n"
        "#endif\n\n"
        "\tmemset(&mss, 0, sizeof(mss));",
        "task_mmu.c show_smap",
    )
    replace_once(
        mmu_path,
        "\tfor (vma = priv->mm->mmap; vma; vma = vma->vm_next) {\n"
        "\t\tsmap_gather_stats(vma, &mss);\n"
        "\t\tlast_vma_end = vma->vm_end;\n"
        "\t}",
        "\tfor (vma = priv->mm->mmap; vma; vma = vma->vm_next) {\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "\t\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
        "\t\t\tgoto bypass_orig_flow;\n"
        "#endif\n"
        "\t\tsmap_gather_stats(vma, &mss);\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "bypass_orig_flow:\n"
        "#endif\n"
        "\t\tlast_vma_end = vma->vm_end;\n"
        "\t}",
        "task_mmu.c show_smaps_rollup",
    )
    replace_once(
        mmu_path,
        "\tunsigned long start_vaddr;\n"
        "\tunsigned long end_vaddr;\n"
        "\tint ret = 0, copied = 0;\n\n"
        "\tif (!mm || !mmget_not_zero(mm))",
        "\tunsigned long start_vaddr;\n"
        "\tunsigned long end_vaddr;\n"
        "\tint ret = 0, copied = 0;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "\tstruct vm_area_struct *vma;\n"
        "#endif\n\n"
        "\tif (!mm || !mmget_not_zero(mm))",
        "task_mmu.c pagemap_read vma",
    )
    replace_once(
        mmu_path,
        "\t\tret = down_read_killable(&mm->mmap_sem);\n"
        "\t\tif (ret)\n"
        "\t\t\tgoto out_free;\n"
        "\t\tret = walk_page_range(start_vaddr, end, &pagemap_walk);\n"
        "\t\tup_read(&mm->mmap_sem);",
        "\t\tret = down_read_killable(&mm->mmap_sem);\n"
        "\t\tif (ret)\n"
        "\t\t\tgoto out_free;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "\t\tvma = find_vma(mm, start_vaddr);\n"
        "\t\tif (vma && vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
        "\t\t\tgoto bypass_orig_flow;\n"
        "#endif\n"
        "\t\tret = walk_page_range(start_vaddr, end, &pagemap_walk);\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "bypass_orig_flow:\n"
        "#endif\n"
        "\t\tup_read(&mm->mmap_sem);",
        "task_mmu.c pagemap_read walk",
    )

    # F. kernel/sys.c (SUSFS uname spoof only; no duplicate setresuid hook)
    replace_once(
        source / "kernel/sys.c",
        "SYSCALL_DEFINE1(newuname, struct new_utsname __user *, name)\n"
        "{\n"
        "\tstruct new_utsname tmp;\n\n"
        "\tdown_read(&uts_sem);\n"
        "\tmemcpy(&tmp, utsname(), sizeof(tmp));",
        "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
        "extern struct static_key_false susfs_is_uname_spoof_buffer_set;\n"
        "extern void susfs_spoof_uname(struct new_utsname *tmp);\n"
        "#endif\n\n"
        "SYSCALL_DEFINE1(newuname, struct new_utsname __user *, name)\n"
        "{\n"
        "\tstruct new_utsname tmp;\n\n"
        "\tdown_read(&uts_sem);\n"
        "\tmemcpy(&tmp, utsname(), sizeof(tmp));\n"
        "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
        "\tif (static_branch_likely(&susfs_is_uname_spoof_buffer_set))\n"
        "\t\tsusfs_spoof_uname(&tmp);\n"
        "#endif",
        "kernel/sys.c newuname",
    )

    # G. mm/memory.c (OOS uses <asm/pgtable.h> instead of <linux/pgtable.h>)
    mem_path = source / "mm/memory.c"
    replace_once(
        mem_path,
        "#include <asm/tlbflush.h>\n#include <asm/pgtable.h>\n",
        "#include <asm/tlbflush.h>\n#include <asm/pgtable.h>\n\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "#include <linux/susfs_def.h>\n"
        "#endif\n",
        "mm/memory.c susfs_def.h",
    )
    replace_once(
        mem_path,
        "\t\tvoid *maddr;\n"
        "\t\tstruct page *page = NULL;\n\n"
        "\t\tret = get_user_pages_remote(tsk, mm, addr, 1,",
        "\t\tvoid *maddr;\n"
        "\t\tstruct page *page = NULL;\n\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
        "\t\tvma = find_vma(mm, addr);\n"
        "\t\tif (vma && vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
        "\t\t\tbreak;\n"
        "#endif\n\n"
        "\t\tret = get_user_pages_remote(tsk, mm, addr, 1,",
        "mm/memory.c __access_remote_vm",
    )
    print("[SUSFS] Applied OOS-adapted hooks cleanly to all custom files")
