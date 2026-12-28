#!/usr/bin/env python3
"""Build OnePlus 8 Pro OxygenOS 13.1 (4.19.157-perf+) kernel with KernelSU-Next and SUSFS v2.3.0."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys

from patch_oos_kernel import (
    apply_manual_hooks,
    apply_oos_adapted_susfs,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]

PINNED = {
    "kernel": ("https://github.com/OnePlusOSS/android_kernel_oneplus_sm8250.git", "1d2678a3548f4825447f17b25a5cc1754c4cd1ae"),
    "vendor": ("https://github.com/OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8250.git", "01fb3921e0f57c338c95f9bcbe1a9938821c7e6d"),
    "daxiaamu": ("https://github.com/daxiaamu/BakaSU-OnePlus-Legacy.git", "7711c912ea3994b6481139e73b925bb9bed34a28"),
    "ksu_next": ("https://github.com/KernelSU-Next/KernelSU-Next.git", "0b17f24246db5c80c056b92c15bcad2b77f1276e"),
    "tb128fu": ("https://github.com/6078HITHEDAY/tb128fu-kernelsu-next-reference.git", "54dbc5ac847872d16fb268cb4072bd37d9ee7d5c"),
    "anykernel3": ("https://github.com/osm0sis/AnyKernel3.git", "master"),
}


def run(*args: object, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None) -> None:
    print("+", " ".join(map(str, args)), flush=True)
    subprocess.run(list(map(str, args)), cwd=cwd, env=env, check=True)


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def checkout(url: str, ref: str, dest: pathlib.Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    run("git", "init", "--quiet", dest)
    run("git", "remote", "add", "origin", url, cwd=dest)
    run("git", "fetch", "--no-tags", "--depth=1", "origin", ref, cwd=dest)
    run("git", "checkout", "--detach", "FETCH_HEAD", cwd=dest)


def verify_embedded_certificate(image: pathlib.Path, system_map: pathlib.Path, pem_path: pathlib.Path) -> None:
    symbols: dict[str, int] = {}
    for line in system_map.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 3:
            symbols[parts[2]] = int(parts[0], 16)
    raw = image.read_bytes()
    base = symbols["_text"]
    offset = symbols["system_certificate_list"] - base
    size = struct.unpack_from("<Q", raw, symbols["system_certificate_list_size"] - base)[0]
    if not (0 <= offset < offset + size <= len(raw)):
        raise RuntimeError("Invalid system_certificate_list bounds in Image")
    data = raw[offset : offset + size]
    embedded_der_hashes: set[str] = set()
    while data:
        if len(data) < 4 or data[0] != 0x30:
            raise RuntimeError("Malformed ASN.1 certificate in Image")
        if data[1] & 0x80:
            n = data[1] & 0x7F
            length = 2 + n + int.from_bytes(data[2 : 2 + n], "big")
        else:
            length = 2 + data[1]
        embedded_der_hashes.add(hashlib.sha256(data[:length]).hexdigest())
        data = data[length:]

    import base64
    pem_text = pem_path.read_text(encoding="utf-8")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem_text, flags=re.S)
    expected = {hashlib.sha256(base64.b64decode(b)).hexdigest() for b in blocks}
    if not expected or not expected <= embedded_der_hashes:
        raise RuntimeError("Compiled Image does not embed expected stock module signing certificate(s)")
    print(f"[+] Verified embedded module trust certificates: {sorted(expected)}")


def main() -> None:
    work = ROOT / ".work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    source = work / "kernel/msm-4.19"
    modules = work / "modules"
    daxiaamu = work / "daxiaamu"
    tb128fu = work / "tb128fu"
    ak3 = work / "AnyKernel3"
    output = work / "obj"

    checkout(*PINNED["kernel"], source)
    checkout(*PINNED["vendor"], modules)
    checkout(*PINNED["daxiaamu"], daxiaamu)
    checkout(*PINNED["tb128fu"], tb128fu)
    checkout(*PINNED["anykernel3"], ak3)

    # 1. Apply daxiaamu vendor patch & restore stock OPlus netlink protobuf-c ABI
    run("git", "apply", "--check", daxiaamu / "patches/vendor-oneplus-8.patch", cwd=modules)
    run("git", "apply", daxiaamu / "patches/vendor-oneplus-8.patch", cwd=modules)
    sys.path.insert(0, str(daxiaamu / "scripts"))
    import prepare_protocol  # type: ignore

    prepare_protocol.ROOT = daxiaamu
    profile = json.loads((daxiaamu / "devices/oneplus-8-pro.json").read_text(encoding="utf-8"))
    proto_info = prepare_protocol.prepare(modules, profile)
    print("[+] Restored stock OPlus netlink protocol:", proto_info["message_count"], "messages")

    # 2. Setup OnePlus vendor symlink & overlay (including techpack)
    (work / "vendor").symlink_to(modules / "vendor", target_is_directory=True)
    overlay = modules / "kernel/msm-4.19"
    for item in overlay.rglob("*"):
        if item.is_dir() and not item.is_symlink():
            continue
        target = source / item.relative_to(overlay)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            if item.is_symlink() and target.is_symlink() and os.readlink(item) == os.readlink(target):
                continue
            if not item.is_symlink() and not target.is_symlink() and sha256(item) == sha256(target):
                continue
            raise RuntimeError(f"Vendor overlay conflict: {target}")
        if item.is_symlink():
            target.symlink_to(os.readlink(item))
        else:
            shutil.copyfile(item, target)

    # 3. Apply daxiaamu SM8250 link compatibility patch (also fixes fs/namespace.c OPLUS_MOUNT_BLOCK guard)
    run("git", "apply", "--check", daxiaamu / "patches/compat-sm8250.patch", cwd=source)
    run("git", "apply", daxiaamu / "patches/compat-sm8250.patch", cwd=source)

    # Restore stock RTIC_BSS placement in vmlinux.lds.S (GNU ld 2.27 handles it natively, matching stock OOS 13.1)
    lds_path = source / "arch/arm64/kernel/vmlinux.lds.S"
    lds_txt = lds_path.read_text(encoding="utf-8")
    if "#define BSS_FIRST_SECTIONS RTIC_BSS\n" in lds_txt and "\tHEAD_SYMBOLS\n}" in lds_txt:
        lds_txt = lds_txt.replace("#define BSS_FIRST_SECTIONS RTIC_BSS\n", "", 1)
        lds_txt = lds_txt.replace(
            "\tHEAD_SYMBOLS\n}",
            "\tHEAD_SYMBOLS\n\n\t.bss : {\t\t\t/* bss segment\t\t*/\n         RTIC_BSS\n\t}\n}",
            1,
        )
        lds_path.write_text(lds_txt, encoding="utf-8")
        print("[+] Restored stock RTIC_BSS placement in arch/arm64/kernel/vmlinux.lds.S")

    skip_ksu_susfs = os.environ.get("SKIP_KSU_SUSFS", "false").lower() == "true"
    if not skip_ksu_susfs:
        # 4. Checkout KernelSU-Next legacy + apply tb128fu UAPI5/manual-retry/SUSFS-v2.3.0 patches
        ksu_dir = source / "KernelSU-Next"
        checkout(*PINNED["ksu_next"], ksu_dir)
        ksu_patch = tb128fu / "patches/ksu-next/combined.diff"
        run("git", "apply", "--check", ksu_patch, cwd=ksu_dir)
        run("git", "apply", ksu_patch, cwd=ksu_dir)
        (source / "drivers/kernelsu").symlink_to("../KernelSU-Next/kernel", target_is_directory=True)

        # 5. Apply manual hooks + OOS 4.19.157 SUSFS v2.3.0
        apply_manual_hooks(source)
        apply_oos_adapted_susfs(source, tb128fu)
    else:
        print("[DIAG] SKIP_KSU_SUSFS=true: building clean OnePlusOSS baseline without KSU-Next or SUSFS")

    if os.environ.get("DIAG_KMSG", "false").lower() == "true":
        ver_c = source / "fs/proc/version.c"
        ver_txt = ver_c.read_text(encoding="utf-8")
        needle = "#include <linux/utsname.h>\n"
        inject_inc = (
            "#include <linux/utsname.h>\n"
            "#include <linux/cred.h>\n"
            "#include <linux/kmsg_dump.h>\n"
            "#include <linux/slab.h>\n"
            "#include <linux/string.h>\n"
            "#include <linux/uidgid.h>\n"
        )
        old_fn = (
            "\tseq_printf(m, linux_proc_banner,\n"
            "\t\tutsname()->sysname,\n"
            "\t\tutsname()->release,\n"
            "\t\tutsname()->version);\n"
            "\treturn 0;"
        )
        new_fn = (
            "\tseq_printf(m, linux_proc_banner,\n"
            "\t\tutsname()->sysname,\n"
            "\t\tutsname()->release,\n"
            "\t\tutsname()->version);\n"
            "\tif (uid_eq(current_uid(), KUIDT_INIT(2000))) {\n"
            "\t\tstatic const char * const keys[] = {\n"
            "\t\t\t\"pil\", \"subsys\", \"glink\", \"adsp\", \"cdsp\", \"slpi\",\n"
            "\t\t\t\"rpmsg\", \"qrtr\", \"fastrpc\", \"firmware\", \"fallback\",\n"
            "\t\t\t\"smp2p\", \"scm\", \"avc:\", \"ksu\", \"susfs\", \"SUSFS\",\n"
            "\t\t\t\"Error\", \"error\", \"ERROR\", \"failed\", \"Failed\", NULL\n"
            "\t\t};\n"
            "\t\tstruct kmsg_dumper dumper = { .active = true };\n"
            "\t\tchar *line = kmalloc(1024, GFP_KERNEL);\n"
            "\t\tsize_t len, total = 0;\n"
            "\t\tint i;\n"
            "\t\tif (line) {\n"
            "\t\t\tkmsg_dump_rewind(&dumper);\n"
            "\t\t\twhile (total < 262144 && kmsg_dump_get_line(&dumper, true, line, 1024, &len)) {\n"
            "\t\t\t\tline[len < 1024 ? len : 1023] = '\\0';\n"
            "\t\t\t\tfor (i = 0; keys[i]; i++) {\n"
            "\t\t\t\t\tif (strstr(line, keys[i])) {\n"
            "\t\t\t\t\t\tseq_write(m, line, len);\n"
            "\t\t\t\t\t\ttotal += len;\n"
            "\t\t\t\t\t\tbreak;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tkfree(line);\n"
            "\t\t}\n"
            "\t}\n"
            "\treturn 0;"
        )
        if needle not in ver_txt or old_fn not in ver_txt:
            raise RuntimeError("DIAG_KMSG: unexpected fs/proc/version.c layout")
        ver_c.write_text(ver_txt.replace(needle, inject_inc, 1).replace(old_fn, new_fn, 1), encoding="utf-8")
        print("[DIAG] Enabled shell-only kmsg dump via /proc/version (RAM diagnostic only)")

    # 6. Prepare stock config and stock module trust certificate
    stock_cfg = ROOT / "stock/stock.config"
    if not stock_cfg.is_file():
        stock_cfg = daxiaamu / "configs/stock/oneplus-8-pro/oxygenos.config"
        print("[!] Using baseline IN2023 oxygenos.config (provide stock/stock.config for exact IN2025 .580 match)")
    else:
        print("[+] Using custom stock/stock.config")

    stock_pem = ROOT / "stock/stock-trusted.pem"
    if not stock_pem.is_file():
        stock_pem = daxiaamu / "compat/module-certificates/oneplus-8-pro/oxygenos-0.pem"
        print("[!] Using baseline IN2023 oxygenos-0.pem (provide stock/stock-trusted.pem for exact IN2025 .580 match)")
    else:
        print("[+] Using custom stock/stock-trusted.pem")

    (source / "certs/stock-trusted.pem").write_bytes(stock_pem.read_bytes())
    (source / ".scmversion").write_text("", encoding="utf-8")

    output.mkdir(parents=True)
    shutil.copyfile(stock_cfg, output / ".config")

    localversion = os.environ.get("KSU_LOCALVERSION", "-perf+")
    susfs_log = os.environ.get("SUSFS_ENABLE_LOG", "true").lower() == "true"

    ksu_fragment = (
        [
            "CONFIG_KSU=y",
            "CONFIG_KSU_MANUAL_HOOK=y",
            "# CONFIG_KSU_SYSCALL_TABLE_HOOK is not set",
            "# CONFIG_KSU_KPROBES_HOOK is not set",
            "CONFIG_KSU_SUSFS=y",
            "CONFIG_KSU_SUSFS_SUS_PATH=y",
            "CONFIG_KSU_SUSFS_SUS_MOUNT=y",
            "CONFIG_KSU_SUSFS_SUS_KSTAT=y",
            "CONFIG_KSU_SUSFS_SPOOF_UNAME=y",
            "CONFIG_KSU_SUSFS_ENABLE_LOG=y" if susfs_log else "# CONFIG_KSU_SUSFS_ENABLE_LOG is not set",
            "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y",
            "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y",
            "CONFIG_KSU_SUSFS_OPEN_REDIRECT=y",
            "CONFIG_KSU_SUSFS_SUS_MAP=y",
        ]
        if not skip_ksu_susfs
        else []
    )
    fragment = "\n".join(
        [
            "",
            *ksu_fragment,
            "CONFIG_KALLSYMS=y",
            "CONFIG_KALLSYMS_ALL=y",
            "CONFIG_MODVERSIONS=y",
            "CONFIG_MODULE_SIG=y",
            "CONFIG_MODULE_SIG_FORCE=y",
            'CONFIG_SYSTEM_TRUSTED_KEYS="certs/stock-trusted.pem"',
            f'CONFIG_LOCALVERSION="{localversion}"',
            "# CONFIG_LOCALVERSION_AUTO is not set",
            "# CONFIG_OPLUS_ROOT_CHECK is not set",
            "# CONFIG_OPLUS_MOUNT_BLOCK is not set",
            "# CONFIG_OPLUS_EXECVE_BLOCK is not set",
            "",
        ]
    )
    with (output / ".config").open("a", encoding="utf-8") as f:
        f.write(fragment)

    # 7. Configure stock-matching AOSP toolchain (clang-r383902b1 + binutils 2.27 ld.bfd)
    import base64
    import urllib.request

    tools_lock = json.loads((daxiaamu / "tools.lock.json").read_text(encoding="utf-8"))
    tc_root = work / "toolchains"
    tc_root.mkdir(parents=True, exist_ok=True)

    clang_lock = tools_lock["android_clang"]
    clang_repo = tc_root / clang_lock["commit"]
    clang_bin = clang_repo / clang_lock["directory"] / "bin"
    if not (clang_bin / "clang").exists():
        clang_repo.mkdir(parents=True, exist_ok=True)
        run("git", "init", "--quiet", clang_repo)
        run("git", "remote", "add", "origin", clang_lock["repository"], cwd=clang_repo)
        run("git", "config", "remote.origin.promisor", "true", cwd=clang_repo)
        run("git", "config", "remote.origin.partialclonefilter", "blob:none", cwd=clang_repo)
        run("git", "sparse-checkout", "set", clang_lock["directory"], cwd=clang_repo)
        run("git", "fetch", "--filter=blob:none", "--depth=1", "origin", clang_lock["commit"], cwd=clang_repo)
        run("git", "checkout", "--detach", "FETCH_HEAD", cwd=clang_repo)
    clang_ver = subprocess.check_output([str(clang_bin / "clang"), "--version"], text=True).splitlines()[0]
    if clang_lock["version_string"] not in clang_ver:
        raise RuntimeError(f"Unexpected AOSP clang version: {clang_ver}")
    print(f"[+] Using AOSP clang: {clang_ver}")

    ld_lock = tools_lock["legacy_aarch64_ld"]
    ld_dir = tc_root / ld_lock["commit"]
    ld_bin = ld_dir / ld_lock["filename"]
    if not ld_bin.is_file() or sha256(ld_bin) != ld_lock["sha256"]:
        raw_ld = base64.b64decode(urllib.request.urlopen(ld_lock["url"], timeout=120).read())
        if hashlib.sha256(raw_ld).hexdigest() != ld_lock["sha256"]:
            raise RuntimeError("Legacy AOSP ld.bfd checksum mismatch")
        ld_dir.mkdir(parents=True, exist_ok=True)
        ld_bin.write_bytes(raw_ld)
    ld_bin.chmod(0o755)
    ld_ver = subprocess.check_output([str(ld_bin), "--version"], text=True).splitlines()[0]
    if ld_ver != ld_lock["version_string"]:
        raise RuntimeError(f"Unexpected legacy ld version: {ld_ver}")
    print(f"[+] Using AOSP linker: {ld_ver}")

    # 8. Export OPlus native features & run olddefconfig + compile
    env = dict(os.environ, ARCH="arm64", SUBARCH="arm64")
    env["PATH"] = f"{clang_bin}:{ld_dir}:{env['PATH']}"
    native_features: dict[str, str] = {}
    for line in (source / "oplus_native_features.mk").read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"([A-Z][A-Z0-9_]*)=(.*)", line.strip())
        if m:
            native_features[m.group(1)] = m.group(2)
    env.update(native_features)

    make_opts = [
        "make",
        "-C",
        str(source),
        f"O={output}",
        "ARCH=arm64",
        "CC=clang",
        f"LD={ld_lock['filename']}",
        "AR=llvm-ar",
        "NM=llvm-nm",
        "OBJCOPY=aarch64-linux-gnu-objcopy",
        "OBJDUMP=llvm-objdump",
        "STRIP=llvm-strip",
        "CLANG_TRIPLE=aarch64-linux-gnu-",
        "CROSS_COMPILE=aarch64-linux-gnu-",
        "CROSS_COMPILE_ARM32=arm-linux-gnueabi-",
        "OPLUS_FEATURE_SECURE_GUARD=yes",
        "OPLUS_FEATURE_SECURE_ROOTGUARD=no",
        "OPLUS_FEATURE_SECURE_MOUNTGUARD=no",
        "OPLUS_FEATURE_SECURE_EXECGUARD=no",
        "OPLUS_FEATURE_SECURE_KEYINTERFACESGUARD=no",
        "KCFLAGS=-gdwarf-4",
        "BRAND_SHOW_FLAG=oneplus",
        "LOCALVERSION=",
    ]

    run(*make_opts, "olddefconfig", env=env)
    final_cfg = (output / ".config").read_text(encoding="utf-8").splitlines()
    required_cfgs = (
        (
            "CONFIG_KSU=y",
            "CONFIG_KSU_MANUAL_HOOK=y",
            "CONFIG_KSU_SUSFS=y",
            "CONFIG_KSU_SUSFS_SUS_PATH=y",
            "CONFIG_KSU_SUSFS_SUS_MOUNT=y",
            "CONFIG_KSU_SUSFS_SUS_KSTAT=y",
            "CONFIG_KSU_SUSFS_SUS_MAP=y",
            "CONFIG_MODVERSIONS=y",
            "CONFIG_MODULE_SIG_FORCE=y",
        )
        if not skip_ksu_susfs
        else ("CONFIG_MODVERSIONS=y", "CONFIG_MODULE_SIG_FORCE=y")
    )
    for req in required_cfgs:
        if req not in final_cfg:
            raise RuntimeError(f"Required config missing after olddefconfig: {req}")

    run(*make_opts, "headers_install", env=env)
    run(*make_opts, f"-j{os.cpu_count() or 2}", "Image", env=env)

    image = output / "arch/arm64/boot/Image"
    system_map = output / "System.map"
    actual_release = (output / "include/config/kernel.release").read_text(encoding="utf-8").strip()
    verify_embedded_certificate(image, system_map, stock_pem)

    # 8. Package AnyKernel3 zip + artifacts
    out_dir = ROOT / "out"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    slim_artifact = os.environ.get("SLIM_ARTIFACT", "false").lower() == "true"
    if slim_artifact:
        import gzip
        (out_dir / "Image.gz").write_bytes(gzip.compress(image.read_bytes(), compresslevel=6))
        manifest = {
            "device": "instantnoodlep",
            "os": "OxygenOS 13.1",
            "kernel_release": actual_release,
            "skip_ksu_susfs": skip_ksu_susfs,
            "diag_kmsg": os.environ.get("DIAG_KMSG", "false").lower() == "true",
            "custom_stock_config": (ROOT / "stock/stock.config").is_file(),
            "custom_stock_cert": (ROOT / "stock/stock-trusted.pem").is_file(),
            "image_sha256": sha256(image),
        }
        (out_dir / "build.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print("[+] Slim build complete:", json.dumps(manifest, indent=2))
        return

    shutil.copyfile(image, out_dir / "Image")
    shutil.copyfile(output / ".config", out_dir / "kernel.config")
    shutil.copyfile(system_map, out_dir / "System.map")
    if (output / "Module.symvers").is_file():
        shutil.copyfile(output / "Module.symvers", out_dir / "Module.symvers")

    for sub in (".git", "modules", "patch", "ramdisk"):
        target_sub = ak3 / sub
        if target_sub.exists():
            shutil.rmtree(target_sub)
    shutil.copyfile(image, ak3 / "Image")
    anykernel_sh = """### AnyKernel3 Ramdisk Mod Script
## osm0sis @ xda-developers

### AnyKernel setup
# global properties
properties() { '
kernel.string=OOS 13.1 KernelSU-Next + SUSFS v2.3.0 (OnePlus 8 Pro)
do.devicecheck=1
do.modules=0
do.systemless=1
do.cleanup=1
do.cleanuponabort=0
device.name1=instantnoodlep
device.name2=OnePlus8Pro
device.name3=IN2025
device.name4=IN2023
device.name5=OP8Pro
supported.versions=
supported.patchlevels=
supported.vendorpatchlevels=
'; } # end properties

# boot shell variables
BLOCK=boot;
IS_SLOT_DEVICE=1;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=auto;

# import functions/variables and setup patching - see for reference (DO NOT REMOVE)
. tools/ak3-core.sh;

# boot install (replace kernel Image only; preserve stock ramdisk & DTB)
split_boot;
flash_boot;
## end boot install
"""
    (ak3 / "anykernel.sh").write_bytes(anykernel_sh.encode("utf-8"))

    zip_name = "OP8Pro-OOS13.1-KSU-Next-SUSFS-v2.3.0-AK3.zip"
    run("zip", "-r9", str(out_dir / zip_name), ".", "-x", "README.md", "*placeholder", cwd=ak3)

    manifest = {
        "device": "instantnoodlep",
        "os": "OxygenOS 13.1",
        "kernel_release": actual_release,
        "kernelsu_next_commit": "0b17f242",
        "susfs_version": "v2.3.0 (NON-GKI)",
        "hook_mode": "manual",
        "custom_stock_config": (ROOT / "stock/stock.config").is_file(),
        "custom_stock_cert": (ROOT / "stock/stock-trusted.pem").is_file(),
        "image_sha256": sha256(out_dir / "Image"),
        "ak3_zip_sha256": sha256(out_dir / zip_name),
    }
    (out_dir / "build.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS").write_text(
        f"{manifest['image_sha256']}  Image\n{manifest['ak3_zip_sha256']}  {zip_name}\n",
        encoding="utf-8",
    )
    print("[+] Build complete:", json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
