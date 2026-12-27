# OnePlus 8 Pro (instantnoodlep) — OxygenOS 13.1 + KernelSU-Next + SUSFS v2.3.0

Automated kernel builder for **OnePlus 8 Pro (`instantnoodlep`, SM8250)** on **Stock OxygenOS 13.1 (`4.19.157-perf+`)**, combining:

- **Official OnePlus OSS base** (`OnePlusOSS/android_kernel_oneplus_sm8250` + `android_kernel_modules_and_devicetree_oneplus_sm8250`, branch `oneplus/sm8250_t_13.1_op8`)
- **SM8250 stock ABI & module signing preservation** (Clang 14, `CONFIG_MODVERSIONS=y`, `CONFIG_MODULE_SIG_FORCE=y` with embedded stock public certificate, OPlus protobuf-c layout restoration, OPlus native features export)
- **KernelSU-Next (`legacy`, manual hook mode + UAPI 5 + fork `su` pagefault retry fix)**
- **SUSFS v2.3.0 (NON-GKI)** adapted for OOS 4.19.157 (`vfs_kern_mount`, `IN_ALL_EVENTS`, `OPLUS_SECURE_GUARD`)

## Zero-Brick Safety Workflow

1. **Before flashing anything:** keep a backup of your exact stock `boot.img` (e.g. `IN2025_13.1.0.580(EX01)`).
2. **Match stock trust & config:** extract `stock.config` and `stock-trusted.pem` from your exact stock `boot.img` into `stock/` before building the final image so all 41 original `/vendor` and `/odm` `.ko` modules verify cleanly under `CONFIG_MODULE_SIG_FORCE=y`.
3. **Test in RAM first:** repack a test `boot-test.img` from your own stock `boot.img` and run:
   ```bash
   fastboot boot boot-test.img
   ```
   This boots the kernel temporarily in RAM without writing to flash partitions.
4. **Flash via TWRP:** once verified (Wi-Fi, touchscreen, FOD, audio, KernelSU-Next Manager, SUSFS), flash the `AnyKernel3.zip` in TWRP (preserves your exact stock ramdisk and DTB).
