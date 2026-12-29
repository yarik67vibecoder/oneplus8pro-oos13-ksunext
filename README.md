# OnePlus 8 Pro (`instantnoodlep` / `IN2025`) — OxygenOS 13.1 KernelSU-Next + SUSFS v2.3.0

Кастомное тихое ядро для **OnePlus 8 Pro (`instantnoodlep`, SM8250)** на базе **OxygenOS 13.1 (`IN2025_13.1.0.590+` / `.591`, security patch `2024-06-05`)** с интегрированными **KernelSU-Next (`0b17f242`, manual hooks + UAPI 5 + preinit)** и **SUSFS v2.3.0 (NON-GKI)**.

> **English summary:** Clean, production-quiet custom kernel (`4.19.157-perf+`) built on `TropsPk/Tropsi_X_Kernel_SM8250@99d43625` with KernelSU-Next `0b17f242` and SUSFS v2.3.0 for OnePlus 8 Pro (`instantnoodlep`) running **OxygenOS 13.1 (`2024-06-05`, `.590` / `.591`)**. Tested on hardware (`IN2025_13.1.0.590` & `IN2025_13.1.0.591`).

---

## ⚠️ ВАЖНЫЕ ПРЕДУПРЕЖДЕНИЯ (прочитайте до прошивки!)

1. **Только OxygenOS 13.1 с патчем безопасности `2024-06-05` (`IN2025_13.1.0.590` / `.591` и новее)!**  
   На более старых сборках (например `.580` с патчем `2023-06-05`) ядра на этой базе не поднимают FastRPC/GLINK (`wait_for_err_ready()`).
2. **Всегда пересобирайте `boot.img` на РОДНОМ `boot.img` вашей прошивки и региона!**  
   Не прошивайте чужой `boot.img` от другого региона (`IN2023` на `IN2025` и т.п.).
3. **Сначала проверяйте в ОЗУ (`fastboot boot`), а не прошивайте сразу!**
4. **`vbmeta` и риск сброса данных:**  
   На Android 13 прошивка кастомного `boot` **без** отключения проверки AVB на `vbmeta` (`--disable-verity --disable-verification`) приведёт к **Orange State bootloop**. При этом изменение флагов `vbmeta` может спровоцировать **сброс `userdata`** — **обязательно сделайте резервную копию данных и родных `boot` + `vbmeta` вашего активного слота!**
5. Всё делается на ваш страх и риск.

---

## Основные характеристики

| Параметр | Значение |
|---|---|
| Устройство | OnePlus 8 Pro (`instantnoodlep` / `IN2025`, SM8250) |
| Прошивка | OxygenOS 13.1 (`IN2025_13.1.0.590` / `IN2025_13.1.0.591`, `2024-06-05`) |
| База ядра | `TropsPk/Tropsi_X_Kernel_SM8250@99d43625` (`Staging`) |
| Версия ядра (`uname -r`) | `4.19.157-perf+` |
| Root | **KernelSU-Next** (`0b17f242`, manual hooks, UAPI 5, preinit) |
| Скрытие | **SUSFS v2.3.0 (NON-GKI)** |
| Отладочные логи | Отключены (`susfs_log=false`, `diag_kmsg=false`, чистый `/proc/version`) |
| Сборка | GitHub Actions (`scripts/build_tropsi.py` + `.github/workflows/build-tropsi.yml`) |

---

## Проверено на реальном железе (`IN2025_13.1.0.590` и `.591`)

- ✅ Загрузка до `sys.boot_completed=1` (~23–28 с, быстрее/на уровне стока)
- ✅ Все **20** `qcom,glink:*` / `rpmsg` каналов (`adsp`, `cdsp`, `slpi`, `npu`, `cvpss`, `a650_zap`, `venus` ONLINE)
- ✅ Wi-Fi и мобильная сеть
- ✅ Звук
- ✅ Тачскрин и отпечаток пальца
- ✅ Камера и автояркость
- ✅ KernelSU-Next Manager («Работает», `uid=0 context=u:r:ksu:s0`)
- ✅ SUSFS v2.3.0 (`susfs4ksu v2.3.0-R28` → `status: ✅ SuS ඞ`, `verifiedbootstate=green`, стоковый `uname -a`)
- ⚠️ NFC — не проверялся

---

## Установка (через `repack` на родной `boot.img`)

1. Сделайте **полный бэкап данных** (`/sdcard/` и важные приложения).
2. Сохраните **родные** `boot.img` и `vbmeta.img` вашего текущего слота (`_a` или `_b`).
3. Перепакуйте скачанный `Image` из Release в ваш родной `boot.img` (скриптом `scripts/repack_boot.ps1` на Windows или через AnyKernel3/magiskboot).
4. **Обязательный тест в ОЗУ (ничего не прошивает!):**
   ```bash
   fastboot boot boot-repacked.img
   ```
   Убедитесь, что система загрузилась, связь/звук/камера/экран работают, KernelSU-Next пишет «Работает».
5. **Постоянная установка** (замените `_b` на ваш активный слот из `fastboot getvar current-slot`):
   ```bash
   fastboot --disable-verity --disable-verification flash vbmeta_b vbmeta-stock.img
   fastboot flash boot_b boot-repacked.img
   fastboot reboot
   ```
6. Откат в сток (при необходимости):
   ```bash
   fastboot flash vbmeta_b vbmeta-stock.img
   fastboot flash boot_b boot-stock.img
   fastboot reboot
   ```

---

## Рекомендуемые модули (проверено на `IN2025_13.1.0.591`)

- **`susfs4ksu`** (`v2.3.0-R28`) — в `config.sh`: `susfs_log=0`, `spoof_cmdline=1`, `avc_log_spoofing=1`, `umount_for_zygote_iso_service=1`, `spoof_uname=1` (точная строка стокового `.591`: `#1 SMP PREEMPT Sat Oct 11 17:02:28 CST 2025`)
- **`NyaZygisk`** (`HSSkyBoy/NyaZygisk v2.7.2`) — заметно меньше следов в Duck Detector, чем `ReZygisk` (закрыл `Zygisk ptrace` DANGER, `Memory` и `System Properties` warnings)
- **`Vector`** (`JingMatrix/Vector v2.2`) + **`Hide My Applist v3.8.3`** (скрывает `com.rifsxd.ksunext` и модули от банков и детекторов)
- **`PlayIntegrityFork`** (`osm0sis/PlayIntegrityFork`) + **`Tricky Store`** (для `BASIC`, а при наличии собственного валидного аппаратного `keybox.xml` — `DEVICE`/`STRONG`)

---

## Сборка из исходников

Репозиторий содержит workflow `.github/workflows/build-tropsi.yml` и скрипт `scripts/build_tropsi.py`. По умолчанию оба флага отладки выключены (`susfs_log=false`, `diag_kmsg=false`).

## Благодарности / Credits

- [TropsPk/Tropsi_X_Kernel_SM8250](https://github.com/TropsPk/Tropsi_X_Kernel_SM8250) — база ядра SM8250
- [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next) — root-решение
- [simonpunk / sidex15 (SUSFS)](https://github.com/sidex15/ksu_module_susfs) — скрытие на уровне ядра
- [HSSkyBoy/NyaZygisk](https://github.com/HSSkyBoy/NyaZygisk) — Zygisk-реализация
- [JingMatrix/Vector](https://github.com/JingMatrix/Vector) — современный Xposed-фреймворк
