# WPO-Tools

Cross-platform .NET 11 host utilities for discovering, flashing, backing up, inspecting, and servicing ARM UEFI mobile devices on Windows, Linux, and macOS.

[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](LICENSE)

<p>
  <img src="docs/media/wpo-tools-suite.png" alt="WPO-Tools servicing and flashing suite overview" width="100%" />
</p>

---

## Contents

1. [Tool Suite](#1-tool-suite)
2. [Common Commands](#2-common-commands)
3. [CLI Contract](#3-cli-contract)
4. [USB Modes](#4-usb-modes)
5. [Managed Libraries](#5-managed-libraries)
6. [Build](#6-build)
7. [Companion Repositories](#7-companion-repositories)
8. [License](#8-license)

---

## 1. Tool Suite

| Tool | Purpose | Host Support |
| --- | --- | --- |
| **`WPO-Flash`** | Multi-device flasher over WinUSB and `usbdevfs`: device info, mode switching, live GPT verification, stock FFU restore, and partition flashing with protected-partition guardrails. | Windows, Linux, macOS (offline checks on macOS) |
| **`WPO-Boot`** | Converts ARMv7 PIE ELF binaries to PE32 ARMNT `.efi`, stages `WPO-Bootloader.efi` into `EFIESP`, inspects UEFI boot policies, and drives `WPO USB FLASH` (`1209:5750`). | Windows, Linux, macOS |
| **`WPO-Device`** | Lists registered device profiles, discovers connected USB modes, inspects device identity, and exports primary GPTs. | Windows, Linux, macOS |
| **`WPO-Firmware`** | Verifies signed v1 FFU catalogs and chunk hashes, reconstructs factory GPT layouts, extracts partitions, and searches stock registry files. | Windows, Linux, macOS |
| **`WPO-Backup`** | Captures, verifies with two-pass SHA-256, and exports partitions from full eMMC or standalone partition backups. | Windows, Linux, macOS |
| **`WPO-Linux`** | Interacts with running devices over USB (`status`, `lock-status`, `unlock`, `cmd`, `shell`, `remote`, `screenshot`, `pull`, `push`), splits Qualcomm PIL `.mbn` images, packs `ext2` images, and runs QEMU boot tests. | Windows, Linux, macOS |
| **`WPO-Suite`** | Cross-platform desktop GUI built on the same typed libraries. | Windows, Linux, macOS |

---

## 2. Common Commands

```sh
# Discover connected devices and inspect bootloader state
WPO-Device discover
WPO-Boot wpo-info

# Flash a verified Data partition image via WPO USB FLASH
WPO-Boot wpo-flash-data <image-data.ext2>
WPO-Boot wpo-reboot

# Unlock a PIN-locked device over USB and run live commands
WPO-Linux lock-status
WPO-Linux unlock
WPO-Linux status
WPO-Linux screenshot screen.bmp

# Transfer files over USB
WPO-Linux push local.file /data/remote.file
WPO-Linux pull /data/remote.file local.file

# Inspect or extract a factory FFU image
WPO-Firmware inspect <factory.ffu>
WPO-Firmware layout <factory.ffu>
WPO-Firmware extract <factory.ffu> <partition> <output.bin>

# Verify a saved backup
WPO-Backup verify <capture-directory>
```

---

## 3. CLI Contract

- Every CLI accepts `--help`.
- Successful commands write structured JSON to `stdout`.
- Errors write JSON (`Code` and `Message`) to `stderr`.

| Exit Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Operation failed |
| `2` | Invalid command syntax or arguments |
| `3` | Required host transport unavailable |

---

## 4. USB Modes

| Mode | USB VID:PID | Transport | Purpose |
| --- | --- | --- | --- |
| **`WPO USB FLASH`** | `1209:5750` | WinUSB / `usbdevfs` | `WPO-Bootloader` servicing: RAM boot, `Data` partition flashing, partition readback, and reboot. |
| **Linux USB Gadget** | `1D6B:0104` | CDC ACM + CDC NCM + USB Mass Storage | Runtime monitor (`/dev/ttyGS0`), TCP control (`2324`) and shell (`2325`) over `usb0`, and user file transfer. Commands and storage are gated while PIN-locked. |
| **OEM Service Modes** | `0421:0714` | WinUSB | OEM Boot Manager (`NOKT`), Flash App (`NOKV`/`NOKXFR`/`NOKF`), and Phone Info (`NOKXPH`). |
| **FFU Download Loader** | `045E:062A` | WinUSB | Emergency stock recovery loader (`SimpleIO` v1/v2). |
| **Stock OS Service** | `0421:0661` | WinUSB | JSON-RPC 2.0 device queries (`ReadSwVersion`, `ReadManufacturerModelName`, `ReadProductCode`, `ReadBatteryLevel`). |

USB mode discovery uses Windows PnP, Linux `sysfs`, or macOS `ioreg`. Exact device identity is always queried directly from the connected device.

---

## 5. Managed Libraries

`WPO-Suite` and all CLI tools call the same .NET 11 libraries:

| Assembly | Scope |
| --- | --- |
| `WPO.Core` | FFU and GPT geometry, CRC/SHA-256 verification, capture validation |
| `WPO.Servicing` | USB discovery, device queries, backup capture, FFU flashing, UEFI security reads |
| `WPO.Firmware` | FFU inspection, factory layout parsing, partition extraction, registry search |
| `WPO.Backup` | Backup verification and partition export |
| `WPO.Boot` | PE32 ARMNT `.efi` builder, `EFIESP` staging, `WPO USB FLASH` client, live USB monitor client |
| `WPO.Linux` | Qualcomm PIL splitting, `ext2` image builder, initramfs helpers, QEMU boot testing |
| `WPO.Windows` | Windows WinUSB transport and storage enumeration |

---

## 6. Build

**Prerequisites:** .NET 11 SDK (version specified in `global.json`).

```sh
dotnet build WPO-Tools.slnx -c Release
dotnet run --project Source/Tools/WPO.SelfTest -c Release
dotnet run --project Source/Tools/WPO.Device -c Release -- profiles
dotnet run --project Source/Apps/WPO.Suite -c Release
```

---

## 7. Companion Repositories

- Operating system: [LUMOS](https://github.com/Open-System-Query/lumos)
- Bootloader: [WPO-Bootloader](https://github.com/Windows-Phone-Online/wpo-bootloader)
- Shared Linux early userspace: [WPO-Linux-Core](https://github.com/Windows-Phone-Online/wpo-linux-core)
- Cross-platform builder: [WPO-Builder](https://github.com/Windows-Phone-Online/wpo-builder)
- Reference device BSP: [WPO-Device-Nokia-Lumia-1520](https://github.com/Windows-Phone-Online/wpo-device-nokia-lumia-1520)

---

## 8. License

GPL-2.0-only. See [LICENSE](LICENSE).
