# 01 — System Profile & SAF Container Overview

[English](01-system-and-saf-overview.md) · [简体中文](../zh-CN/01-system-and-saf-overview.md) · [README](../../README.md)

## Target Scope

All observations come from a single retired, personally owned **ZTE ZXHN F610GV9** GPON ONT (no Wi-Fi radio) examined in an offline, fiber-disconnected environment after a physical factory reset.

| Field | Value |
|---|---|
| Hardware Model | ZTE ZXHN F610GV9 (GPON ONT, non-Wi-Fi) |
| Firmware | `V4.0.0P1T2` |
| Kernel | `Linux 4.19.136` (`armv7l`, SMP, Cortex-A9 `zx27912x` SoC family) |
| Host Userland | BusyBox `v1.17.2` |
| Plugin Runtime | OpenWrt-based SAF LXC container (`/opt/upt/framework/saf`, glibc `2.26`) |
| RAM / Flash | ~437 MiB usable RAM / 256 MiB NAND (`mtd0`, 128 KiB eraseblock) |
| Cloud Plugin State | Cloud-updated in mid-2024 (exact timestamp redacted); survived factory reset |

Device-specific serial numbers, MAC addresses, LOIDs, label credentials, and exact cloud-upgrade timestamps are intentionally omitted.

## Why Factory Reset Does Not Clear SAF Plugins

Inspecting `/proc/mtd` and active mount points explains why resetting the gateway does not remove operator plugins:

| Partition | Size | Name | Mount / Post-Reset Behavior |
|---|---:|---|---|
| `mtd1`–`mtd2` | 2 MiB each | `u-boot`, `others` | Bootloader and vendor reserved area |
| `mtd3`–`mtd4` | 2 MiB each | `parameter tags`, `wlan` | JFFS2 (`/tagparam`, `/wlan`) |
| `mtd5` | 8 MiB | `usercfg` | JFFS2 → `/userconfig` (**wiped to defaults on reset**) |
| `mtd6`–`mtd7` | 16 MiB each | `framework`, `framework1` | Read-only SquashFS → `/opt/upt/framework` (**preserved**) |
| `mtd8` | 6 MiB | `dbus` | JFFS2 → `/kmodule/usr/local/ct` (**preserved**) |
| `mtd9`–`mtd10` | 38 MiB each | `kernel1`, `kernel2` | Dual kernel slots |
| `mtd11` | 125 MiB | `plugin_data` | UBIFS (`ubi0_0`) → `/opt/upt/apps` (**preserved across reset**) |
| `mtd12`–`mtd13` | 34.25 / 38 MiB | `rootfs1`, `rootfs2` | Dual read-only JFFS2 root filesystems |

A physical reset clears user-level WAN/LAN/LOID configuration on `mtd5`, but leaves both the SAF runtime image (`mtd7`) and the writable cloud-plugin UBIFS volume (`mtd11`) intact. On the next boot, the host spawns `saf service`, which launches an LXC supervisor (`/opt/upt/framework/saf`) running `procd`, `ubusd`, `appmgr`, `uhttpd`, `cloudclient`, and `cloudclocal`.

## Active SAF Plugin Inventory

Even with the optical fiber unplugged and WAN unprovisioned, `appmgr` automatically started all 8 nested LXC plugin containers and loaded the out-of-tree DPI kernel module:

| Container / Daemon | Effective UID | Primary Role Identified |
|---|---:|---|
| `b01odmv3` (`m01-b01-inner`) | `0` | Main DPI, telemetry, terminal fingerprinting, and remote-control Lua runtime + loads `m01-b01.ko` |
| `opmaintainv3` | `0` | Diagnostics, MQTT orchestration, script runner, and companion `diagapps/` (including `diagterm`) |
| `redictv3` | `0` | `libpcap` DNS observer, raw-socket `fake_dns` responder, and `ipredictd` iptables DNAT/reject controller |
| `u01v3` | `0` | D-Bus `UniformSendMsg` relay sharing telemetry destinations with `m01` |
| `xrobotv3` | `0` | Network diagnostic probes (DNS, HTTP, traceroute, speed test) and upgrade config fetcher |
| `gamespeederv3` | `0` | Latency probes, heartbeat, and VPN/tunnel management APIs |
| `extccv3` | `200` | Per-MAC LAN host bandwidth control and gateway management hooks |
| `inter_conndv3` | `201` | Mesh/CoAP smart-roaming daemon listening on TCP `32768` (`10.0.3.5`) |
| `cloudclient` / `cloudclocal` | `1000` | Plugin lifecycle manager (install/upgrade/start/stop) and local registration service (TCP `17998`) |

Live `lsmod` simultaneously showed:

```text
m01_b01 110592 0 - Live 0xbf3f6000 (O)
```

## Key Takeaway

- **Observed live:** Factory-resetting an F610GV9 clears subscriber credentials and local settings, **not** the installed SAF plugin suite or the loaded `m01_b01` kernel module.
- **Next:** [02 — `m01-b01` Crypto & Lua Variant Diff](02-m01-crypto-and-lua-diff.md) examines how `m01-b01-inner` unpacks its encrypted Lua bundle and how this build compares against published baselines.
