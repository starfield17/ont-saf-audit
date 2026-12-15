# 01 — 系统概况与 SAF 容器框架总览

[English](../en/01-system-and-saf-overview.md) · [简体中文](01-system-and-saf-overview.md) · [README](../../README.zh-CN.md)

## 研究对象与环境边界

本系列笔记基于一台个人自有、已退役的 **ZTE ZXHN F610GV9** GPON 光猫（无 Wi-Fi 版本）。全部观察均在物理长按复位、完全断开光纤的纯离线隔离环境下完成。

| 项目 | 规格 / 状态 |
|---|---|
| 硬件型号 | ZTE ZXHN F610GV9（GPON 天翼网关，无 Wi-Fi） |
| 固件版本 | `V4.0.0P1T2` |
| 内核版本 | `Linux 4.19.136`（`armv7l` SMP，Cortex-A9，`zx27912x` 平台） |
| 宿主机用户态 | BusyBox `v1.17.2` |
| 插件运行环境 | 基于 OpenWrt 的 SAF LXC 容器（`/opt/upt/framework/saf`，glibc `2.26`） |
| 内存 / 闪存 | 约 437 MiB 可用内存 / 256 MiB NAND（`mtd0`，128 KiB 擦除块） |
| 云端插件状态 | 2024 年中曾通过云平台更新（精确时间戳已脱敏），物理复位后仍保留 |

为避免单机溯源，设备 MAC、GPON SN、LOID、机身贴纸账密与精确到秒的升级时间戳均已移除。

## 为什么物理复位不会清空 SAF 插件？

查看 `/proc/mtd` 与挂载表可以清楚看到分区职责隔离：

| 分区 | 大小 | 名称 | 挂载点与复位后表现 |
|---|---:|---|---|
| `mtd1`–`mtd2` | 各 2 MiB | `u-boot`、`others` | 引导与厂商保留区 |
| `mtd3`–`mtd4` | 各 2 MiB | `parameter tags`、`wlan` | JFFS2（`/tagparam`、`/wlan`） |
| `mtd5` | 8 MiB | `usercfg` | JFFS2 → `/userconfig`（**复位后清空回默认**） |
| `mtd6`–`mtd7` | 各 16 MiB | `framework`、`framework1` | 只读 SquashFS → `/opt/upt/framework`（**完整保留**） |
| `mtd8` | 6 MiB | `dbus` | JFFS2 → `/kmodule/usr/local/ct`（**保留**） |
| `mtd9`–`mtd10` | 各 38 MiB | `kernel1`、`kernel2` | 双内核槽位 |
| `mtd11` | 125 MiB | `plugin_data` | UBIFS（`ubi0_0`）→ `/opt/upt/apps`（**跨复位保留**） |
| `mtd12`–`mtd13` | 34.25 / 38 MiB | `rootfs1`、`rootfs2` | 只读 JFFS2 根文件系统双槽 |

长按物理复位键仅重置 `mtd5` 中的用户级 WAN/LAN/LOID 配置，并不会擦除只读框架分区（`mtd7`）或存放云端下载插件的 UBIFS 分区（`mtd11`）。重启后宿主机拉起 `saf service`，启动 LXC 监督容器运行 `procd`、`ubusd`、`appmgr`、`uhttpd`、`cloudclient` 与 `cloudclocal`。

## 实机运行中的 SAF 插件清单

即使未插光纤且未下发宽带业务，`appmgr` 依然自动拉起了全部 8 个嵌套 LXC 插件容器，并加载了内核态 DPI 模块：

| 容器 / 守护进程 | 有效 UID | 识别到的核心职责 |
|---|---:|---|
| `b01odmv3`（`m01-b01-inner`） | `0` | 主 DPI、遥测、终端指纹与远控 Lua 运行时，并负责加载 `m01-b01.ko` |
| `opmaintainv3` | `0` | 运维诊断、MQTT 调度、脚本执行与伴生 `diagapps/`（含 `diagterm`） |
| `redictv3` | `0` | `libpcap` DNS 监听、原始套接字 `fake_dns` 构造与 `ipredictd` 防火墙重定向控制 |
| `u01v3` | `0` | D-Bus `UniformSendMsg` 转发中继，与 `m01` 共享遥测上报目的地址 |
| `xrobotv3` | `0` | 网络诊断探针（DNS、HTTP、traceroute、测速）与升级配置拉取 |
| `gamespeederv3` | `0` | 延迟探测、心跳与 VPN/隧道管理接口 |
| `extccv3` | `200` | 按 MAC 粒度的局域网限速与网关管理钩子 |
| `inter_conndv3` | `201` | Mesh/CoAP 智能漫游守护进程，监听 TCP `32768`（`10.0.3.5`） |
| `cloudclient` / `cloudclocal` | `1000` | 插件生命周期管理（安装/升级/启停）与本地注册服务（TCP `17998`） |

同期 `lsmod` 显示内核模块已处于加载状态：

```text
m01_b01 110592 0 - Live 0xbf3f6000 (O)
```

## 小结

- **实机观测结论**：对 F610GV9 执行恢复出厂设置只会清除用户配置与宽带凭据，**不会移除**已下发的 SAF 插件与 `m01_b01` 内核模块。
- **下一篇**：[02 — `m01-b01` 加解密与变体差异](02-m01-crypto-and-lua-diff.md) 拆解 `init.bin` 加密载荷格式及本机版本与公开基线的差异。
