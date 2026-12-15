# ont-saf-audit

[English](README.md) · [简体中文](README.zh-CN.md)

> **项目定位**：面向一台个人自有退役 **ZTE ZXHN F610GV9** GPON 光猫（固件 `V4.0.0P1T2`）的**离线安全与隐私审计笔记**，聚焦 SAF（智能应用框架）插件生态与 `m01-b01` 内核/用户态 DPI 体系。仓库仅发布脱敏后的技术分析、最小可验证证据及独立离线解析脚本，不含厂商原始文件或设备解锁流程。

## 核心结论速览

关于运营商定制光猫的常见直觉——“切桥接就看不到流量”或“长按复位就会清空插件”——在离线反汇编与内存取证下并不完全成立：

| 审计维度 | 核心发现（最小证据） | 证据级别 | 详细报告 |
|---|---|---|---|
| **复位边界** | 物理复位仅清空 `/userconfig`（`mtd5`），`mtd11`（`plugin_data`，`/opt/upt/apps`）与 `mtd7`（`framework`）完整保留；全部 8 个 SAF LXC 插件与 `m01_b01` 内核模块仍在运行。 | 实机离线观测 | [01 — 系统概况与 SAF 框架](docs/zh-CN/01-system-and-saf-overview.md) |
| **`m01-b01` 第三变体** | `init.bin` 采用 AES-128-ECB（`0x20180412` 十进制数字字节 + LE32 长度）+ zlib → 96 个 Lua 模块（较浙江基线新增 `httpdns`/`quic`/`mdns_pcap` 等 6 个）。`appinfo` 默认关闭直传，但内部订阅与 `svrcomm.dpi` 字段拼装仍保留。 | 离线解密 + 堆内存比对 | [02 — `m01` 加解密与变体差异](docs/zh-CN/02-m01-crypto-and-lua-diff.md) |
| **桥接模式 vs 内核 DPI** | `m01-b01.ko`（`ct_maxnet_dpi_proc` `0xa464`）存在显式 PPPoE Session（`0x8864`）偏移 `22` 字节（`14+6+2`）IPv4 解析分支直通 `pkt_scan`，不支持 802.1Q VLAN 与 IPv6。用户态 `br0` `AF_PACKET` 环拒收外层 `0x8864`/`0x8100`/IPv6。 | ARM 反汇编 + 19 条合成回放 | [03 — 桥接模式与内核 DPI 可见性](docs/zh-CN/03-bridge-mode-and-kernel-dpi.md) |
| **HTTP 302 注入路径** | `m01-b01.ko` 内嵌 `HTTP/1.1 302` 模板，但 `__symbol_get("ctSgw_appXmitPkt")` 失败（内核 `kallsyms` 无此导出），发送封装直接 `return 0`。 | 反汇编 + 实机 `kallsyms` | [03 — 桥接模式与内核 DPI 可见性](docs/zh-CN/03-bridge-mode-and-kernel-dpi.md) |
| **云端去向与控制面信任** | 默认短连接（`svrcomm.dpi`）关闭 TLS（`use_seconn = false`）；原生 `c.ssl`（mbedTLS）默认 `authmode = 0`（`VERIFY_NONE`）；`opmaintainv3` 的 `mosquitto_tls_set` 桩化返回 `10`。除用户态 `shell`/`hotpatch` 外，`dumh` 经内核调用 `call_usermodehelper`，未见签名校验或 argv 白名单。 | 静态反汇编 + Lua 审计 | [04 — 云端去向与控制面信任](docs/zh-CN/04-cloud-endpoints-and-c2-trust.md) |
| **特征库（`m01_sig.bin`）** | 1,446 条规则 / 417 个 App ID（`0x20221220`，`23.2.6.15`）：83 对子/父域名跨 ID 覆盖（如微信支付 vs 微信）、9 条应用载荷前缀、支付宝占 32/106 IP，未见专门 VPN/代理应用规则。 | 离线解析 + 堆内存比对 | [05 — 特征库情报分析](docs/zh-CN/05-sigdb-intelligence.md) |
| **局域网隐私与伴生插件** | `diagterm`（ShellInABox）无 `bind`/`listen`/`accept`，而是发起**出站明文 TCP `connect`** 提供 PTY Shell；`domain_dip` 命中受关注 IoT MAC 后记录其后续 10 秒内全部无关域名/IP；`pscan` 可经 HTTP 从 `101.89.180.237:7890` 拉取扫描器；`redictv3`/`ipredictd` 链存在但复位后为空。 | 反汇编 + 实机套接字/防火墙审计 | [06 — 局域网隐私与伴生插件](docs/zh-CN/06-lan-privacy-and-saf-plugins.md) |

## 云端数据去向速览（静态清单）

完整静态证据、周期参数与动态字段见 [第 04 篇](docs/zh-CN/04-cloud-endpoints-and-c2-trust.md)。离线审计期间未连接任何外部服务器。

| 目的地 | 所属组件 | 用途与默认状态 |
|---|---|---|
| `b01.189cube.com:7870` | `m01`（`config`、`domain_dip`） | 运维心跳（`7,200 s`）、`rawpkt` 队列（`600 s`）、`domain_dip`（初始化后） |
| `b01-data-reported.189cube.com:7890` | `m01`（`config`）、`u01v3` | 批量遥测数据（`1,800 s` / 缓冲 `100`） |
| `term.189cube.com:7870` | `sigcollect` | 终端指纹上报（`config` 设为 `14,400 s`） |
| `message.189cube.com:9890` | `appctrl`/`appuse`/`appmlp` 经 `u01v3` | 经 D-Bus `UniformSendMsg` 转发的策略上报 |
| `xapp.189cube.com:7872:7871` / `:7870` | `appinfo` / `sec_data` | 应用与安全遥测（默认均**关闭**） |
| `mk-collect.189smarthome.com:7890` | `sec_camera` | 可选 `tuple_info_v1` 与 `lan_stats`（默认**关闭**） |
| `101.89.180.237:7890` | `pscan` | 明文 HTTP 仓库，用于下载 Nmap 风格局域网扫描器（周期 `0`） |
| `gamespeed.189cube.com:10092` | `gamespeederv3` | HTTPS `/api/log` 与 `/api/plugin` |
| `nosbss9.189cube.com:6890` | `cloudclient` | 插件生命周期管理的 BSS 回退地址 |
| 运行时动态下发地址 | `opmaintainv3`、`diagterm`、`redictv3` | MQTT Broker、`diagterm` 出站目标与 `reporturl` |

## 证据分级说明

为避免将静态能力误读为现网已触发行为，本仓库严格区分三档结论：

- **实机离线观测**：在未插光纤的隔离实验台直接读取的现场状态（`procfs`、挂载点、`lsmod`、`kallsyms`、套接字/命名空间表、`iptables` 链与运行态 `[heap]`）。
- **静态离线验证**：基于离线解密、ELF/内核模块 ARM 反汇编，或使用合成数据包对本地 `libpcap` 过滤表达式回放得到的结构化结论。
- **未证实 / 超出范围**：现网注册态下宿主机转发驱动是否向内核回调投递桥接帧、硬件加速卸载比例、云端真实握手交互及远程触发路径（均未主动联外测试）。

## 阅读导航

1. [01 — 系统概况与 SAF 框架](docs/zh-CN/01-system-and-saf-overview.md)：硬件与固件边界、MTD 分区、复位后插件残留及 8 个 SAF 容器清单。
2. [02 — `m01-b01` 加解密、引导配置与变体差异](docs/zh-CN/02-m01-crypto-and-lua-diff.md)：静态 `/files/config`、`init.bin` 密钥派生、堆驻留特征、基线差异与封包字段。
3. [03 — 桥接模式与内核 DPI 可见性](docs/zh-CN/03-bridge-mode-and-kernel-dpi.md)：内核 PPPoE `0x8864` 汇编走查、`br0` `PACKET_RX_RING` 回放与 HTTP 302 符号检查。
4. [04 — 云端目的地、控制面信任与执行面](docs/zh-CN/04-cloud-endpoints-and-c2-trust.md)：云端目的地总表、`use_seconn = false`、mbedTLS `VERIFY_NONE`、桩化 MQTT TLS、`hotpatch`/`shell` 与 `dumh` → `call_usermodehelper`。
5. [05 — `m01_sig.bin` 特征库情报分析](docs/zh-CN/05-sigdb-intelligence.md)：版本演进、18 大类分布、后缀优先覆盖、全部 9 条应用载荷前缀、IP 集中度与翻墙规则检索。
6. [06 — 局域网隐私模块与伴生 SAF 插件](docs/zh-CN/06-lan-privacy-and-saf-plugins.md)：`domain_dip` 10 秒滑窗、`sigcollect`、`pscan`、出站反连 `diagterm`、`redictv3`/`ipredictd` 及监听端口归属。
7. [07 — 隔离实验台与公开参考](docs/zh-CN/07-isolated-bench-and-sources.md)：脱敏版 Linux `netns` 网络隔离方案、全链路验证矩阵与公开参考资料。

## 独立工具与出版检查

本仓库**不包含**厂商二进制、内存转储、完整解包 Lua 源码、完整规则库 JSON、超密/工厂模式解锁脚本或任何单机唯一标识（详见 [SPEC.md](SPEC.md)）。

- `python3 tools/unpack_m01.py --help`：针对用户自有样本的离线 `init.bin` / `m01_sig.bin` 解析工具（AES-128-ECB 需安装 `cryptography` 或 `pycryptodome`）。
- `python3 -m unittest discover -s tests -v`：仅使用合成测试向量的单元测试，不依赖任何厂商文件。
- `python3 tools/check_publication.py`：公开文件白名单、本地链接完整性与隐私脱敏自检门禁。

## 负责任研究声明

全部数据采集均在个人自有、已退役且完全断开运营商光纤的离线隔离环境下完成。本仓库仅用于防御性安全与隐私架构研究，刻意省略凭据获取、工厂模式解锁、攻击载荷与受版权保护的厂商原始转储文件。

## 致谢 / 协作说明

本研究的实验编排、报告撰写与离线反汇编/验证工作由作者与 **Gemini 4 Neon**、**GPT 6.3 Astra** 协作完成。

## 协议

本仓库采用 [BSD 3-Clause License](LICENSE)。
