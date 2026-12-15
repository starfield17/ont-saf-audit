# 04 — 云端目的地总表、控制面信任模型与执行面审计

[English](../en/04-cloud-endpoints-and-c2-trust.md) · [简体中文](04-cloud-endpoints-and-c2-trust.md) · [README](../../README.zh-CN.md)

## 审计范围与边界

本篇整理**所有硬编码在 SAF 插件中的云端上报/控制目的地**，并基于离线 Lua 审计与 ARMv7 反汇编审视控制面认证机制与高权限执行路径。全程未联系任何公网服务器、未在线探测 TLS 证书链，也不包含远程触发指令或载荷构造。

## 云端目的地与通信端点总表

以下地址均静态提取自厂商配置文件、解包 Lua 模块或 SAF 插件 ELF，离线实验台上未发起任何外联：

| 目的地 / 动态字段 | 来源组件（静态依据） | 默认状态 | 功能角色 |
|---|---|---|---|
| `b01.189cube.com:7870` | `m01` `config:13, 19`；`domain_dip` | 初始化后激活（心跳 `7,200 s` / `rawpkt` `600 s`） | `m01` 主运维 C2 心跳、`domain_dip` 上报与原始报文队列 |
| `b01-data-reported.189cube.com:7890` | `m01` `config:5`；`u01v3`（文件 `0xe5f1`） | 已配置（`1,800 s` / 缓冲 `100`） | 批量遥测数据上报；`u01v3` 同时支持动态 `__u01_DMP_addr__` 覆盖 |
| `term.189cube.com:7870` | `sigcollect:30, 69–80` | 激活（`config` 设为 `14,400 s`） | 终端指纹（UA、DHCP、mDNS、UPnP、IMEI、网桥 MAC）直连上报 |
| `message.189cube.com:9890` | `appctrl:20`、`appuse:20`、`appmlp:21`、`ct.policy:128–136` | 策略模块默认配置 | 经 `u01v3` D-Bus `UniformSendMsg` 转发的策略遥测（独立于 `appinfo.enable`） |
| `xapp.189cube.com:7872:7871` | `appinfo:21, 50`；`svrcomm.ckey:134–139` | 默认**关闭**直传 | 应用识别上报（第三段 `:7871` 指定密钥协商备用端口） |
| `xapp.189cube.com:7870` | `sec_data:15–18` | 默认**关闭** | 安全遥测上报 |
| `mk-collect.189smarthome.com:7890` | `sec_camera:9–13` | 默认**关闭** | 可选 120 秒 `tuple_info_v1` 与 `lan_stats` 上报通道 |
| `101.89.180.237:7890` | `pscan:17, 285–328` | 周期 `0`（按需调用） | 明文 HTTP 仓库，用于下载 Nmap 风格局域网扫描辅助程序 |
| `gamespeed.189cube.com:10092` | `gamespeederv3`（`0xc4b5`/`0xc7e6`） | 插件运行中 | HTTPS `/api/log` 与 `/api/plugin` 接口 |
| `nosbss9.189cube.com:6890` | `cloudclient`（`0x1edbb`/`0x1edcf`，`get_bss_server` `0x1e1c4`） | 插件运行中 | BSS 平台回退地址，用于插件安装/升级/生命周期管理 |
| `114.114.114.114` | `opmaintainv3`（`0x51cda`/`0x51cea`、`0x2cbe0`） | 按需探测 | WAN 连通性 Ping 诊断目标 |
| `101.89.205.213` | `opmaintain/diagapps/ipt4ntwkacc`（`0x513`） | 脚本存在 | 针对特定目的 IP 的 `iptables` 伪装规则（服务/端口未写明） |
| `www.baidu.com` 与 `172.21.19.3:7548` | `xrobotv3`（`0x53894`/`0x5b9f4`） | 插件运行中 | 默认诊断测试域名与内嵌 HTTP 软探针地址 |
| 动态 `brokeraddr`/`brokerport`、诊断服务器、`reporturl` | `opmaintainv3`、`diagterm`、`redictv3` | 运行时下发 | MQTT Broker、`diagterm` 出站目标服务器与重定向汇报 URL |

*（注：`cloudclient` 中位于 `0x1ce03` 的 `220.220.220.220` 在 `is_valid_server_ip`（`0x175ec–0x17600`）中被显式判定为无效占位 IP 而非服务端。`203.107.1.0/24` TCP/80、`224.0.0.251` UDP/5353 与 `239.255.255.250` UDP/1900 属于本地流量/发现选择器，而非云端目的地址。）*

## 传输层与对端认证薄弱点

### 1. 默认短连接关闭 TLS（`svrcomm.dpi` 与 `svrcomm.pack`）

- `svrcomm.dpi`（第 `31, 38–58, 380–438, 707–710` 行）默认将 `use_seconn` 置为 `false`。运维心跳（`b01.189cube.com:7870`）与常规数据上传（`b01-data-reported.189cube.com:7890`）不带 TLS 标志，`svrcomm`（`187–206, 261–269`）仅在显式请求时封装 TLS。
- 默认路径使用 `svrcomm.pack`（`20–69, 100–114`）自定义 TLV 封包（魔数 `0x20141028`，超过 1,024 字节可选压缩；`svrcomm.packpb` 魔数 `0x20210419` v`0x03000001`），**每条消息的密钥材料随封包本身携带**，经 MD5 派生后做 AES-ECB 加解密。该设计只构成混淆，不能验证服务端身份。
- 另有其他路径可请求 TLS（`svrcomm.ckey:134–176`、`svrcomm.pth:125–138`、长数据连接 `svrcomm:293–306`、条件长控制 `svrcomm.dpi:466–484`），而证书校验现状见下文。

### 2. 原生 `c.ssl`（mbedTLS）与 LuaSec 默认跳过证书校验（`VERIFY_NONE`）

- **LuaSec 回退（`svrcomm:13–35`）**：显式将对端证书校验设为 `none`。
- **原生 `c.ssl` 客户端（`m01-b01-inner` ARMv7 反汇编，VA 偏移）**：
  1. 客户端初始化调用 SSL 配置初始化（`0x19124`，错误串 `"ssl_config_defaults_failed"` 位于文件 `0x113ca0`）与 SSL 建立（`0x19190`，`"ssl_setup_failed"` 位于 `0x113cbc`）。
  2. 两者之间，`0x19144–0x19154` 向认证模式设置函数（`0x811fc–0x81204`）传入常数 **`0`**（`MBEDTLS_SSL_VERIFY_NONE`），写入配置结构体偏移 `+0xd0` 的 bit 2–3。
  3. 单次握手覆盖字段默认为 `3`（`0x807b4–0x807b8`），使证书处理路径（`0x7f1fc–0x7f230` → `0x7f3ec–0x7f3f4`）采用上述配置位（`0`）。
  4. 遇到模式 `0` 时，`0x7ec88–0x7ec98` 直接跳转至成功返回（`0x7f1d4`），**完全跳过**后续缺 CA 与证书链验证分支（`0x7efa0`、`0x7f184`，字符串位于文件 `0x11dae0`/`0x11daf0`）。

*（二进制中存在按会话覆盖模式的 setter，本结论严格针对审阅到的默认客户端配置。）*

### 3. `opmaintainv3` 的 MQTT TLS 入口为失效空桩

`opmaintainv3` 虽在连接前配置了 MQTT 凭据（`username`/`password` 调用位于 VA `0x413fc`、`0x47d08`、`0x4a244`，随后连接调用位于 `0x41424`、`0x47d40`、`0x4a260`），但反汇编其链接的 Mosquitto TLS 接口发现：

- `mosquitto_tls_set`（VA `0x534bc`）立即返回常数 **`10`**（`MOSQ_ERR_NOT_SUPPORTED`）。
- `mosquitto_tls_opts_set`（VA `0x534c4`）立即返回常数 **`10`**。

因此本构建无法通过上述入口启用 MQTT TLS。

## 远程执行与动态代码加载面

`svroper`（`43–80, 128–158, 199–215`）解析初始化与心跳响应 JSON，经 `luactor` 分发至 `config_service` 注册的执行器：

| 执行路径 | 静态机制与定位 | 是否发现签名校验 / 白名单 |
|---|---|---|
| **`hotpatch`**（Lua 动态热更新） | `hotpatch:41–86, 95–116` 仅做 seed 去重，随即解码并执行下发的 Lua 代码，之后才检查返回值结构。 | **未发现** |
| **`shell`**（容器用户态 Shell） | `shell:9–29` 在 `b01odmv3` 内通过 `io.popen` 执行命令并回传输出；`luactor:343–349` 仅在非主进程来源时做本地策略检查，不构成密码学鉴权。 | **未发现** |
| **`dumh` → `m01-b01.ko`**（内核介导用户态执行） | `dumh:56–65, 75–106` 经 `/proc/memshare` 将参数与环境变量传给 `m01-b01.ko`；`dpi_dumh_init`（`0x9bb4`/`0x9bbc`）注册处理函数，`dumh_execve_cmd`（`0x9a8c`）调用内核 **`call_usermodehelper`**（ARM 重定位 `0x9b70`）。 | **未发现**（无固定程序/argv 白名单，无独立签名校验） |
| **`opmaintainv3` 脚本执行** | `om_postmsg_run_script`（文件 `0x4b086`，经文字池 `0x1d164`、`0x1d030`）调用 `execvp`（`0x1d078`），同组件亦含 `CtSgwSysCmdReboot`。 | 未见独立签名校验 |

## 审慎的权限与风险结论

- **已证实**：该体系将（1）无认证默认短连接封包、原生 `VERIFY_NONE` 与空桩 MQTT TLS、（2）无签名动态 Lua 热补丁（`hotpatch`）、（3）两套独立命令执行通路（用户态 `shell` 与内核 `dumh` → `call_usermodehelper`）及 `opmaintainv3` `execvp` 叠加于同一边界设备。
- **未证实**：任意内核态代码执行（`call_usermodehelper` 启动的是**用户态**进程）、本机内核下派生进程的实际 UID 与挂载命名空间、已验证的 LXC 逃逸，以及现网环境下第三方可实际远程触发。
