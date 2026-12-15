# 06 — 局域网隐私采集模块与伴生 SAF 插件审计

[English](../en/06-lan-privacy-and-saf-plugins.md) · [简体中文](06-lan-privacy-and-saf-plugins.md) · [README](../../README.zh-CN.md)

## 第一部分：`m01` 内部局域网观测与隐私模块

即使 `appinfo` 默认关闭直传，`m01-b01-inner` 内仍有多个独立 Lua 执行器持续做局域网画像或保留主动探测能力：

| 模块（Lua 行号） | 默认状态 | 具体机制 |
|---|---|---|
| **`domain_dip`**（`17–34, 79–111, 133–191`） | 激活；定时器 `10 s`（新设备）与 `14,400 s`（常规） | 独立订阅 HTTP/HTTPS 元数据，监控关注列表中的 IoT/智能家居域名与 IP（见下）。**只要某台终端 MAC 命中关注目标，该 MAC 在随后 10 秒内访问的所有其他无关域名/IP 均会被追加进记录**（再次命中则刷新窗口；上限 100 MAC / 单 MAC 512 条）。调用发送前清空已选列表，初始化完成后走 `b01.189cube.com:7870`。 |
| **`sigcollect`**（`14–34, 69–76, 166, 255–344, 403–407`） | 激活（`config` 设为 `14,400 s`） | 汇总 HTTP User-Agent、型号/URI 线索、DHCP 主机名、厂商字段、mDNS PTR、UPnP、从 URL/Cookie 提取的 MAC（排除 `ad-imp.hismarttv.com`）与 IMEI 线索。新设备与网桥表任务每 `600 s` 运行，全量采集每 `86,400 s`，直指 `term.189cube.com:7870`；即使未解析到 DNS，非本地网桥表项也可贡献记录。 |
| **`pscan`**（`13–24, 75–109, 178–193, 221–240, 285–331, 364–369`） | 周期 `0`，`postinit` 设置 OUI | **主动局域网扫描能力**。解析局域网 CIDR，可通过明文 HTTP 从 **`101.89.180.237:7890`** 下载外部 Nmap 风格扫描辅助程序，并解析 XML 服务版本报告（IP、MAC、端口、协议、状态、服务、产品与版本）。周期为 `0` 仅表示不定时自启，仍可按需触发。 |
| **`http_imei`**（`31–33, 74–75, 101–110, 170–178`） | 周期 `0`；HTTP 订阅已注册 | 从明文 URL/Cookie 提取 15 位疑似 IMEI 并在 `osinfo` 中关联至终端 MAC（本地入队行已注释）。 |
| **`lanhost`**（`12–54, 65–77`） | 按需 | 读取网关局域网主机表（MAC 及主机属性）；含一项临时写入并尝试恢复品牌/型号/OS 字段的诊断检查。 |
| **`sec_camera`**（`9–13, 40–51`） | 关闭 | 开启后每 `120 s` 向 `mk-collect.189smarthome.com:7890` 上报 `tuple_info_v1` 与 `lan_stats`；不含 RTSP/ONVIF 拉流或摄像头端口扫描。 |

### `domain_dip` 关注的 IoT 目标列表（`domain_dip:32–34`）

- **关注域名 / 后缀**：`smarthome.ctdevice.ott4china.com`、`d.rsdznjj.com.cn`、`l.rsdznjj.com.cn`、`iotpaprd.angelgroup.com.cn`、`zhy.znznz.cn`、`post-cn-0pp1ebxgn04.mgtt.aliyuncs.com`、`iot1.midea.com.cn`、`beli.china.app.cloud.tenda.com.cn`、`beli.valley.app.cloud.tenda.com.cn`，以及后缀 `tcljd.com`。
- **关注目的 IP**：`223.255.253.3`、`223.255.253.17–22` 与 `101.37.192.77`。

由于命中后会将同一 MAC 随后 10 秒内的**无关目的地**一并记录，若多个设备经同一网关 MAC 出口（或同一终端混合访问），窗口内任意明文/SNI 域名都可能被顺带收入。

---

## 第二部分：伴生 SAF 插件反汇编审计

以下插件地址均为 ARMv7 反汇编十六进制虚拟地址，文件偏移均以 **文件** 标明。

### 1. 出站反连浏览器终端（`opmaintainv3` + `diagterm`）

- **`opmaintainv3`**（380,652 B，UID `0`）导入 `CtSgwPostMsg`、`CtSgwSysCmdReboot`、`fork` 与 `execvp`。
  - `ask_plat_to_diagterm`（文件 `0x5743c`，引用位于 `0x46ff8–0x470dc`）先查 WAN 状态，再通过 MQTT 协调（`0x470d4` 订阅 / `0x47110` 发布，响应主题位于文件 `0x57aee`）。
  - 两处调度块（`0x21f04–0x21f88`、`0x48084–0x48108`）序列化 JSON 落盘、选择 `diagterm`（文件 `0x4e2cb`）并由 `om_start_service_progress` 启动。
- **`diagterm`**（355,360 B，位于 `/opt/upt/apps/apps/opt/apps/opmaintain/diagapps/diagterm`，SHA-256 `a4ae89282aa31adf019fdc0248495f1a60c1e3e63a23c4a2d098edb54833142b`）：
  - 基于 **ShellInABox**（署名位于文件 `0x1f947`，页面标题 `"Gateway Diagnosis Terminal"` 位于 `0x20171`）。
  - **无入站监听**：导入表中**不存在 `bind`、`listen` 或 `accept`**，也无固定本地监听端口。
  - **出站明文 TCP `connect`**：从运行配置读取诊断服务器 IP、端口与序列号（文件 `0x5376c`、`0x53808–0x53830`，引用位于 `0x1bc24`/`0x1bd14`/`0x1bd64`/`0x1be00`），创建 IPv4 TCP 套接字（`0x24d38–0x24d44`）、转换端口和地址（`0x24dd0`/`0x24df4`）后直接调用 **`connect`**（`0x24e08`）。
  - **PTY Shell 与本地 TLS/PAM 缺失**：导入 `openpty`/`fork`/`execvp`（`0x13970`/`0x13aa4`/`0x15b60`）、UID/GID 切换、账号查询（`0x1bee0–0x1bf1c`，`HOME`/`SHELL` 模板位于文件 `0x53874`/`0x5389c`）及 HTTP/WebSocket 文本帧（文件 `0x52fb0`/`0x5469c`），未见标准 TLS 握手或 PAM 鉴权导入。
  - **安全启示**：局域网端口扫描看不到 `diagterm`，它在平台触发时向外主动建连。离线实验台上未观测到 `diagterm` 或 `ommonitord` 运行。
- **同目录其他 `diagapps/` 工具**：`StopDiagterm`、`cmdps`（进程报告）、`getgwdns`（DNS 拷贝）、`dumpcpu`、`dumpmem`（逐进程 `smaps`）、`olcheck`、`RestartCC`、`ommonitord`（告警/统计）、`ipt4ntwkacc`（防火墙脚本）以及与 `redictv3` 逐字节一致的 `ipredictd`。

### 2. 双进程 DNS 与 TCP 重定向（`redictv3` + `ipredictd`）

- **`redictv3`**（123,768 B，UID `0`）：
  - 链接 `libpcap`（在 772 字节 `fake_dns` `0x1cff0` 中调用 `pcap_open_live`/`pcap_compile`/`pcap_setfilter`/`pcap_loop` `0x1d14c–0x1d268`，过滤串 `udp dst port 53` 位于文件 `0x1ae76`；第二处捕获点位于 `0x1c31c–0x1c44c`）。
  - 初始化 IP 与 URL 布隆过滤器（`0x15c68`/`0x15c98`，命中检查 `0x1c648`/`0x1e300`），并含动态 `reporturl` 字段（文件 `0x18cb1`）。
  - **独立发包路径**：通过 Linux `PF_PACKET`（数据报语义）与原始 IPv4 套接字（`0x1e430`/`0x1e928`）调用 `sendto`（`0x1e5c8`/`0x1ea78`）构造应答，未导入 `pcap_inject`/`pcap_sendpacket`。
- **`ipredictd`**（38,856 B，SHA-256 `ae3c27d531c3a1fd7ea54511a94fd869372d82d948a01eca454ea855ec0fbf12`）：
  - 与 `redictv3`（`update_ipredictd_dnat_ipv4` `0x1cedc`）通过共享命名 FIFO 通信（文件 `0x1abd8` / `0x8bc0`，读取位于 `0x11828`/`0x11a34`）。
  - 包含 `iptables` 建链/挂链/清理及 TCP reject/drop/DNAT 模板（文件 `0x8748–0x8ae0`，执行位于 `0x1111c–0x116d8`），操作 `ct_redict_dnat` 与 `ct_redict_reject`。
- **实机离线状态**：NAT `PREROUTING` 存在跳转 `ct_redict_dnat`（计数 43 包）、`FORWARD` 跳转 `ct_redict_reject`（0 包），但**两条子链复位后均为空**，且无 `ipredictd` 进程。网桥 NAT（`ebtables`）为空，`br0` 上 `tc qdisc` 为 `noqueue`。

### 3. 完整监听端口归属与其余 SAF 守护进程

结合各进程网络命名空间、套接字 inode 及 `FWK_APP_PRE`（由 `ipt4ntwkacc` 写入的 4 条规则），明确全部本地服务归属：

| 进程（UID / 体积） | 运行态监听 / 转发端口 | 观测到的能力与静态证据 |
|---|---|---|
| **`inter_conndv3`**（`201` / 555 KB） | 通配 TCP `32768`（`10.0.3.5`）+ `/tmp/smartroaming.uds` | Mesh 状态解析、CoAP 资源处理（`0x84682`）、探针管理与 `CtSgwAddMACBlackList`（`0x8164`）；`FWK_APP_PRE` 将 LAN TCP `32768`（发往网关）、TCP `32769` 与 UDP `32767` 转发至 `10.0.3.5`。 |
| **`cloudclocal`**（`1000` / 65 KB） | LAN TCP `17998` + Unix | 导入 LOID 注册接口（`0x2253`）与注册结果处理。 |
| **`cloudclient`**（`1000` / 142 KB） | 仅 Unix | 导入应用安装/重装/卸载/启停/升级与消息接口（`0x3a30–0x3cc7`），内嵌 `b01odmv3`（`0x202bf`）与 BSS 回退 `nosbss9.189cube.com:6890`。 |
| **`buservice`**（宿主机） | LAN TCP `17999` | 宿主机管理服务（与相邻的 TCP `17998` 属不同进程）。 |
| **`dnsproxy`**（宿主机） | UDP `53000` | 接收 `FWK_APP_PRE` 从 SAF 子网 `10.0.3.0/24` 重定向的 UDP/53 查询。 |
| **`u01v3`**（`0` / 61 KB） | Unix / D-Bus | 暴露 D-Bus `UniformSendMsg`（`0xbef6`，对应 `m01_client` `m01_uniform_dbus_send`），内嵌 `b01-data-reported.189cube.com:7890`（`0xe5f1`）、识别 `__u01_DMP_addr__`，并向 `message.189cube.com:9890` 转发策略上报。 |
| **`extccv3`**（`200` / 52 KB） | 仅 Unix | 导入局域网主机枚举、按 MAC 上下行限速（`CtSgwSetLANHostExtcc`）与网关重启接口。 |
| **`gamespeederv3`**（`0` / 58 KB） | 仅 Unix | TCP/UDP/ICMP 探测、心跳、VPN 删除接口（`tunnel_name`）以及 HTTPS `gamespeed.189cube.com:10092/api/{log,plugin}`。 |
| **`xrobotv3`**（`0` / 394 KB） | 仅 Unix | DNS/HTTP/IM/邮件/游戏诊断执行器、测速、traceroute 与升级配置下载（`www.baidu.com`、`172.21.19.3:7548`）。 |
