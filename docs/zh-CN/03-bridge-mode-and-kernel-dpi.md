# 03 — 桥接模式、内核 DPI 汇编走查与 HTTP 302 符号检查

[English](../en/03-bridge-mode-and-kernel-dpi.md) · [简体中文](03-bridge-mode-and-kernel-dpi.md) · [README](../../README.zh-CN.md)

## 核心结论

**仅把光猫切到桥接模式，不能保证对 `m01-b01.ko` 完全不可见。** ARMv7 静态反汇编证实，内核转发回调包含显式的 **以太网 PPPoE Session（`0x8864`）** 分支，直接跳转至偏移 `22` 字节（`14B 以太网 + 6B PPPoE + 2B PPP`）校验内层 IPv4，并将 L3/L4/L7 偏移描述符直接送入 `pkt_scan`（`ssl_deal`、`http_parse`、`dns_deal`）。相比之下，用户态 `br0` 的 `AF_PACKET` 抓包环视野窄得多，会拒绝外层 `0x8864`、`0x8100` 与 IPv6 帧。

离线实验台无法验证的**关键边界**：现网注册态下，闭源宿主机转发驱动或硬件加速卸载（HW offload）究竟会把多少桥接帧投递给 `ctSgw_appRegisterForwardProc` 回调。

## 报文封装可见性矩阵

| 到达读者的报文封装 | 内核态 `m01-b01.ko`（`ct_maxnet_dpi_proc`） | 用户态 `br0` `AF_PACKET` + Lua `kengine` |
|---|---|---|
| 普通以太网 + IPv4（`0x0800`） | L3 起始于第 `14` 字节 | 命中 BPF（DNS、DHCPv4、HTTPDNS、mDNS）；Lua 放行 |
| 以太网 + PPPoE Session（`0x8864`）+ 2B PPP + IPv4 | **显式第 22 字节路径（`14+6+2`）→ `pkt_scan`** | 3 份恢复的 DNS 过滤器全部漏过；Lua 拒绝外层 `0x8864` |
| 普通以太网或 PPPoE 承载 IPv6 | 回调中无 IPv6 解析分支 | 无标签 UDP/IPv6 可过 BPF，但 Lua 要求 `h_proto == 0x0800` |
| 内联 802.1Q / 802.1ad VLAN 标签（`0x8100`/`0x88a8`） | 未见 VLAN 标签剥离路径 | 全部过滤器均漏过；Lua 拒绝外层 `0x8100` |
| 第 `0` 字节直接起始的裸 IPv4 | 首字节 IPv4 启发式兜底（偏移 `0`） | 假定存在 14 字节以太网头 |
| ARP（`0x0806`） | 扫描路径中无 ARP 解析 | 不在 BPF 规则内且被 Lua `0x0800` 门禁拦截 |

*（若底层交换芯片或网卡驱动在调用回调前先剥离了 802.1Q 标签，则适用无标签行；反之若已建连接走硬件转发卸载，软件回调可能仅见到首包。两项均属闭源宿主机驱动行为，离线环境未实测。）*

## 内核路径反汇编走查（`m01-b01.ko`）

`m01-b01.ko` 为未去符号的 ARMv7 小端可重定位 ELF（磁盘 83,104 字节，加载后 `m01_b01` 占 110,592 字节）。以下偏移除特别注明外均相对 `.text`（文件偏移 `0x58`），复核时应配合 `llvm-objdump -dr` 与 `readelf -Wr`。

### 1. 钩子注册与内核接口

- `.init.text` 中的 `maxnetdpi_init` 先调用 `ctSgw_appRegisterFunc`（`+0x38`）注册上下文创建/销毁回调，再调用 `ctSgw_appRegisterForwardProc`（`+0x40`），通过 `.data+0x6a4` 处的 `ct_forward_info` 将转发回调绑定到 **`ct_maxnet_dpi_proc`（`0xa464`）**。
- 模块共导入 46 个未定义内核符号（含 `__dev_get_by_index`、`init_net`、`synchronize_net`、自旋锁、procfs/seq 接口、`__symbol_get`/`__symbol_put` 以及 `call_usermodehelper`），**不直接**注册 netfilter 钩子、字符设备或 netlink 套接字。
- 复位后实机模块参数为 `tcp_assemble=0`，`net_mode=wan_ifindex=wan2_ifindex=-1`。

### 2. PPPoE `0x8864` 与偏移描述符逐段分析

1. **EtherType 判定（`0xa4b8–0xa4e0`）**：指针与上下文检查（`0xa468–0xa4a8`）之后，`0xa4b8` 载入小端立即数 `0x6488`（线序字节 `88 64` = PPPoE Session），`0xa4d4–0xa4dc` 执行 `ldrh lr, [r0, #12]` 并比较分支。第二处比较 `0xa4e0` 检测 `0x0008`（线序 `08 00` = IPv4），命中则进入 `0xa52c–0xa538` 设定 L3 偏移 `14`。
2. **PPPoE Session 分支（`0xa5d4–0xa5f8`）**：执行 `ldrb r12, [r0, #0x16]` 读取第 **22** 字节（`14B 以太网 + 6B PPPoE + 2B PPP`），记录 L3 偏移 `22`（`0xa5d8–0xa5dc`），并要求高 4 位版本号为 `4`（IPv4）且 `IHL > 4`（`0xa5e0–0xa5f8`）。该分支未单独校验 PPP 协议号 `0x0021`/`0x0057`，内层 IPv6 是在 IPv4 版本号校验处自然被排除的。
3. **无 VLAN 剥离逻辑（`0xa4e8–0xa4f4`、`0xa5fc–0xa618`）**：其他 EtherType 落入首字节兜底启发式检查（偏移 `0`），不存在针对 `0x8100` 或 `0x88a8` 的内层头步进。
4. **描述符填充与传递（`0xa53c–0xa5cc`）**：解析 IP 总长、协议号、IHL 及 TCP 数据偏移 / UDP 固定长度，填入 `sp+8` 处的栈描述符：
   - `desc[+1]` = L3 偏移（`14`、`22` 或 `0`）
   - `desc[+2]` = L4 偏移
   - `desc[+3]` = L7 负载偏移
   - `desc[+4]` = TCP/UDP 负载长度
   `0xa5c8–0xa5cc` 通过 `r3` 将描述符传入 `maxnet_dpi_forward`，后者做状态检查（`0xbf4–0xc48`）并保存指针（`0xc4c`/`0xc54`）后在 `0xcf8` 调用 **`pkt_scan`**。
5. **下游 DPI 引擎直接消费负载偏移（`pkt_scan`）**：将描述符存入 `r7`（`0x6d8`），校长度（`0x788`）后经 `r2` 分发（`0x7ac–0x7c4`）：
   - **`ssl_deal`（`0x17b8`）**：按 `desc[+3]`（`0x1804–0x181c`）检查 TLS 握手记录类型 `0x16` + 主版本 `0x03`，衔接 `ssl_svrname_dump`（`0x21f8`）。
   - **`http_parse`（`0x3344`）**：于 `0x3380` 载入 `desc[+3]` 并在 `0x3474` 叠加 → `hfilter_post_process`（`0x4edc`）。
   - **`dns_deal`（`0x6b28`）**：于 `0x6b84` 读长度并在 `0x6b94–0x6ba4` 叠加 `desc[+3]`。
   因此各协议解析器无需再次剥离 PPPoE 头部。

此外，`sys.lua`（第 `20–22, 44–55, 245–252` 行）默认将引擎总开关置**开**，只要内核绑定加载成功就会请求启用全部内核引擎与定时器，并不以云端握手成功为前提。

### 3. `/proc/memshare` 通道与策略裁决

- `memshr_init`（`0xac38`）创建 `/proc/memshare/phymem_addr`（`0644`）、`phymem_size`（`0444`，实机读回 `32768`）与 `usr_knl_info`（`0600`），底层为 32 KiB `vmalloc` 缓冲（`0xacd0`）。`info_write`（`0xa8e4`）经 `memshr_msg_deal`（`0xa9dc`/`0xabd8`）进入分发器 `0xa8b8`；`m01-b01-inner` 按需开关 procfs（VA `0x2647c`/`0x26548`），无需常驻 FD。
- `pktpolicy_deal`（`0x8c4c`）→ `pkt_policy_match`（`0x8cb0`/`0x8d30`）跳转表（`0x8cd8`）与 `ct.policy.lua`（`8–13`）一致：`0` 放行、`1` FIN、`2` 丢弃、`5` DSCP 改写（高位承载 DSCP 值）。未做实流量阻断验证。
- `rawpkt.lua`（`16–26, 88–92, 130`）轮询内核原始报文缓冲（`pkt_filter_raw` `0x8174` → `dump_pkt_to_memshr` `0x86c4`），默认周期 `0`、策略空、`cap_all=0`、单连接上限 16 包。

## 用户态 `br0` 抓包环（`AF_PACKET`）与合成 BPF 回放

独立于 `m01-b01.ko`，`m01-b01-inner` 在 FD 11（`socket:[7497]`）上映射了 4 MiB 共享接收环（`b4200000–b4600000 rw-s`）：

- `/proc/<pid>/net/packet`：类型 `3`（`SOCK_RAW`）、协议 `0003`（`ETH_P_ALL`）、接口索引 `10`（`br0`）、运行态 `1`、UID `0`。
- `m01-b01-inner` 静态嵌入 `libpcap 1.9.1`（文件偏移 `0x13f8d4`），于 VA `0x10527c–0x105294` 设置 `SOL_PACKET`（`263`）/ `PACKET_RX_RING`（`5`），于 `0x1053b8` 调用共享 `mmap64`。
- Lua 侧 `pcap_dump`（`79–80`）绑定 `br0`，`kengine`（`170–181, 202–206`）动态拼接下发 BPF 过滤串，并在 `108–145` 显式校验 `h_proto == 0x0800`。

使用 **19 条合成以太网测试帧** 离线通过 `tcpdump`/`libpcap` 回放堆内存中恢复的 3 阶段过滤表达式，命中结果如下：

| 堆偏移 | 命中 / 19 | 增量捕获范围 |
|---|---:|---|
| `+0xa75d8` | 5 | IPv4/IPv6 的 UDP `53` 与 `67`，外加带负载的 IPv4 TCP 源端口 `53` |
| `+0x112d58` | 6 | 追加 HTTPDNS：`203.107.1.0/24` TCP `80` |
| `+0x2c0a90` | 8 | 追加 mDNS：IPv4/IPv6 的 UDP `5353` |

**三者均未命中**：802.1Q VLAN 标签 DNS（IPv4/IPv6）、PPPoE 封装 DNS（IPv4/IPv6）、VLAN+PPPoE DNS、ARP、空 TCP/53 包、无关 HTTP 与 UDP `443`（除非 `quic` 开启）。*（内核实际附加的 BPF 字节码未导出，回放针对的是堆内恢复的 libpcap 表达式文本。）*

## HTTP 302 重定向注入：本机内核缺失导出符号

`m01-b01.ko` 内嵌了 `HTTP/1.1 302 Moved Temporarily` 响应模板（文件偏移 `0xb404`）与 `Location:` 头（`0xb459`）：

- `hredirect_post_process` 调用 `send_http_redirect_msg`（`0x7c38`），经 `snprintf`（`0x7984`）格式化模板并调用发送封装 `ct_dpi_xmit_pkt`（`0xa678`，调用点 `0x7b28` 及 TCP ACK/RST 辅助函数 `0x78f0`）。
- 初始化阶段（`.init.text+0x4c`）通过 `__symbol_get` 可选解析 `ctSgw_appXmitPkt`。
- 本机 `V4.0.0P1T2` 运行内核的 `/proc/kallsyms` 导出了 `ctSgw_appRegisterForwardProc` 与 `ctSgw_kapiVer`，**但未导出 `ctSgw_appXmitPkt`**。
- 符号指针为空时，`ct_dpi_xmit_pkt`（`0xa678`）直接返回 `0` 不发包；Lua 侧 `hredirect` 默认亦关闭且规则为空。

*（注：另一 SAF 插件 `redictv3` 在用户态通过原始套接字构造 DNS 响应并经 `iptables` 做 DNAT，不依赖 `ctSgw_appXmitPkt`；见 [06 — 局域网隐私模块与伴生 SAF 插件审计](06-lan-privacy-and-saf-plugins.md)。）*

## 面向桥接模式的实用防御建议

1. **下游自备路由器拨号依然收益显著**：家庭内网 DHCP 租约、mDNS 广播、SSDP 发现与各终端真实 MAC 留在路由器后方，不再直接暴露给光猫 `br0` 抓包环与 `sigcollect`/`mdns_pcap`。
2. **不要把 PPPoE 封装当成防 DPI 屏障**：鉴于 `m01-b01.ko` 显式解析偏移 22 的 PPPoE IPv4，传输层加密（DoH/DoT、TLS + ECH 或端到端 VPN/隧道）才是唯一与链路封装无关的防线。
