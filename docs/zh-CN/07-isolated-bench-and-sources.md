# 07 — 隔离实验台设计、验证边界矩阵与公开参考

[English](../en/07-isolated-bench-and-sources.md) · [简体中文](07-isolated-bench-and-sources.md) · [README](../../README.zh-CN.md)

## 安全的实验台网络隔离方案（Linux `netns`）

运营商光猫几乎都默认占用 `192.168.1.1/24`，极易与家庭现网上游光猫网段冲突。直接把待测退役设备接入宿主机主网络栈，不仅会抢占默认路由，还有误操作现网设备的风险。

推荐做法是在 Linux 上将一块独立 USB 有线网卡移入单独的网络命名空间（`ont`）：

```bash
# 1. 创建隔离网络命名空间并将独立 USB 网卡移入其中
sudo ip netns add ont
sudo ip link set <usb-nic> netns ont
sudo ip netns exec ont ip link set lo up
sudo ip netns exec ont ip link set <usb-nic> up
sudo ip netns exec ont ip addr add 192.168.1.2/24 dev <usb-nic>

# 2. 仅在隔离命名空间内验证连通性与 ARP（绝不在宿主机直连 192.168.1.1）
sudo ip netns exec ont ping -c 2 192.168.1.1
sudo ip netns exec ont ip neigh show

# 3. 实验结束后销毁命名空间
sudo ip netns del ont
```

通电前全程断开光纤，确保无 WAN 拨号、无 ITMS/TR-069 下发，也不会向公网发送任何遥测数据。本公开仓库刻意省略设备接入与工厂模式操作细节。

## 全链路证据与验证边界矩阵

| 核心结论 | 实机离线观测 | 静态离线验证（反汇编/解密） | 未证实 / 超出范围 |
|---|---|---|---|
| `mtd11`（`plugin_data`）与 8 个 SAF 插件跨复位保留 | 是（`/proc/mtd`、`mount`、`ps`、`lsmod`） | — | 其他硬件型号或新版固件行为 |
| `init.bin` AES-128-ECB + zlib 密钥派生（96 模块） | 是（77/95 模块命中运行态 `[heap]`） | 是（`m01-b01-inner` VA `0x15100–0x151e4`） | — |
| `m01-b01.ko` PPPoE `0x8864` 偏移 22 IPv4 DPI 路径 | 模块已加载（`m01_b01`） | 是（`0xa4b8–0xa5f8` → `pkt_scan`） | 现网宿主机驱动转发比例与硬件卸载绕过 |
| 用户态 `br0` `PACKET_RX_RING` 拒绝 PPPoE / VLAN / IPv6 | 观测到 `br0` `ETH_P_ALL` 与堆内过滤串 | 是（`libpcap` 19 条合成回放 + Lua `kengine`） | 内核实际挂载的 BPF 字节码 |
| `m01-b01.ko` HTTP 302 发包因缺导出符号失效 | 是（`kallsyms` 无 `ctSgw_appXmitPkt`） | 是（指针为 `NULL` 时 `ct_dpi_xmit_pkt` 返回 `0`） | 其他导出该符号的固件版本 |
| `use_seconn = false`、mbedTLS `VERIFY_NONE`、桩化 `mosquitto_tls_set` | — | 是（Lua + ARM 反汇编） | 对真实云端服务器的在线 TLS 握手 |
| `dumh` → `call_usermodehelper`、`hotpatch`、`shell`、`om_postmsg_run_script` | — | 是（Lua + `m01-b01.ko` `0x9a8c`/`0x9b70` + `opmaintainv3`） | 实际派生进程 UID/命名空间及远程触发 |
| `m01_sig.bin` 1,446 规则 / 417 App ID（无 VPN 规则） | 完整命中 `[heap]+0x44d920` | 是（离线 AES+zlib JSON 解码） | 后续云端动态下发的新规则 |
| `domain_dip` 10 秒滑窗与 `pscan` 明文 HTTP 拉取扫描器 | — | 是（解包 Lua 审计） | 现网局域网实际扫描执行 |
| `diagterm` 仅出站明文 TCP `connect` PTY | 离线实验台未运行 | 是（ELF 导入表与 `0x24d38–0x24e08` 反汇编） | 在线外层隧道封装或实际启动参数 |
| `redictv3` / `ipredictd` 复位后防火墙链为空 | 是（`iptables`、`ebtables`、`ps`） | 是（`fake_dns`、Bloom、FIFO、DNAT/reject 模板） | 现网下发的真实重定向规则 |

## 公开参考资料

- [`lazyalex616/m01-b01-inner`](https://github.com/lazyalex616/m01-b01-inner) — 公开的浙江与上海 `m01-b01` 提取基线，用于跨变体结构比对。
- [`lazyalex616/china-telecom-ont-guide`](https://github.com/lazyalex616/china-telecom-ont-guide) — 先前社区关于电信 SAF 光猫架构与内存分析思路的公开文档。
