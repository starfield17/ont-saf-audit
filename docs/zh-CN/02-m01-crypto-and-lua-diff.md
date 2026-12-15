# 02 — `m01-b01` 容器加解密、引导配置与 Lua 变体差异

[English](../en/02-m01-crypto-and-lua-diff.md) · [简体中文](02-m01-crypto-and-lua-diff.md) · [README](../../README.zh-CN.md)

## 容器文件组成（样本参考哈希）

在 `b01odmv3` 容器根目录 `/files/` 下，`m01-b01` 组件包含 6 个核心文件（时间戳均为 `2023-09-28`）以及 264 字节厂商清单 `md5.txt`（将 `b01odm` 映射至 `b01odmv3`）：

| 文件 | 字节数 | SHA-256（版本核对参考） | 职责 |
|---|---:|---|---|
| `m01-b01-inner` | 1,393,268 | `a3d135e1643dcd75abc066b7d8c6767503df301cf283bc91873b2d0d0cf08230` | 去符号 ARMv7 ELF（`build-id` `e7b0ed51...`），内嵌 Lua 5.3、mbedTLS、`libpcap 1.9.1`、GLib/GIO、`libubox`/`libuci`/`libcapi3` |
| `init.bin` | 157,768 | `1a627a134f9a8d834396716da55c6a4bac113c9e1e310148d6567d82c11d7b46` | 加密并压缩的 Lua 模块合集 |
| `m01-b01.ko` | 83,104 | `d9dd96fe112507b6c4cb1f2df8b54515842cd5cb72015e924c9b9ae9392a64c1` | 未去符号 ARMv7 树外内核模块（`build-id` `c569a8f4...`） |
| `m01_sig.bin` | 34,564 | `36c9b58fa4bca7820ff42512c4c60f359bbaac8be7e7aaaecb61c9ccce8c7da8` | 加密并压缩的 DPI 应用特征库（`23.2.6.15`） |
| `b01odmv3` | 37,332 | `fa1d9eacc0dad16465f142e5aa18dab66a746db69b71c5a129b641e2e8d9db1f` | 容器启动与进程看护封装 |
| `config` | 765 | `2b90b408f4abf1e8275e440088baf3b98d4ba84dc95b8064e23ee5dc67b9016c` | JSON 引导配置（初始上报周期与地址） |

*（哈希仅用于研究者核对自有样本版本；本仓库不分发厂商二进制或完整解包源码。）*

## 引导配置（`/files/config`）

`/files/config` 为静态厂商 JSON，不含任何单机标识，直接规定了心跳、批量数据上报、原始报文队列与终端指纹采集的初始周期：

```json
{
    "__conf_init__": [
        {
            "type": "__svr_data",
            "addr": ["b01-data-reported.189cube.com:7890"],
            "buffer": 100,
            "period": 1800
        },
        {
            "type": "__oper_data",
            "rules": [
                {"addr": "b01.189cube.com:7870", "filter": ["rawpkt"], "period": 600}
            ]
        },
        {
            "type": "__svr_oper",
            "addr": ["b01.189cube.com:7870"],
            "heart_period": 7200
        },
        {"subtype": "sigcollect", "action": "write", "period": 14400},
        {"subtype": "pktpolicy", "action": "get_kapiver"}
    ],
    "__watch": {
        "processes": [
            {"base": "m01-b01-inner"}
        ]
    }
}
```

配置中的关键节奏：
- **运维心跳（`__svr_oper`）**：每 **7,200 秒**（2 小时）轮询 `b01.189cube.com:7870`。
- **批量数据队列（`__svr_data`）**：每 **1,800 秒**（30 分钟）或缓冲满 **100** 条时发往 `b01-data-reported.189cube.com:7890`。
- **原始报文队列（`__oper_data`）**：按 `rawpkt` 过滤，每 **600 秒**（10 分钟）或满 100 条发往 `b01.189cube.com:7870`（`operdata.lua:47–53, 199–209, 247–249`）。
- **终端指纹采集（`sigcollect`）**：将默认周期 `0` 覆盖为 **14,400 秒**（4 小时），上报目标为 `term.189cube.com:7870`。

## `init.bin` 头部格式与密钥派生

在 `m01-b01-inner`（ARMv7，镜像基址 `0x10000`，`"init.bin"` 字面量位于文件偏移 `0x1129b8`）中，加载器于 `0x154dc–0x15538` 校验总长、魔数与压缩边界，经 `0x15568` 调用 `0x150d4`，并在 `0x15100–0x15188` 构造 16 字节密钥：

| 文件偏移 | 编码 | 含义（样本值） |
|---|---|---|
| `0x00–0x03` | BE32 | 魔数 `0x20180412` |
| `0x04–0x07` | BE32 | 文件总字节数（`157,768`） |
| `0x08–0x0b` | BE32 | zlib 压缩体长度（`157,737`） |
| `0x0c–0x0f` | BE32 | 解压后 Lua 明文长度（`736,319`） |
| `0x10–0x13` | LE32 | 零值（`0`） |
| `0x14–0x17` | LE32 | 明文长度重复字段（`736,319`） |
| `0x18+` | Bytes | AES-128-ECB 密文（`157,744` 字节，末尾含 7 字节填充） |

**16 字节 AES-128-ECB 密钥派生规则（仅依赖格式魔数与明文长度）：**
1. 字节 `0..7`：将 `0x20180412` 的 8 位十进制数字作为独立字节写入（`02 00 01 08 00 04 01 02`）；
2. 字节 `8..11`：4 个零字节（`00 00 00 00`）；
3. 字节 `12..15`：原样复制头部 `0x14..0x17`（LE32 明文长度）。

随后加载器初始化 128 位密钥（`0x27638`）、解密（`0x1519c`）、截断填充并做 zlib 解压（`0x151e4`，得到明文 SHA-256 `df6505f84bf29c6c8dfe7f644b0e82c493d5de3967b61da390e2fd207f7d58cc`），传入 Lua 加载器（`0x155b8`）后于 `0x1560c` 释放整块缓冲。同一算法可逐字节解密公开的浙江与上海基线样本；独立实现见 [tools/unpack_m01.py](../../tools/unpack_m01.py)。

## 运行态堆内存驻留验证

离线读取 `m01-b01-inner` 运行态 `[heap]`（`00174000–0086b000`，共 7,303,168 字节）确认：整块 736 KB 连续明文虽已被释放，但 **95 个非空预加载 Lua 模块中有 77 个**以及引导脚本仍完整驻留在堆内存中：

- `__main__` 引导脚本位于 `heap +0x842d0`
- `rawpkt` 位于 `heap +0x56ea0`
- `appsig_bin` 位于 `heap +0xa7928`
- `quic` 位于 `heap +0xb55b8`
- `appinfo` 位于 `heap +0x4ab9a8`

*（堆驻留仅证明模块已加载进 Lua VM，不单独等同于触发过外联上报。）*

## 与公开基线的差异对比（`lazyalex616/m01-b01-inner`）

将解出的 96 个模块（95 非空 + 空模块 `nselib`）与 `lazyalex616/m01-b01-inner`（commit `6d3d712`）对比，确认 F610GV9 为**介于浙江与上海之间的第三变体**：

| 基线 → F610GV9 | 新增 | 移除 | 修改 | 完全一致 | 引导脚本 |
|---|---:|---:|---:|---:|---|
| 浙江基线（90 模块） | 6 | 0 | 26 | 64 | 一致 |
| 上海基线（119 模块） | 1 | 24 | 69 | 26 | 有修改 |

### 相对浙江基线新增的 6 个模块（均注册于 `config_service`）

| 模块 | 默认状态 | 静态逻辑（解包模块行号参考） |
|---|---|---|
| `httpdns` | 启用；直传关闭 | 第 `16–22, 308–329, 473–478` 行：解析发往 `203.107.1.0/24` 的 TCP/80 明文请求，匹配应用库并发布内部 DNS 事件。 |
| `mdns_pcap` | 启用；缓存 `10` | 第 `9–11, 117–170` 行：追加 UDP `5353` 捕获，按源端口筛选响应，将 PTR 名称关联至 MAC 送入系统指纹识别。 |
| `quic` | 周期 `0`（延迟挂过滤器） | 第 `13–23, 317–361, 515–599, 647–651` 行：解析 QUIC Initial 包提取 ClientHello SNI 与流元数据；周期为 `0` 时启动不挂 UDP `443` 过滤器。 |
| `pcap_udp` | 关闭 | 第 `8–14, 26–74` 行：针对选定局域网与组播报文的另一路 Base64 `rawpkt` 生产者。 |
| `locdata` | 关闭（空目录） | 第 `8–47` 行：按类型追加本地 JSON 文件的可选记录器。 |
| `d2tree` | 辅助库 | `calc_trees`（第 `197` 行）供 `topo`（第 `419` 行）从有向图推导局域网拓扑树。 |

相对上海基线（119 模块），仅 `appinfo` 为 F610GV9 独有；缺少上海版的 24 个模块（`aho_corasick`、`appcidr`、`appqos`、`arping`、`coll_domain`、`connfirst`、`crawler`、`domcent`、`immddata`、`mdppp`、`mhttps`、`msgenl`、`murl`、`onvif`、`qblstats`、`qcalc`、`qcollect`、`qrcstats`、`qsvr`、`sampling`、`stats`、`termact`、`xapp`、`xid`），且脚本与堆中均未出现 `capvip`。

## 上报开关 vs 实际拼装的数据字段

仅凭 `appinfo.enable = false` 判断采集状态会严重低估实际逻辑：

- **`appinfo` 关直传、留订阅**：`appinfo` 第 `21` 行注释称依据 `2023-02-10` 邮件将直传默认置关（目标 `xapp.189cube.com:7872:7871`，第 `238, 271` 行守卫发送），但第 `409–418` 行仍保持对 DNS、五元组、HTTP、HTTPS 与应用记录的内部订阅，且未发出的记录相比浙江版新增了 `appid` 与 `ruleid`（第 `147, 230` 行）。
- **周期为 `0` 仍轮询内核**：`https`（第 `39–44, 61–74` 行）在周期为 `0` 时仍每 5 秒读取内核 SNI 并在内部广播；`http`（第 `126–133` 行）同样启用过滤并按 5 秒周期读取内核。
- **外发封包可携带的设备与账号字段**：`svrcomm.dpi`（第 `382, 407–410, 425–426` 行）在不同封包中按可用性拼装序列号、OUI、软件版本、本地 IP、MAC、PPPoE 账号与 LOID（账号经 `arch:104–110` 向平台查询）。封包保留 `0x20141028` 魔数（`svrcomm.pack:58`）及 Protobuf 魔数 `0x20210419` / 版本 `0x03000001`（`svrcomm.packpb:7, 19`）。*（下游独立路由器的 PPPoE 账号不会自动暴露给光猫平台 API；离线实验台未发生外联。）*
- **多条独立外发通路**：`sigcollect`（`term.189cube.com:7870`，新增 `FTTRsub` 并排除 `ad-imp.hismarttv.com`）、`domain_dip`（初始化后走 `b01.189cube.com:7870`）、`sec_data`（默认关，`xapp.189cube.com:7870`）、`sec_camera`（默认关，`mk-collect.189smarthome.com:7890`）以及经 `u01v3` D-Bus 上报的策略模块（`message.189cube.com:9890`），均不受 `appinfo` 开关限制。
