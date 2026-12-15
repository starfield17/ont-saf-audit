# 03 — Bridge Mode, Kernel DPI Visibility & HTTP 302 Check

[English](03-bridge-mode-and-kernel-dpi.md) · [简体中文](../zh-CN/03-bridge-mode-and-kernel-dpi.md) · [README](../../README.md)

## Core Conclusion

**Bridge mode alone cannot guarantee privacy from this build.** Static ARM disassembly of `m01-b01.ko` proves the kernel forwarding callback contains an explicit **Ethernet PPPoE Session (`0x8864`)** branch that advances to byte offset `22` (`14B Eth + 6B PPPoE + 2B PPP`), validates inner IPv4, and feeds L3/L4/L7 offsets directly into `pkt_scan` (`ssl_deal`, `http_parse`, `dns_deal`). By contrast, the userspace `br0` `AF_PACKET` ring has a much narrower filter and rejects outer `0x8864`, `0x8100`, and IPv6 frames.

The key **offline unknown** is how the closed-source host forwarding driver dispatches bridged or hardware-offloaded flows to `ctSgw_appRegisterForwardProc` on a live provisioned WAN circuit.

## Packet-Layout Visibility Matrix

| Bytes Presented to Reader | Kernel `m01-b01.ko` (`ct_maxnet_dpi_proc`) | Userspace `br0` `AF_PACKET` + Lua `kengine` |
|---|---|---|
| Plain Ethernet + IPv4 (`0x0800`) | L3 starts at byte `14` | Selected by BPF (DNS, DHCPv4, HTTPDNS, mDNS); accepted by Lua |
| Ethernet + PPPoE Session (`0x8864`) + 2B PPP + IPv4 | **Explicit byte-22 path (`14+6+2`) → `pkt_scan`** | Missed by all 3 saved DNS BPF filters; Lua rejects outer `0x8864` |
| Plain Ethernet or PPPoE carrying IPv6 | No IPv6 decode path in callback | Untagged UDP/IPv6 can pass BPF, but Lua requires `h_proto == 0x0800` |
| Inline 802.1Q / 802.1ad VLAN tag (`0x8100`/`0x88a8`) | No VLAN tag traversal identified | Missed by all saved BPF filters; Lua rejects outer `0x8100` |
| IP already at byte `0` | Fallback IPv4-header heuristic at offset `0` | Assumes 14-byte Ethernet header |
| ARP (`0x0806`) | No ARP decoder in scan path | Outside saved BPF filters and Lua's `0x0800` gate |

*(If a switch or NIC driver strips 802.1Q tags before invoking the callback, the untagged row applies. Conversely, hardware NAT/bridging offload may bypass software callbacks for established flows after initial packets. Neither host-driver behavior was tested offline.)*

## Kernel Disassembly Walkthrough (`m01-b01.ko`)

`m01-b01.ko` is an unstripped ARMv7 little-endian relocatable ELF (83,104 B on disk; 110,592 B loaded as `m01_b01`). Offsets below are relative to `.text` (file offset `0x58`) unless qualified; verify with `llvm-objdump -dr` alongside `readelf -Wr`.

### 1. Hook Registration & Kernel Interface

- `maxnetdpi_init` (`.init.text`) calls `ctSgw_appRegisterFunc` (`+0x38`) to register context create/destroy callbacks, then `ctSgw_appRegisterForwardProc` (`+0x40`) with `ct_forward_info` (`.data+0x6a4`) pointing to **`ct_maxnet_dpi_proc` (`0xa464`)**.
- The object imports 46 undefined kernel symbols (including `__dev_get_by_index`, `init_net`, `synchronize_net`, spinlocks, procfs/seq APIs, `__symbol_get`, `__symbol_put`, and `call_usermodehelper`), and registers **no** direct netfilter hooks, character devices, or netlink sockets.
- Live module parameters on the post-reset bench were `tcp_assemble=0` and `net_mode=wan_ifindex=wan2_ifindex=-1`.

### 2. Step-by-Step PPPoE `0x8864` & Offset Dispatch

1. **EtherType check (`0xa4b8–0xa4e0`):** After pointer/context guards (`0xa468–0xa4a8`), `0xa4b8` loads little-endian constant `0x6488` (wire bytes `88 64` = PPPoE Session). `0xa4d4–0xa4dc` reads `ldrh lr, [r0, #12]` and branches on equality. The second check at `0xa4e0` tests `0x0008` (wire `08 00` = IPv4), selecting L3 offset `14` at `0xa52c–0xa538`.
2. **PPPoE Session branch (`0xa5d4–0xa5f8`):** Reads `ldrb r12, [r0, #0x16]` (byte offset **22** = `14B Ethernet + 6B PPPoE + 2B PPP`), stores L3 offset `22` (`0xa5d8–0xa5dc`), and requires upper nibble `== 4` (IPv4) with `IHL > 4` (`0xa5e0–0xa5f8`). There is no separate check distinguishing PPP `0x0021` vs. `0x0057`, so the IPv4 version nibble check is what excludes inner IPv6.
3. **No VLAN tag unwrapping (`0xa4e8–0xa4f4`, `0xa5fc–0xa618`):** Other EtherTypes fall into a heuristic inspecting byte `0` as a raw IPv4 header (offset `0`). Neither `0x8100` nor `0x88a8` walks an inner header.
4. **Descriptor assembly (`0xa53c–0xa5cc`):** Parses IP total length, IP protocol, IHL, and TCP data offset / UDP header length into a stack descriptor at `sp+8`:
   - `desc[+1]` = L3 offset (`14`, `22`, or `0`)
   - `desc[+2]` = L4 offset
   - `desc[+3]` = L7 payload offset
   - `desc[+4]` = TCP/UDP payload length
   `0xa5c8–0xa5cc` passes `r3 = &desc` into `maxnet_dpi_forward`, which validates state (`0xbf4–0xc48`), preserves `r3` and the packet pointer (`0xc4c`/`0xc54`), and invokes **`pkt_scan` (`0xcf8`)**.
5. **Downstream DPI consumers (`pkt_scan`):** Saves `desc` in `r7` (`0x6d8`), checks length (`0x788`), and dispatches `desc` in `r2` (`0x7ac–0x7c4`):
   - **`ssl_deal` (`0x17b8`)**: uses `desc[+3]` (`0x1804–0x181c`) to match TLS handshake record `0x16` + major version `0x03`, feeding `ssl_svrname_dump` (`0x21f8`).
   - **`http_parse` (`0x3344`)**: loads `desc[+3]` (`0x3380`) and adds it at `0x3474` → `hfilter_post_process` (`0x4edc`).
   - **`dns_deal` (`0x6b28`)**: reads length (`0x6b84`) and adds `desc[+3]` (`0x6b94–0x6ba4`).
   Because every engine indexes relative to `desc[+3]`, none needs to strip PPPoE again.

Additionally, `sys.lua` (`20–22, 44–55, 245–252`) defaults the engine master switch **on** and requests all kernel engines and timers at startup when the kernel binding loads, even before any cloud handshake succeeds.

### 3. `/proc/memshare` Channel & Policy Verdicts

- `memshr_init` (`0xac38`) creates `/proc/memshare/phymem_addr` (`0644`), `phymem_size` (`0444`, read back as `32768`), and `usr_knl_info` (`0600`), backed by a 32 KiB `vmalloc` buffer (`0xacd0`). `info_write` (`0xa8e4`) feeds `memshr_msg_deal` (`0xa9dc`/`0xabd8`) and dispatcher `0xa8b8`. `m01-b01-inner` opens/closes these procfs paths on demand (VA `0x2647c`/`0x26548`) rather than holding a persistent FD.
- `pktpolicy_deal` (`0x8c4c`) → `pkt_policy_match` (`0x8cb0`/`0x8d30`) uses a jump table (`0x8cd8`) matching `ct.policy.lua` (`8–13`): `0` = continue, `1` = FIN, `2` = drop, `5` = DSCP remark (with DSCP value carried above the low action byte). Live traffic enforcement was not tested.
- `rawpkt.lua` (`16–26, 88–92, 130`) polls kernel raw-packet buffers (`pkt_filter_raw` `0x8174` → `dump_pkt_to_memshr` `0x86c4`), defaulting to period `0`, empty policy, `cap_all=0`, and a 16-packet connection cap.

## Userspace `br0` Capture Ring (`AF_PACKET`) & Synthetic BPF Replay

Independent of `m01-b01.ko`, `m01-b01-inner` maps a 4 MiB shared ring (`b4200000–b4600000 rw-s`) on FD 11 (`socket:[7497]`):

- `/proc/<pid>/net/packet`: type `3` (`SOCK_RAW`), protocol `0003` (`ETH_P_ALL`), interface index `10` (`br0`), running `1`, UID `0`.
- `m01-b01-inner` embeds `libpcap 1.9.1` (file offset `0x13f8d4`), configures `SOL_PACKET` (`263`) / `PACKET_RX_RING` (`5`) at VA `0x10527c–0x105294`, and calls shared `mmap64` at `0x1053b8`.
- Lua's `pcap_dump` (`79–80`) sets `br0`, and `kengine` (`170–181, 202–206`) dynamically concatenates BPF expressions. `kengine` (`108–145`) also enforces `h_proto == 0x0800` before advancing past the 14-byte Ethernet header.

Replaying **19 synthetic Ethernet test fixtures** offline through `tcpdump`/`libpcap` against the three filter expressions recovered from live heap memory yielded:

| Heap Offset | Hits / 19 | Incremental Traffic Selected |
|---|---:|---|
| `+0xa75d8` | 5 | UDP `53` & `67` (IPv4 & IPv6), plus payload-bearing IPv4 TCP from source port `53` |
| `+0x112d58` | 6 | Adds HTTPDNS TCP `80` on `203.107.1.0/24` |
| `+0x2c0a90` | 8 | Adds mDNS UDP `5353` (IPv4 & IPv6) |

**Missed by all three filters:** 802.1Q VLAN-tagged DNS (IPv4 & IPv6), PPPoE-encapsulated DNS (IPv4 & IPv6), VLAN+PPPoE DNS, ARP, empty TCP/53 packets, unrelated HTTP, and UDP `443` (unless `quic` activates). *(The attached kernel BPF bytecode was not dumped; replay tests the recovered libpcap filter strings only.)*

## HTTP 302 Redirect Injection: Missing Kernel Symbol

`m01-b01.ko` embeds an `HTTP/1.1 302 Moved Temporarily` template (file offset `0xb404`) and `Location:` header (`0xb459`):

- `hredirect_post_process` calls `send_http_redirect_msg` (`0x7c38`), formatting the template via `snprintf` (`0x7984`) and invoking transmit wrapper `ct_dpi_xmit_pkt` (`0xa678`) at `0x7b28` (and from the TCP ACK/RST helper at `0x78f0`).
- During init (`.init.text+0x4c`), `m01-b01.ko` resolves `ctSgw_appXmitPkt` optionally through `__symbol_get`.
- On this `V4.0.0P1T2` kernel, `/proc/kallsyms` exports `ctSgw_appRegisterForwardProc` and `ctSgw_kapiVer`, **but does NOT export `ctSgw_appXmitPkt`**.
- When the symbol pointer is `NULL`, `ct_dpi_xmit_pkt` (`0xa678`) returns `0` immediately without sending a packet. Lua's `hredirect` also defaults disabled with empty rules.

*(Note: A separate SAF plugin, `redictv3`, performs userspace raw-socket DNS crafting and `iptables` DNAT without needing `ctSgw_appXmitPkt`; see [06 — LAN Privacy & Companion SAF Plugins](06-lan-privacy-and-saf-plugins.md).)*

## Practical Bridge-Mode Takeaways

1. **Using a separate downstream router for PPPoE still yields real privacy gains:** household DHCP leases, mDNS broadcasts, SSDP discovery, and individual client MAC addresses stay behind the router instead of populating the ONT's `br0` bridge table and `sigcollect`/`mdns_pcap` collectors.
2. **Do not rely on PPPoE framing alone to hide traffic from kernel DPI:** because `m01-b01.ko` explicitly decodes `0x8864` IPv4 at byte `22`, transport-layer encryption (DoH/DoT, TLS + ECH, or end-to-end VPN/tunneling) remains the only layer-independent mitigation.
