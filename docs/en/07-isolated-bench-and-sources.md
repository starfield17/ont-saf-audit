# 07 — Isolated Bench Architecture, Verification Matrix & Sources

[English](07-isolated-bench-and-sources.md) · [简体中文](../zh-CN/07-isolated-bench-and-sources.md) · [README](../../README.md)

## Safe Bench Isolation Pattern (Linux `netns`)

ISP ONTs almost universally default to `192.168.1.1/24`, colliding with live upstream home gateways. Connecting a test ONT directly to the host network stack risks routing conflicts or accidentally probing the live production gateway.

A clean Linux isolation workflow moves a dedicated USB Ethernet adapter into an isolated network namespace (`ont`):

```bash
# 1. Create an isolated namespace and move the dedicated USB NIC into it
sudo ip netns add ont
sudo ip link set <usb-nic> netns ont
sudo ip netns exec ont ip link set lo up
sudo ip netns exec ont ip link set <usb-nic> up
sudo ip netns exec ont ip addr add 192.168.1.2/24 dev <usb-nic>

# 2. Verify ARP inside the isolated namespace only (never probe 192.168.1.1 on the host)
sudo ip netns exec ont ping -c 2 192.168.1.1
sudo ip netns exec ont ip neigh show

# 3. Teardown when finished
sudo ip netns del ont
```

All optical fiber was disconnected prior to power-on, ensuring zero WAN provisioning, zero ISP ITMS/TR-069 interaction, and zero external telemetry transmission during inspection. Device access procedures and factory-mode workflows are intentionally omitted from this public repository.

## End-to-End Verification Matrix

| Finding | Observed Live (Offline Bench) | Verified Statically (Disassembly / Decode) | Unproven / Out of Scope |
|---|---|---|---|
| `mtd11` (`plugin_data`) & 8 SAF plugins survive factory reset | Yes (`/proc/mtd`, `mount`, `ps`, `lsmod`) | — | Behavior across different hardware revisions |
| `init.bin` AES-128-ECB + zlib key derivation (96 Lua modules) | Yes (77/95 modules matched in live `[heap]`) | Yes (`m01-b01-inner` VA `0x15100–0x151e4`) | — |
| `m01-b01.ko` PPPoE `0x8864` byte-22 IPv4 DPI path | Module loaded (`m01_b01`) | Yes (`0xa4b8–0xa5f8` → `pkt_scan`) | Live WAN host-driver forwarding & HW offload bypass |
| Userspace `br0` `PACKET_RX_RING` rejects PPPoE / VLAN / IPv6 | Socket `ETH_P_ALL` on `br0` + heap filters | Yes (`libpcap` 19-fixture replay + Lua `kengine`) | Exact attached kernel BPF bytecode |
| `m01-b01.ko` HTTP 302 transmit disabled by missing symbol | Yes (`kallsyms` lacks `ctSgw_appXmitPkt`) | Yes (`ct_dpi_xmit_pkt` returns `0` on `NULL`) | Other firmware builds that export the symbol |
| `use_seconn = false`, mbedTLS `VERIFY_NONE`, stubbed `mosquitto_tls_set` | — | Yes (Lua + ARM disassembly) | Live TLS negotiation against real servers |
| `dumh` → `call_usermodehelper`, `hotpatch`, `shell`, `om_postmsg_run_script` | — | Yes (Lua + `m01-b01.ko` `0x9a8c`/`0x9b70` + `opmaintainv3`) | Runtime UID/namespace of spawned helper; remote triggering |
| `m01_sig.bin` 1,446 rules / 417 App IDs (no VPN rules) | Matched intact at `[heap]+0x44d920` | Yes (offline AES+zlib JSON decode) | Future dynamically downloaded rule updates |
| `domain_dip` 10 s sliding window & `pscan` HTTP download | — | Yes (unpacked Lua audit) | Active scan execution on a live LAN |
| `diagterm` outbound-only plain TCP `connect` PTY | Not running on offline bench | Yes (ELF imports & `0x24d38–0x24e08` disassembly) | Live upstream tunnel or runtime argv |
| `redictv3` / `ipredictd` chains empty post-reset | Yes (`iptables`, `ebtables`, `ps`) | Yes (`fake_dns`, Bloom, FIFO, DNAT/reject templates) | Active ISP redirection rules |

## Public References

- [`lazyalex616/m01-b01-inner`](https://github.com/lazyalex616/m01-b01-inner) — Publicly documented Zhejiang and Shanghai extracted `m01-b01` baselines used for structural diffing.
- [`lazyalex616/china-telecom-ont-guide`](https://github.com/lazyalex616/china-telecom-ont-guide) — Prior community documentation on China Telecom SAF gateway architecture and heap-based analysis concepts.
