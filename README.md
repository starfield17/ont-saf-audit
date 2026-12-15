# ont-saf-audit

[English](README.md) · [简体中文](README.zh-CN.md)

> **Scope:** Independent, offline security and privacy audit of the SAF (Smart Application Framework) container ecosystem and `m01-b01` DPI stack observed on a retired, personally owned **ZTE ZXHN F610GV9** GPON ONT (`V4.0.0P1T2`). Published as sanitized defensive research notes with minimal verifiable proofs and standalone offline parsing tools.

## Executive Summary

Most public discussions around ISP-issued ONTs stop at "switch to bridge mode" or "factory reset clears telemetry." Offline disassembly and memory inspection of a post-reset F610GV9 show a more detailed picture:

| Area | Key Finding (Minimal Evidence) | Evidence Level | Report |
|---|---|---|---|
| **Factory Reset Boundary** | Resetting wipes `/userconfig` (`mtd5`), while `mtd11` (`plugin_data`, `/opt/upt/apps`) and `mtd7` (`framework`) remain intact; all 8 SAF LXC plugins and `m01_b01` (`m01-b01.ko`) stay active. | Observed live | [01 — System & SAF Overview](docs/en/01-system-and-saf-overview.md) |
| **3rd `m01-b01` Variant** | `init.bin` uses AES-128-ECB (`0x20180412` digit bytes + LE32 length) + zlib → 96 Lua modules (+6 over Zhejiang: `httpdns`, `quic`, `mdns_pcap`, `pcap_udp`, `locdata`, `d2tree`). `appinfo` direct upload defaults off, while internal subscriptions and `svrcomm.dpi` envelope builders remain intact. | Verified offline + heap match | [02 — `m01` Crypto & Diff](docs/en/02-m01-crypto-and-lua-diff.md) |
| **Bridge Mode vs. DPI** | `m01-b01.ko` (`ct_maxnet_dpi_proc` `0xa464`) explicitly decodes Ethernet PPPoE Session (`0x8864`) at byte offset `22` (`14+6+2`) for IPv4 before `pkt_scan`, but lacks 802.1Q VLAN and IPv6 decode. Userspace `br0` `AF_PACKET` ring rejects outer `0x8864`/`0x8100`/IPv6. | Disassembly + 19-fixture BPF replay | [03 — Bridge Mode & Kernel DPI](docs/en/03-bridge-mode-and-kernel-dpi.md) |
| **HTTP 302 Injection** | `m01-b01.ko` embeds `HTTP/1.1 302` templates, but `__symbol_get("ctSgw_appXmitPkt")` fails on this kernel (`kallsyms` lacks the export), making `ct_dpi_xmit_pkt` return `0`. | Disassembly + live `kallsyms` | [03 — Bridge Mode & Kernel DPI](docs/en/03-bridge-mode-and-kernel-dpi.md) |
| **Cloud Destinations & C2 Trust** | Default short connections (`svrcomm.dpi`) disable TLS (`use_seconn = false`). Native `c.ssl` (mbedTLS) sets `authmode = 0` (`VERIFY_NONE`). `opmaintainv3` stubs `mosquitto_tls_set` to return `10`. Beyond userspace `shell`/`hotpatch`, `dumh` invokes kernel `call_usermodehelper` with no signature check or argv allowlist found. | Static disassembly + Lua audit | [04 — Cloud Endpoints & C2 Trust](docs/en/04-cloud-endpoints-and-c2-trust.md) |
| **Signature DB (`m01_sig.bin`)** | 1,446 rules across 417 App IDs (`0x20221220`, `23.2.6.15`): 83 cross-ID child/parent precedence pairs (e.g., WeChat Pay vs. WeChat), 9 app payload prefixes, Alipay holding 32/106 IPs, and no dedicated VPN/proxy app rules found. | Offline decode + heap match | [05 — SigDB Intelligence](docs/en/05-sigdb-intelligence.md) |
| **LAN Privacy & SAF Plugins** | `diagterm` (ShellInABox) opens an **outbound** plain TCP `connect` PTY with no `bind`/`listen`/`accept`. `domain_dip` captures unrelated destinations from a matched IoT MAC for a 10 s sliding window. `pscan` can download an Nmap-style scanner over HTTP from `101.89.180.237:7890`. `redictv3`/`ipredictd` chains exist but stay empty post-reset. | Disassembly + live socket/iptables audit | [06 — LAN Privacy & SAF Plugins](docs/en/06-lan-privacy-and-saf-plugins.md) |

## Quick Cloud Destination Map (Static Inventory)

Full evidence, timers, and dynamic fields are detailed in [Report 04](docs/en/04-cloud-endpoints-and-c2-trust.md). No external server was contacted during this offline audit.

| Destination | Component | Role & Default State |
|---|---|---|
| `b01.189cube.com:7870` | `m01` (`config`, `domain_dip`) | Operations heartbeat (`7,200 s`), `rawpkt` queue (`600 s`), `domain_dip` (post-init) |
| `b01-data-reported.189cube.com:7890` | `m01` (`config`), `u01v3` | Bulk telemetry (`1,800 s` / buffer `100`) |
| `term.189cube.com:7870` | `sigcollect` | Terminal fingerprinting (`14,400 s` via `config`) |
| `message.189cube.com:9890` | `appctrl`/`appuse`/`appmlp` via `u01v3` | Policy reporting over D-Bus `UniformSendMsg` |
| `xapp.189cube.com:7872:7871` / `:7870` | `appinfo` / `sec_data` | App & security reporting (both **off** by default) |
| `mk-collect.189smarthome.com:7890` | `sec_camera` | Optional `tuple_info_v1` & `lan_stats` (**off** by default) |
| `101.89.180.237:7890` | `pscan` | Plain HTTP repository for Nmap-style LAN scanner (period `0`) |
| `gamespeed.189cube.com:10092` | `gamespeederv3` | HTTPS `/api/log` and `/api/plugin` |
| `nosbss9.189cube.com:6890` | `cloudclient` | BSS fallback for plugin lifecycle management |
| Runtime-supplied peers | `opmaintainv3`, `diagterm`, `redictv3` | MQTT broker, outbound `diagterm` TCP target, and `reporturl` |

## Evidence Grading

To avoid overstating static findings as live runtime guarantees, reports distinguish three tiers:

- **Observed live:** Directly read from the isolated, offline bench (`procfs`, mounts, `lsmod`, `kallsyms`, socket/netns tables, `iptables` chains, live `[heap]`).
- **Verified statically:** Reconstructed from offline decryption, ELF/`.ko` ARM disassembly, or synthetic BPF filter replay against local fixtures.
- **Unproven / out of scope:** Host forwarding dispatch under a provisioned WAN circuit, hardware offload bypass ratios, live cloud handshakes, or remote command triggering (deliberately not tested).

## Repository Navigation

1. [01 — System & SAF Overview](docs/en/01-system-and-saf-overview.md) — Hardware/firmware scope, flash layout, post-reset plugin persistence, and 8 running SAF containers.
2. [02 — `m01-b01` Crypto, Bootstrap & Lua Diff](docs/en/02-m01-crypto-and-lua-diff.md) — Static `/files/config`, `init.bin` key derivation, heap residency, baseline delta, and envelope fields.
3. [03 — Bridge Mode & Kernel DPI Visibility](docs/en/03-bridge-mode-and-kernel-dpi.md) — Kernel PPPoE `0x8864` disassembly walkthrough, `br0` `PACKET_RX_RING` BPF replay, and HTTP 302 symbol check.
4. [04 — Cloud Destinations, C2 Trust & Execution Surface](docs/en/04-cloud-endpoints-and-c2-trust.md) — Master endpoint inventory, `use_seconn = false`, mbedTLS `VERIFY_NONE`, stubbed MQTT TLS, `hotpatch`/`shell`, and `dumh` → `call_usermodehelper`.
5. [05 — `m01_sig.bin` Signature DB Intelligence](docs/en/05-sigdb-intelligence.md) — Format evolution, 18-category breakdown, suffix precedence, all 9 app payload prefixes, IP concentration, and tunneling check.
6. [06 — LAN Privacy Actors & Companion SAF Plugins](docs/en/06-lan-privacy-and-saf-plugins.md) — `domain_dip` 10 s sliding window, `sigcollect`, `pscan`, outbound `diagterm`, `redictv3`/`ipredictd`, and local listener ownership.
7. [07 — Isolated Bench & Public Sources](docs/en/07-isolated-bench-and-sources.md) — Sanitized Linux `netns` isolation design, full verification matrix, and public references.

## Standalone Tools & Checks

No vendor binaries, raw memory dumps, full extracted scripts, full rule tables, device unlock procedures, or device-identifying identifiers are included in this repository (see [SPEC.md](SPEC.md)).

- `python3 tools/unpack_m01.py --help` — Offline decoder for user-supplied `init.bin` and `m01_sig.bin` samples (requires `cryptography` or `pycryptodome` for AES-128-ECB).
- `python3 -m unittest discover -s tests -v` — Synthetic-vector unit tests (zero dependency on vendor files).
- `python3 tools/check_publication.py` — Publication boundary, local link integrity, and privacy/redaction gate.

## Responsible Research Notice

All observations were collected offline on a personally owned, retired device disconnected from any ISP optical line. This repository documents defensive security and privacy characteristics only; it intentionally omits credential recovery, factory-mode unlock recipes, exploit payloads, and vendor copyrighted dumps.

## Acknowledgements

Research orchestration, report drafting, and offline disassembly/verification were carried out in collaboration with **Gemini 4 Neon** and **GPT 6.3 Astra**.

## License

Licensed under the [BSD 3-Clause License](LICENSE).
