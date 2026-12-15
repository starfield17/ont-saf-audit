# 06 — LAN Privacy Actors & Companion SAF Plugins Audit

[English](06-lan-privacy-and-saf-plugins.md) · [简体中文](../zh-CN/06-lan-privacy-and-saf-plugins.md) · [README](../../README.md)

## Part 1: `m01` LAN Observation & Privacy Actors

Even with `appinfo` direct uploads defaulted off, several Lua actors inside `m01-b01-inner` independently enrich local device profiles or expose active LAN-probing capabilities:

| Actor (Lua Lines) | Default State | Concrete Mechanism |
|---|---|---|
| **`domain_dip`** (`17–34, 79–111, 133–191`) | Active; `10 s` (new) & `14,400 s` (regular) timers | Subscribes to HTTP/HTTPS metadata independently of `appinfo.enable`. Monitors watched IoT/smart-home domains and IPs (listed below). **Once a MAC matches a watched target, all subsequent unrelated domain/IP pairs from that same MAC are appended to its record for a 10-second sliding window** (refreshed on each new watched match; caps at 100 MACs and 512 entries per MAC). Clears selected lists before calling the sender (`b01.189cube.com:7870` post-init). |
| **`sigcollect`** (`14–34, 69–76, 166, 255–344, 403–407`) | Active (`14,400 s` via `config`) | Aggregates HTTP User-Agent, model/URI clues, DHCP hostnames, vendor strings, mDNS PTRs, UPnP, MACs extracted from URL/cookie fields (excluding `ad-imp.hismarttv.com`), and IMEI clues. New-device and bridge-table tasks run every `600 s`; broader evidence sweeps run every `86,400 s`. Targets `term.189cube.com:7870` directly. Non-local bridge entries can still contribute without a parsed DNS packet. |
| **`pscan`** (`13–24, 75–109, 178–193, 221–240, 285–331, 364–369`) | Period `0`, `postinit` sets OUI | **Active LAN scanning capability.** Resolves a LAN CIDR, can download an external Nmap-style helper over plain HTTP from **`101.89.180.237:7890`**, and parses service-version XML (IP, MAC, port, protocol, state, service, product, version). Zero schedule leaves the actor callable on demand. |
| **`http_imei`** (`31–33, 74–75, 101–110, 170–178`) | Period `0`; HTTP subscription active | Extracts 15-character IMEI candidates from plaintext URL/cookie fields and joins them to client MAC inside `osinfo` (local queue insertion is commented out). |
| **`lanhost`** (`12–54, 65–77`) | On demand | Reads gateway LAN host table (MAC and host attributes); contains a diagnostic check that temporarily mutates and restores brand/model/OS fields. |
| **`sec_camera`** (`9–13, 40–51`) | Off | When enabled, routes `tuple_info_v1` and `lan_stats` on a `120 s` timer to `mk-collect.189smarthome.com:7890`. Contains no RTSP/ONVIF stream capture or camera port sweep. |

### `domain_dip` Watched IoT Targets (`domain_dip:32–34`)

- **Watched domains / suffixes:** `smarthome.ctdevice.ott4china.com`, `d.rsdznjj.com.cn`, `l.rsdznjj.com.cn`, `iotpaprd.angelgroup.com.cn`, `zhy.znznz.cn`, `post-cn-0pp1ebxgn04.mgtt.aliyuncs.com`, `iot1.midea.com.cn`, `beli.china.app.cloud.tenda.com.cn`, `beli.valley.app.cloud.tenda.com.cn`, and suffix `tcljd.com`.
- **Watched destination IPs:** `223.255.253.3`, `223.255.253.17–22`, and `101.37.192.77`.

Because any matched MAC records **unrelated** destinations for the following 10 seconds, a smart-home device or household gateway sharing a MAC can leak arbitrary browsing/API endpoints during that window.

---

## Part 2: Companion SAF Plugins & Disassembly Findings

All plugin code addresses below are hex virtual addresses from ARMv7 disassembly; file offsets are explicitly labeled **file**.

### 1. Outbound Reverse-Connect Browser Terminal (`opmaintainv3` + `diagterm`)

- **`opmaintainv3`** (380,652 B, UID `0`) imports `CtSgwPostMsg`, `CtSgwSysCmdReboot`, `fork`, and `execvp`.
  - `ask_plat_to_diagterm` (file `0x5743c`, referenced at `0x46ff8–0x470dc`) queries WAN state and coordinates over MQTT (`0x470d4` subscribe / `0x47110` publish; response topic at file `0x57aee`).
  - Two dispatch blocks (`0x21f04–0x21f88`, `0x48084–0x48108`) serialize JSON config, write it to disk, select `diagterm` (file `0x4e2cb`), and start it via `om_start_service_progress`.
- **`diagterm`** (355,360 B, `/opt/upt/apps/apps/opt/apps/opmaintain/diagapps/diagterm`, SHA-256 `a4ae89282aa31adf019fdc0248495f1a60c1e3e63a23c4a2d098edb54833142b`):
  - Derived from **ShellInABox** (attribution at file `0x1f947`, page title `"Gateway Diagnosis Terminal"` at `0x20171`).
  - **No inbound listener:** imports contain **no `bind`, `listen`, or `accept`** and no fixed local port.
  - **Outbound plain TCP `connect`:** reads diagnostic server IP, port, and sequence ID from runtime config (file `0x5376c`, `0x53808–0x53830`; referenced at `0x1bc24`/`0x1bd14`/`0x1bd64`/`0x1be00`), opens an IPv4 TCP stream (`0x24d38–0x24d44`), converts port and address (`0x24dd0`/`0x24df4`), and calls **`connect`** (`0x24e08`).
  - **PTY shell & missing local TLS/PAM:** imports `openpty`/`fork`/`execvp` (`0x13970`/`0x13aa4`/`0x15b60`), UID/GID helpers, account lookups (`0x1bee0–0x1bf1c`, `HOME`/`SHELL` templates at file `0x53874`/`0x5389c`), and HTTP/WebSocket text framing (file `0x52fb0`/`0x5469c`). No standard TLS handshake or PAM authentication imports were identified.
  - **Security implication:** A LAN listener scan will never spot `diagterm`; it establishes an outbound TCP connection on demand. Neither `diagterm` nor `ommonitord` was running on the offline bench.
- **Companion `diagapps/` utilities:** `StopDiagterm`, `cmdps` (process report), `getgwdns` (resolver copy), `dumpcpu`, `dumpmem` (per-process `smaps`), `olcheck`, `RestartCC`, `ommonitord` (alarm/statistics), `ipt4ntwkacc` (firewall script), and a byte-identical copy of `ipredictd`.

### 2. Dual-Process DNS & TCP Redirection (`redictv3` + `ipredictd`)

- **`redictv3`** (123,768 B, UID `0`):
  - Links `libpcap` (`pcap_open_live`/`pcap_compile`/`pcap_setfilter`/`pcap_loop` at `0x1d14c–0x1d268` inside 772-byte `fake_dns` `0x1cff0`, filter `udp dst port 53` at file `0x1ae76`; second capture site at `0x1c31c–0x1c44c`).
  - Initializes IP and URL Bloom filters (`0x15c68`/`0x15c98`, membership checks `0x1c648`/`0x1e300`) and includes a dynamic `reporturl` field (file `0x18cb1`).
  - **Separate transmit path:** crafts responses via Linux `PF_PACKET` (datagram semantics) and raw IPv4 sockets (`0x1e430`/`0x1e928`) with `sendto` (`0x1e5c8`/`0x1ea78`), rather than `pcap_inject`/`pcap_sendpacket`.
- **`ipredictd`** (38,856 B, SHA-256 `ae3c27d531c3a1fd7ea54511a94fd869372d82d948a01eca454ea855ec0fbf12`):
  - Communicates with `redictv3` (`update_ipredictd_dnat_ipv4` `0x1cedc`) over a shared named FIFO (file `0x1abd8` / `0x8bc0`, read at `0x11828`/`0x11a34`).
  - Contains `iptables` chain creation/linking/cleanup and TCP reject/drop/DNAT templates (file `0x8748–0x8ae0`, executed at `0x1111c–0x116d8`) targeting `ct_redict_dnat` and `ct_redict_reject`.
- **Observed bench state:** NAT `PREROUTING` jumped to `ct_redict_dnat` (43 packets traversed the jump) and `FORWARD` jumped to `ct_redict_reject` (0 packets), **both chains empty** post-reset; `ipredictd` was not running. Bridge NAT (`ebtables`) had zero entries, and `tc qdisc` reported `noqueue` on `br0`.

### 3. Complete Port Ownership & Remaining SAF Daemons

Correlating per-PID network namespaces, socket inodes, and the four populated rules in `FWK_APP_PRE` (from `ipt4ntwkacc`) resolved every observed local listener:

| Process (UID / Size) | Live Sockets / Forwarded Ports | Observed Capabilities & Static Evidence |
|---|---|---|
| **`inter_conndv3`** (`201` / 555 KB) | Wildcard TCP `32768` (`10.0.3.5`) + `/tmp/smartroaming.uds` | Mesh-status parsing, CoAP resource handling (`0x84682`), probe management, and `CtSgwAddMACBlackList` (`0x8164`). `FWK_APP_PRE` forwards LAN TCP `32768` (to gateway), TCP `32769`, and UDP `32767` to `10.0.3.5`. |
| **`cloudclocal`** (`1000` / 65 KB) | LAN TCP `17998` + Unix | Imports LOID registration APIs (`0x2253`) and registration result handlers. |
| **`cloudclient`** (`1000` / 142 KB) | Unix only | Imports app install, reinstall, uninstall, start, stop, upgrade, and messaging APIs (`0x3a30–0x3cc7`); embeds `b01odmv3` (`0x202bf`) and BSS fallback `nosbss9.189cube.com:6890`. |
| **`buservice`** (host) | LAN TCP `17999` | Host management service (distinct owner from adjacent TCP `17998`). |
| **`dnsproxy`** (host) | UDP `53000` | Receives UDP/53 queries redirected from SAF subnet `10.0.3.0/24` by `FWK_APP_PRE`. |
| **`u01v3`** (`0` / 61 KB) | Unix / D-Bus | Exposes D-Bus `UniformSendMsg` (`0xbef6`, paired with `m01_client` `m01_uniform_dbus_send`), embeds `b01-data-reported.189cube.com:7890` (`0xe5f1`), recognizes `__u01_DMP_addr__`, and relays `m01` policy reports to `message.189cube.com:9890`. |
| **`extccv3`** (`200` / 52 KB) | Unix only | Imports LAN-host enumeration, per-MAC upstream/downstream rate limiting (`CtSgwSetLANHostExtcc`), and gateway reboot API. |
| **`gamespeederv3`** (`0` / 58 KB) | Unix only | TCP/UDP/ICMP probes, heartbeat, VPN deletion APIs (`tunnel_name`), and HTTPS endpoints `gamespeed.189cube.com:10092/api/{log,plugin}`. |
| **`xrobotv3`** (`0` / 394 KB) | Unix only | DNS, HTTP, IM, mail, and game diagnostic executors, web speed test, traceroute, and upgrade configuration downloader (`www.baidu.com`, `172.21.19.3:7548`). |
