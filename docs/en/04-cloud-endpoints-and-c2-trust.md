# 04 — Cloud Destinations, Control-Plane Trust & Execution Surface

[English](04-cloud-endpoints-and-c2-trust.md) · [简体中文](../zh-CN/04-cloud-endpoints-and-c2-trust.md) · [README](../../README.md)

## Scope & Framing

This report maps **where hardcoded SAF components send telemetry or fetch instructions**, audits how those control planes authenticate remote peers, and documents the privileged execution paths found through static Lua review and ARMv7 disassembly. No external server was contacted, no live TLS handshake was probed, and no remote trigger or command payload is included.

## Master Cloud Destination & Endpoint Inventory

Every destination below was extracted statically from vendor config files, unpacked Lua modules, or SAF plugin ELF binaries. No live external connection was attempted on the offline bench.

| Endpoint / Field | Source Component (Evidence) | Default State | Functional Role |
|---|---|---|---|
| `b01.189cube.com:7870` | `m01` `config:13, 19`; `domain_dip` | Active post-init (`7,200 s` heartbeat / `600 s` `rawpkt` queue) | Primary `m01` operations C2 heartbeat, `domain_dip` uploads (after init), and raw-packet queue |
| `b01-data-reported.189cube.com:7890` | `m01` `config:5`; `u01v3` (file `0xe5f1`) | Configured (`1,800 s` / buffer `100`) | Bulk telemetry reporting; `u01v3` also recognizes dynamic `__u01_DMP_addr__` override |
| `term.189cube.com:7870` | `sigcollect:30, 69–80` | Active (`14,400 s` via `config`) | Terminal fingerprinting (UA, DHCP, mDNS, UPnP, IMEI, bridge MACs) via explicit operations route |
| `message.189cube.com:9890` | `appctrl:20`, `appuse:20`, `appmlp:21`, `ct.policy:128–136` | Configured on policy actors | Policy telemetry relayed over `u01v3` D-Bus `UniformSendMsg` (independent of `appinfo.enable`) |
| `xapp.189cube.com:7872:7871` | `appinfo:21, 50`; `svrcomm.ckey:134–139` | Direct upload **off** by default | App-classification reporting (`:7871` selects alternate key-request port) |
| `xapp.189cube.com:7870` | `sec_data:15–18` | **Off** by default | Security telemetry reporting |
| `mk-collect.189smarthome.com:7890` | `sec_camera:9–13` | **Off** by default | Optional 120 s `tuple_info_v1` & `lan_stats` reporting route |
| `101.89.180.237:7890` | `pscan:17, 285–328` | Period `0` (on-demand) | Plain HTTP repository for fetching an Nmap-style LAN scanner helper |
| `gamespeed.189cube.com:10092` | `gamespeederv3` (`0xc4b5`/`0xc7e6`) | Plugin running | HTTPS `/api/log` and `/api/plugin` endpoints |
| `nosbss9.189cube.com:6890` | `cloudclient` (`0x1edbb`/`0x1edcf`, `get_bss_server` `0x1e1c4`) | Plugin running | BSS management fallback endpoint for plugin install/upgrade/lifecycle control |
| `114.114.114.114` | `opmaintainv3` (`0x51cda`/`0x51cea`, `0x2cbe0`) | On-demand | WAN diagnostic ping probe target |
| `101.89.205.213` | `opmaintain/diagapps/ipt4ntwkacc` (`0x513`) | Script present | Destination-specific `iptables` masquerade rule (service/port unspecified) |
| `www.baidu.com` & `172.21.19.3:7548` | `xrobotv3` (`0x53894`/`0x5b9f4`) | Plugin running | Default diagnostic test hostname and embedded HTTP soft-probe config |
| Dynamic `brokeraddr`/`brokerport`, diagnostic server, `reporturl` | `opmaintainv3`, `diagterm`, `redictv3` | Supplied at runtime | MQTT broker, outbound `diagterm` TCP target, and redirection reporting URL |

*(Note: `220.220.220.220` appears in `cloudclient` at `0x1ce03`, but `is_valid_server_ip` at `0x175ec–0x17600` explicitly rejects it as an invalid placeholder IP rather than treating it as a server. Traffic selectors such as `203.107.1.0/24` TCP/80 for HTTPDNS, `224.0.0.251` UDP/5353 for mDNS, and `239.255.255.250` UDP/1900 for SSDP are local capture/discovery selectors rather than cloud destinations.)*

## Transport & Peer Authentication Weaknesses

### 1. Default Short Connections Omit TLS (`svrcomm.dpi` & `svrcomm.pack`)

- `svrcomm.dpi` (`31, 38–58, 380–438, 707–710`) defaults `use_seconn` to `false`. Operations heartbeats (`b01.189cube.com:7870`) and standard data uploads (`b01-data-reported.189cube.com:7890`) omit the TLS flag; `svrcomm` (`187–206, 261–269`) wraps a socket in TLS only when explicitly requested.
- Instead, `svrcomm.pack` (`20–69, 100–114`) applies TLV framing (magic `0x20141028`, optional compression above 1,024 bytes; protobuf magic `0x20210419` v`0x03000001` in `svrcomm.packpb`) with **per-message key material included inside the envelope**, MD5 derivation, and AES-ECB encryption. Because key material travels inside the frame itself, this provides obfuscation rather than authenticated server identity.
- Separate code paths (`svrcomm.ckey:134–176`, `svrcomm.pth:125–138`, long data connections at `svrcomm:293–306`, conditional long control at `svrcomm.dpi:466–484`) can request TLS—which leads directly to the certificate-validation finding below.

### 2. Native `c.ssl` (mbedTLS) & LuaSec Default to `VERIFY_NONE`

- **LuaSec fallback (`svrcomm:13–35`):** explicitly sets LuaSec peer verification to `none`.
- **Native `c.ssl` client (`m01-b01-inner` ARMv7 disassembly, VA offsets):**
  1. Client setup calls the SSL configuration initializer (`0x19124`, error `"ssl_config_defaults_failed"` at file `0x113ca0`) and SSL setup (`0x19190`, `"ssl_setup_failed"` at `0x113cbc`).
  2. Between those two calls, `0x19144–0x19154` passes constant **`0`** (`MBEDTLS_SSL_VERIFY_NONE`) to the authmode setter (`0x811fc–0x81204`), replacing bits `2–3` of configuration byte `+0xd0`.
  3. The per-handshake override field defaults to `3` (`0x807b4–0x807b8`), causing certificate processing (`0x7f1fc–0x7f230` → `0x7f3ec–0x7f3f4`) to read the configured mode (`0`).
  4. On mode `0`, `0x7ec88–0x7ec98` branches immediately to success (`0x7f1d4`) **before** reaching missing-CA or chain-verification diagnostics (`0x7efa0`, `0x7f184`, strings at file `0x11dae0`/`0x11daf0`).

*(The binary also includes a per-handshake override setter; this static proof applies to the examined default client setup without claiming every possible runtime caller leaves it unchanged.)*

### 3. `opmaintainv3` MQTT TLS Functions Are Non-Functional Stubs

`opmaintainv3` configures MQTT credentials (`username`/`password` setup calls at VA `0x413fc`, `0x47d08`, `0x4a244` ahead of Mosquitto connect calls at `0x41424`, `0x47d40`, `0x4a260`). Disassembly of its linked Mosquitto TLS APIs shows:

- `mosquitto_tls_set` (VA `0x534bc`) immediately returns constant **`10`** (`MOSQ_ERR_NOT_SUPPORTED`).
- `mosquitto_tls_opts_set` (VA `0x534c4`) immediately returns constant **`10`**.

Credential configuration alone therefore provides no evidence of authenticated TLS on `opmaintainv3`'s MQTT transport.

## Remote Execution & Code-Loading Surface

`svroper` (`43–80, 128–158, 199–215`) handles initialization and heartbeat replies, checks decoded JSON structure, and submits actions through `luactor` to actors registered in `config_service`.

| Execution Path | Static Mechanism & Offsets | Signature / Allowlist Found? |
|---|---|---|
| **`hotpatch`** (Lua dynamic code load) | `hotpatch:41–86, 95–116` checks for a duplicate seed value, then decodes and executes received Lua code before inspecting the returned structure. | **None found** |
| **`shell`** (Container userspace shell) | `shell:9–29` executes shell commands (`io.popen`) inside `b01odmv3` and collects output. `luactor:343–349` performs a local origin check only when not originating from the main process (not cryptographic auth). | **None found** |
| **`dumh` → `m01-b01.ko`** (Kernel-mediated userspace exec) | `dumh:56–65, 75–106` sends command arguments and environment over `/proc/memshare` to `m01-b01.ko`. `dpi_dumh_init` registers handlers (`0x9bb4`/`0x9bbc`); `dumh_execve_cmd` (`0x9a8c`) calls Linux kernel **`call_usermodehelper`** (ARM relocation `0x9b70`). | **None found** (no fixed binary/argv allowlist or action signature) |
| **`opmaintainv3` script runner** | `om_postmsg_run_script` (file `0x4b086` via literal pool `0x1d164`, `0x1d030`) invokes `execvp` (`0x1d078`), alongside `CtSgwSysCmdReboot`. | No independent signature check observed |

## Conservative Privilege & Risk Verdict

- **What is proven:** The examined stack combines (1) unauthenticated default short envelopes, `VERIFY_NONE` native TLS defaults, and stubbed MQTT TLS, (2) unsigned dynamic Lua code loading (`hotpatch`), and (3) two independent command execution paths (`shell` in userspace and `dumh` → `call_usermodehelper` via kernel), plus `opmaintainv3`'s `execvp` script runner.
- **What is NOT proven:** Arbitrary kernel-mode code execution (`call_usermodehelper` launches a **userspace** process), the exact runtime UID or mount namespace of a spawned helper on this kernel, a demonstrated LXC escape, or live third-party exploitation on an ISP circuit.
