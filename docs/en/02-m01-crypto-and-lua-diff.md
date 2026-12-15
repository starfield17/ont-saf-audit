# 02 — `m01-b01` Container Crypto, Bootstrap Config & Lua Variant Diff

[English](02-m01-crypto-and-lua-diff.md) · [简体中文](../zh-CN/02-m01-crypto-and-lua-diff.md) · [README](../../README.md)

## Bundle Layout & Sample Reference Hashes

Inside the `b01odmv3` container root (`/files/`), the `m01-b01` stack ships as six files dated `2023-09-28` plus a 264-byte vendor MD5 manifest (`md5.txt`) mapping `b01odm` to `b01odmv3`:

| File | Size (bytes) | SHA-256 (Sample Reference) | Role |
|---|---:|---|---|
| `m01-b01-inner` | 1,393,268 | `a3d135e1643dcd75abc066b7d8c6767503df301cf283bc91873b2d0d0cf08230` | Stripped ARMv7 ELF (`build-id` `e7b0ed51...`) embedding Lua 5.3, mbedTLS, `libpcap 1.9.1`, GLib/GIO, `libubox`/`libuci`/`libcapi3` |
| `init.bin` | 157,768 | `1a627a134f9a8d834396716da55c6a4bac113c9e1e310148d6567d82c11d7b46` | Encrypted + compressed Lua module bundle |
| `m01-b01.ko` | 83,104 | `d9dd96fe112507b6c4cb1f2df8b54515842cd5cb72015e924c9b9ae9392a64c1` | Unstripped ARMv7 out-of-tree kernel module (`build-id` `c569a8f4...`) |
| `m01_sig.bin` | 34,564 | `36c9b58fa4bca7820ff42512c4c60f359bbaac8be7e7aaaecb61c9ccce8c7da8` | Encrypted + compressed DPI signature database (`23.2.6.15`) |
| `b01odmv3` | 37,332 | `fa1d9eacc0dad16465f142e5aa18dab66a746db69b71c5a129b641e2e8d9db1f` | Container launcher / process watchdog |
| `config` | 765 | `2b90b408f4abf1e8275e440088baf3b98d4ba84dc95b8064e23ee5dc67b9016c` | JSON bootstrap endpoints and reporting periods |

*(Hashes are listed solely so researchers auditing their own F610GV9 samples can confirm build identity. No vendor binaries or full extracted scripts are redistributed.)*

## Bootstrap Configuration (`/files/config`)

Unlike runtime subscriber state, `/files/config` is static vendor JSON containing no device-specific identifiers. It defines the initial heartbeat, data reporting, raw-packet, and terminal-fingerprinting schedules:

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

Key operational details from this bootstrap:
- **Control heartbeat (`__svr_oper`):** polls `b01.189cube.com:7870` every **7,200 s** (2 hours).
- **Bulk telemetry queue (`__svr_data`):** flushes to `b01-data-reported.189cube.com:7890` every **1,800 s** (30 minutes) or at **100** buffered items.
- **Raw-packet queue (`__oper_data`):** routes `rawpkt` messages to `b01.189cube.com:7870` every **600 s** (10 minutes) or at 100 entries (`operdata.lua:47–53, 199–209, 247–249`).
- **Terminal fingerprinting (`sigcollect`):** overrides the default zero period to **14,400 s** (4 hours), targeting `term.189cube.com:7870`.

## `init.bin` Header & Key Derivation

In `m01-b01-inner` (ARMv7, image base `0x10000`, literal `"init.bin"` at file offset `0x1129b8`), the loader validates header bounds at `0x154dc–0x15538` and passes the body to `0x150d4` (`0x15568`). Key assembly runs at `0x15100–0x15188`:

| Offset in `init.bin` | Encoding | Meaning (Observed Value) |
|---|---|---|
| `0x00–0x03` | BE32 | Magic `0x20180412` |
| `0x04–0x07` | BE32 | Total file size (`157,768`) |
| `0x08–0x0b` | BE32 | Compressed zlib payload length (`157,737`) |
| `0x0c–0x0f` | BE32 | Plaintext Lua bundle length (`736,319`) |
| `0x10–0x13` | LE32 | Zero (`0`) |
| `0x14–0x17` | LE32 | Plaintext length repeated (`736,319`) |
| `0x18+` | Bytes | AES-128-ECB ciphertext (`157,744` bytes; 7 trailing pad bytes) |

**16-byte AES-128-ECB key derivation (depends only on format magic and file size):**
1. Bytes `0..7`: the eight decimal digits of `0x20180412` written as individual numeric bytes (`02 00 01 08 00 04 01 02`).
2. Bytes `8..11`: four zero bytes (`00 00 00 00`).
3. Bytes `12..15`: verbatim header bytes `0x14..0x17` (the LE32 plaintext length).

The loader sets the 128-bit AES key (`0x27638`), decrypts (`0x1519c`), trims padding to the compressed length, inflates via zlib (`0x151e4`, yielding SHA-256 `df6505f84bf29c6c8dfe7f644b0e82c493d5de3967b61da390e2fd207f7d58cc`), passes the text bundle to Lua (`0x155b8`), and frees the contiguous buffer (`0x1560c`). The exact same derivation unpacks both published reference builds (Zhejiang and Shanghai) byte-for-byte; see [tools/unpack_m01.py](../../tools/unpack_m01.py).

## Runtime Heap Residency

Sampling `m01-b01-inner`'s live `[heap]` (`00174000–0086b000`, 7,303,168 bytes) offline confirmed no contiguous copy of the full 736 KB plaintext survived `free()`, yet **77 of 95 nonempty preload Lua module bodies** plus `__main__` remained intact byte-for-byte inside Lua VM allocations:

- `__main__` bootstrap at `heap +0x842d0`
- `rawpkt` at `heap +0x56ea0`
- `appsig_bin` at `heap +0xa7928`
- `quic` at `heap +0xb55b8`
- `appinfo` at `heap +0x4ab9a8`

*(Heap residency confirms loading into the Lua state; it does not prove an actor fired or transmitted data.)*

## Diff Against Public Baselines (`lazyalex616/m01-b01-inner`)

Comparing the 96 unpacked preload modules (95 nonempty + empty `nselib`) against the two builds in `lazyalex616/m01-b01-inner` (commit `6d3d712`) proves F610GV9 ships a **third intermediate variant**:

| Reference → F610GV9 | Added | Removed | Modified | Identical | Bootstrap |
|---|---:|---:|---:|---:|---|
| Zhejiang (90 modules) | 6 | 0 | 26 | 64 | Identical |
| Shanghai (119 modules) | 1 | 24 | 69 | 26 | Modified |

### The 6 Modules Added Over Zhejiang (All Registered in `config_service`)

| Module | Default State | Observed Behavior (Line References in Unpacked Module) |
|---|---|---|
| `httpdns` | Enabled; direct upload `false` | Lines `16–22, 308–329, 473–478`: inspects TCP/80 traffic to `203.107.1.0/24`, resolves queried hosts against `appsig_bin`, and publishes internal DNS events. |
| `mdns_pcap` | Enabled; cache `10` | Lines `9–11, 117–170`: adds UDP `5353` capture, selects responses by source port, binds PTR names to client MACs, and feeds OS fingerprinting. |
| `quic` | Period `0` (filter deferred) | Lines `13–23, 317–361, 515–599, 647–651`: parses QUIC Initial packets for ClientHello SNI and flow metadata; period `0` skips attaching the UDP `443` BPF filter at startup. |
| `pcap_udp` | Disabled | Lines `8–14, 26–74`: second Base64 `rawpkt` producer for selected LAN and multicast packets. |
| `locdata` | Disabled (empty dir) | Lines `8–47`: optional local per-type JSON file logger. |
| `d2tree` | Helper library | `calc_trees` (line `197`) invoked by `topo` (line `419`) to infer LAN topology trees from directed graphs. |

Relative to Shanghai (119 modules), only `appinfo` is unique to F610GV9; 24 modules present in Shanghai are absent here (`aho_corasick`, `appcidr`, `appqos`, `arping`, `coll_domain`, `connfirst`, `crawler`, `domcent`, `immddata`, `mdppp`, `mhttps`, `msgenl`, `murl`, `onvif`, `qblstats`, `qcalc`, `qcollect`, `qrcstats`, `qsvr`, `sampling`, `stats`, `termact`, `xapp`, `xid`), and neither `init.bin` nor the heap contained the literal `capvip`.

## Reporting Switches vs. What Data Gets Assembled

Inspecting only `appinfo.enable` understates local collection and alternative reporting paths:

- **`appinfo` default off, subscriptions still on:** `appinfo` (line `21`) comments that direct upload was defaulted off following a `2023-02-10` email (unlike Zhejiang where it defaults on), and lines `238, 271` guard both senders (target `xapp.189cube.com:7872:7871`). Yet lines `409–418` still subscribe to DNS, 5-tuple, HTTP, HTTPS, and app records internally, and unsent signature entries gain `appid` and `ruleid` fields (`147, 230`).
- **Kernel readers stay scheduled at period `0`:** `https` (`39–44, 61–74`) publishes TLS SNI internally and polls kernel records every 5 s even when its direct reporting period is `0`; `http` (`126–133`) likewise enables the HTTP filter and schedules 5 s kernel reads at period `0`.
- **Envelope metadata fields:** `svrcomm.dpi` (`382, 407–410, 425–426`) packs combinations of device serial, OUI, software version, local IP, MAC, PPPoE account, and LOID (queried via platform helper `arch:104–110`) into outbound envelopes when available. Framing retains binary magic `0x20141028` (`svrcomm.pack:58`) and protobuf magic `0x20210419` / version `0x03000001` (`svrcomm.packpb:7, 19`). *(A downstream router's PPPoE credentials are not automatically visible to the ONT's platform API; no live transmission occurred on the offline bench.)*
- **Independent reporting routes:** `sigcollect` (`term.189cube.com:7870`, adding `FTTRsub` and excluding `ad-imp.hismarttv.com`), `domain_dip` (via `b01.189cube.com:7870` post-init), `sec_data` (off by default, `xapp.189cube.com:7870`), `sec_camera` (off by default, `mk-collect.189smarthome.com:7890`), and policy actors via `u01v3` D-Bus (`message.189cube.com:9890`) all operate independently of `appinfo.enable`.
