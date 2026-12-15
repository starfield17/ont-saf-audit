# 05 — `m01_sig.bin` Signature Database Intelligence

[English](05-sigdb-intelligence.md) · [简体中文](../zh-CN/05-sigdb-intelligence.md) · [README](../../README.md)

## Format, Crypto & Schema Evolution

`m01_sig.bin` (34,564 bytes; also verified intact inside live `[heap]` at `+0x44d920`) sits between the Zhejiang `0x20211115` binary payload format and the Shanghai `0x20251210` protocol/port-aware format:

| Field / Offset | Encoding | Observed Value / Meaning |
|---|---|---|
| `0x00–0x0f` | Four BE32 values | Magic `0x20221220`, total `34,564`, compressed `34,534`, plaintext `242,802` |
| `0x10–0x13` | Four bytes | `17 02 06 0f` → `23.2.6.15` (`YY.MM.DD.HH`) |
| `0x14+` | Ciphertext | 34,544 bytes AES-128-ECB + zlib JSON (10 trailing pad bytes; decoded SHA-256 `f86b090aba2738517cb1b9372601bd4697b6b8706cf8f81571b6eae833beea27`) |

- **Key derivation:** 12-byte format prefix defined in `appsig_bin` (`19–20, 128–149`) concatenated with BE32 plaintext length (`data[12:16]`); see [tools/unpack_m01.py](../../tools/unpack_m01.py).
- **Schema details:** Payload keys use `<4hex_offset>_<hex_bytes>` (`appsig_bin:98–110, 409–413`) without an explicit TCP/UDP protocol flag. Unlike Zhejiang's incremental update path (which mistakenly passes literal `"value"` as port key and coerces it to `0`), F610GV9 passes the actual port key (`403–407`).
- **Dynamic override:** `appsig_bin` (`177–193, 449–453`) checks a writable runtime directory before falling back to the bundled DB, meaning cloud updates can replace this rule set at any time.

To avoid redistributing proprietary vendor rule dumps, this report publishes **aggregate breakdowns and minimal representative proofs** rather than dumping all 417 App IDs, 1,301 domains, or 106 IPv4 rules.

## Rule-Class & Category Breakdown (1,446 Rules / 417 App IDs)

### By Rule Type

| Rule Group | Count | Share | Matching Mechanics |
|---|---:|---:|---|
| `domain.simple` | 1,301 | 90.0% | Lowercased longest-suffix lookup shared across DNS, HTTP `Host`, and TLS SNI (`appinfo:167–185`, `appsig_bin:219–245`). 410 of 417 App IDs have domain rules (Douyin leads with 25, Suning 23). |
| `diport.simple` | 106 | 7.3% | Exact IPv4 string match (all 106 keys omit port in this build; spans 17 App IDs across 72 `/24` subnets, 55 with a single IP). |
| `payload.base` | 31 | 2.1% | All offsets `0`: 10 HTTP method prefixes, 12 SSL/TLS record headers (`0x15`/`0x16`/`0x17` × `03 00`..`03 03`), and 9 app-specific prefixes. |
| `port.base` | 8 | 0.6% | Rule `1` DNS `53`, `24` SSL `443`, `25` SSH `22`, `26` Telnet `23`, `27` FTP `21`, `28` NTP `123`, `29–30` HTTP `80`/`8080`. |

*(Live heap contained 1,300 of 1,301 domain strings and all 106 IP strings as resident substrings—consistent with loading the DB into memory, not browsing history.)*

### By Analyst-Assigned Primary Category (417 App IDs)

| Category | App IDs | Domains | IPv4 | Payload | Ports | Total Rules |
|---|---:|---:|---:|---:|---:|---:|
| Shopping, food & retail | 92 | 249 | 10 | 0 | 0 | 259 |
| Games | 60 | 186 | 29 | 4 | 0 | 219 |
| Streaming, live & short video | 29 | 187 | 12 | 0 | 0 | 199 |
| IM & social | 35 | 124 | 10 | 4 | 0 | 138 |
| Utilities, search & security | 32 | 103 | 0 | 0 | 0 | 103 |
| News, reading & media | 24 | 99 | 0 | 0 | 0 | 99 |
| Education | 23 | 72 | 2 | 0 | 0 | 74 |
| Travel & maps | 32 | 73 | 0 | 0 | 0 | 73 |
| Finance & payments | 13 | 35 | 32 | 1 | 0 | 68 |
| Music & audio | 9 | 40 | 11 | 0 | 0 | 51 |
| Mail, productivity & work | 16 | 38 | 0 | 0 | 0 | 38 |
| Local, auto, logistics & property | 13 | 32 | 0 | 0 | 0 | 32 |
| Protocol labels (base) | 7 | 0 | 0 | 22 | 8 | 30 |
| Public services, health & fitness | 8 | 15 | 0 | 0 | 0 | 15 |
| Cloud drives | 3 | 15 | 0 | 0 | 0 | 15 |
| Telecom | 8 | 14 | 0 | 0 | 0 | 14 |
| Infrastructure & ads | 10 | 14 | 0 | 0 | 0 | 14 |
| Smart home & IoT | 3 | 5 | 0 | 0 | 0 | 5 |
| **Total** | **417** | **1,301** | **106** | **31** | **8** | **1,446** |

## Minimal Representative Proofs

### 1. Longest-Suffix Precedence (83 Cross-ID Child/Parent Pairs)

`appsig_bin` (`219–243`) lowercases an observed hostname, tests the full string, and strips leading dot-delimited labels until the first hit:

- `pay.weixin.qq.com` (rule `30995` → App `33927` WeChat Pay) and `work.weixin.qq.com` (App `40660` WeCom) match before falling back to `weixin.qq.com` (rule `30008` → App `9222` WeChat).
- `aweme.snssdk.com` (rule `33676` → App `40931` Douyin) overrides parent `snssdk.com` (App `15369`).

*(A domain match identifies host contact only; it does not expose payment amounts, completion status, or account content.)*

### 2. All 9 App-Specific Payload Prefixes (Offset `0`)

Alongside the 10 generic HTTP verbs (`GET `..`TRACE `) and 12 SSL/TLS record headers (`15/16/17 03 00..03`), exactly 9 payload rules target specific applications:

| Rule | App ID & Label | Prefix Pattern (Offset `0`) | Type |
|---:|---|---|---|
| `44531` | `9222` WeChat | `POST /mmtls` | Plaintext HTTP path |
| `42839` | `33927` WeChat Pay | `POST /cgi-bin/mmpay-bin` | Plaintext HTTP path (requires unencrypted HTTP) |
| `42287` | `9222` WeChat | `16 f1 04 00 a1 00 00 00 9d 01 04 f1 01 00` | Binary protocol header |
| `42841` | `9228` QQ | `00 00 00 15 01 33 52 39 00 00 00 00 04 4d 53 46` | Binary header (`MSF`) |
| `44538` | `9228` QQ | `00 00 00 16 01 33 52 39 00 00 00 00 05 47 57 76 34 05 00 00 00 00` | Binary header (`GWv4`) |
| `42295` | `41206` Peacekeeper Elite | `33 66 00 0a 00 0a 10 01 00 00 00 00 01 00 00 00` | Binary game header |
| `42845` | `40041` Dungeon & Fighter | `0a 05 64 1a 00 00 00 00 00 20 0b 01 00 00 17 71` | Binary game header |
| `44387` | `73238` Arena Breakout | `75 75 00 45 00 14 00 00 00 de 00 00 00 00 00 00` | Binary game header |
| `44389` | `73239` Rise of Kingdoms | `33 66 00 0b 00 0b 10 01 00 00 00 00 01 00 00 00` | Binary game header |

### 3. IP Concentration, Smart Home, International & Tunneling Scope

- **Finance & CDN IP concentration:** Alipay accounts for **32 of 106** IPv4 rules (19 inside `203.209.0.0/16`, plus `110.75.*`/`110.76.*`). Other top IP sets are Bilibili (`12`), Honor of Kings (`11`), and NetEase Cloud Music (`9`). Notably, **4 Bilibili IP keys fall inside `203.107.1.0/24`**, overlapping the independent `httpdns` capture range—a concrete example of IP-only attribution ambiguity.
- **Smart home & cloud drives:** The 3 smart-home App IDs cover `smartcamera.api.io.mi.com`, `miwifi.com`, and Lebo Cast (`hpplay.cn`, `hpplay.com.cn`, `lebo.cn`); the 3 cloud-drive IDs cover Baidu Netdisk, Tencent Weiyun, and Sina Weipan (15 domains).
- **International coverage:** Includes Google Search (`7237`), Google Maps (`27667`), Snapchat (`70655`), Amazon Retail (`25618`), Amazon Elastic Beanstalk (`70059`), and Amazon Pay (`70357`).
- **No dedicated VPN / proxy / circumvention app signatures:** Case-insensitive search across all labels and domains for `vpn`, `proxy`, `shadowsocks`, `wireguard`, `tunnel`, and Chinese equivalents (`代理`, `加速器`, `翻墙`, `科学上网`) returned only `shihuoproxy.hupucdn.com` (a retail CDN domain). SSH appears solely as generic port `22`.
