# Project Scope & Publication Boundary / 项目范围与公开边界

## Soul

- **Is:** An independent, bilingual (English & Simplified Chinese), sanitized defensive security and privacy audit of the SAF plugin architecture and `m01-b01` DPI stack on a retired ZTE ZXHN F610GV9 GPON ONT (`V4.0.0P1T2`), accompanied by minimal verifiable proofs and standalone offline analysis scripts.
- **Is not:** An ISP device unlocking guide, superadmin credential recovery toolkit, exploit framework, or mirror of proprietary vendor firmware, binaries, decompiled/extracted Lua bundles, or full signature databases.

## Publication Decisions

- **D1 (Public vs. Private Split):** Public documents present verified conclusions, minimal reproducible evidence (selected offsets, counts, structural schemas, and representative examples), and clean offline parsing code. Raw firmware/plugin binaries, memory dumps, full extracted Lua trees, full decoded `rules.json`, device-access walkthroughs, and local bench scripts remain strictly outside this repository.
- **D2 (Bilingual Parity):** Every technical report under `docs/en/` has a matching Simplified Chinese counterpart under `docs/zh-CN/`, navigable from `README.md` and `README.zh-CN.md`.
- **D3 (Evidence Discipline):** Reports separate live offline observations from static disassembly findings and explicitly label unproven runtime paths (such as WAN-provisioned forwarding dispatch or remote cloud triggering).
- **N1 ← D1 (Zero Device/Host PII & Zero Proprietary Dumps):** No device MAC, GPON SN, LOID/DevID, EN code, network access license ID, label passwords, host NIC MAC/name, exact cloud-upgrade timestamps, device photos, or local filesystem paths. Enforced mechanically via `python3 tools/check_publication.py` and verified by human review before pushing.
- **N2 ← D1 (Standalone Public Set):** No links or runtime dependencies pointing to private repositories, local `/tmp` folders, or git-ignored artifacts. Every local Markdown link must resolve inside `PUBLIC_FILES`.
- **N3 ← D3 (Conservative Claims):** Static presence of a handler or template is never upgraded into a claim of active runtime execution or third-party exploitation.

## Verification Criteria

From a clean clone of this repository:
1. `python3 tools/check_publication.py` passes with zero errors (strict `PUBLIC_FILES` allowlist, balanced Markdown fences, valid local links, and privacy/redaction regex checks).
2. `python3 -m unittest discover -s tests -v` passes offline using synthetic fixtures only.
3. Git history contains only public files from initial commit onward.
