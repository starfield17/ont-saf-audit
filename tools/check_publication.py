#!/usr/bin/env python3
"""Publication boundary, local link integrity, and privacy/redaction gate."""

from __future__ import annotations

from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]

# Strict allowlist: no raw vendor dumps, binaries, private scripts, or photos may enter.
PUBLIC_FILES = {
    ".github/workflows/publication.yml",
    ".gitignore",
    "LICENSE",
    "README.md",
    "README.zh-CN.md",
    "SPEC.md",
    "docs/en/01-system-and-saf-overview.md",
    "docs/en/02-m01-crypto-and-lua-diff.md",
    "docs/en/03-bridge-mode-and-kernel-dpi.md",
    "docs/en/04-cloud-endpoints-and-c2-trust.md",
    "docs/en/05-sigdb-intelligence.md",
    "docs/en/06-lan-privacy-and-saf-plugins.md",
    "docs/en/07-isolated-bench-and-sources.md",
    "docs/zh-CN/01-system-and-saf-overview.md",
    "docs/zh-CN/02-m01-crypto-and-lua-diff.md",
    "docs/zh-CN/03-bridge-mode-and-kernel-dpi.md",
    "docs/zh-CN/04-cloud-endpoints-and-c2-trust.md",
    "docs/zh-CN/05-sigdb-intelligence.md",
    "docs/zh-CN/06-lan-privacy-and-saf-plugins.md",
    "docs/zh-CN/07-isolated-bench-and-sources.md",
    "tests/test_tools.py",
    "tools/check_publication.py",
    "tools/unpack_m01.py",
}

# Heuristic privacy, redaction, and boundary signals (human review still required).
PRIVACY_SIGNALS = {
    "local home or user path": r"/(?:home|Users)/[\w.-]+/|[A-Z]:\\Users\\",
    "local tmp workspace reference": r"/tmp/ontwork|/tmp/ont-(?:23|80|8080)\.sock",
    "MAC address literal": r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b",
    "GPON SN / ZTE device ID": r"\bZTEGD[0-9A-Za-z]{6,}\b|\b[0-9A-Fa-f]{6}-[0-9A-Fa-f]{12,}\b",
    "equipment EN / network access ID": r"\bLQJWP[0-9A-Za-z]+\b|\bXCCT[0-9A-Za-z]+\b|\b19-6467-\d+\b",
    "hardcoded host NIC name": r"\benp\d+s\d+f\d+u[\w]+\b",
    "GitHub token literal": r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
    "China mobile number": r"(?<![\w])1[3-9]\d{9}(?![\w])",
    "exact cloud upgrade timestamp": r"\|\|CloudPlat\|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}",
    "unlock / factory-mode credential material": r"\b(?:telecomadmin|nE7jA%5m|webFac_unlock|FactoryMode\.gch|CheckLoginAuth\.gch|SendInfo\.gch|ont_telnet)\b",
    "private repo or artifact dependency": r"\bf610gv9-ont-research\b|\bHANDOFF\.md\b|\bartifacts/(?:m01|plugins|live|r2|deps)\b|\banima-run\.sh\b",
    "embedded vendor sigdb key literal": r"(?:\\x[0-9A-Fa-f]{2}){12}",
}

SKIP_PRIVACY_RULES_FOR_FILE = {
    "tools/check_publication.py": set(PRIVACY_SIGNALS.keys()),
    "tools/unpack_m01.py": {"embedded vendor sigdb key literal"},
    "tests/test_tools.py": {"embedded vendor sigdb key literal"},
}


def check_repo(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    actual = {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if ".git" not in p.relative_to(root).parts
        and "__pycache__" not in p.relative_to(root).parts
        and (p.is_file() or p.is_symlink())
    }

    for extra in sorted(actual - PUBLIC_FILES):
        errors.append(f"{extra}: file outside PUBLIC_FILES allowlist")
    for missing in sorted(PUBLIC_FILES - actual):
        errors.append(f"{missing}: required public file missing")

    for name in sorted(actual & PUBLIC_FILES):
        path = root / name
        if path.is_symlink():
            errors.append(f"{name}: symlinks are not allowed in public repository")
            continue

        raw = path.read_bytes()
        if b"\x00" in raw:
            errors.append(f"{name}: binary file detected in text-only public repository")
            continue

        content = raw.decode("utf-8")
        skip_rules = SKIP_PRIVACY_RULES_FOR_FILE.get(name, set())
        for rule, pattern in PRIVACY_SIGNALS.items():
            if rule in skip_rules:
                continue
            for match in re.finditer(pattern, content):
                line = content.count("\n", 0, match.start()) + 1
                errors.append(f"{name}:{line}: {rule}")

        if not name.endswith(".md"):
            continue

        if len(re.findall(r"(?m)^```", content)) % 2 != 0:
            errors.append(f"{name}: unbalanced fenced code blocks")

        definitions = dict(re.findall(r"(?m)^\[([^]\n]+)\]:\s*(\S+)", content))
        for ref in re.findall(r"\]\[([^]\n]+)\]", content):
            if ref not in definitions:
                errors.append(f"{name}: undefined link reference [{ref}]")

        targets = re.findall(r"\[[^]\n]+\]\(([^)\n]+)\)", content)
        for target in targets + list(definitions.values()):
            parsed = urlsplit(target.strip("<>"))
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            resolved = (path.parent / unquote(parsed.path)).resolve()
            if not resolved.is_relative_to(root.resolve()):
                errors.append(f"{name}: link escapes repository root ({parsed.path})")
            else:
                rel = resolved.relative_to(root.resolve()).as_posix()
                if rel not in PUBLIC_FILES or not resolved.is_file():
                    errors.append(f"{name}: broken local link ({parsed.path})")

    return errors


def main() -> int:
    errors = check_repo(ROOT)
    if errors:
        raise SystemExit("\n".join(errors))
    print(
        f"Publication check passed: {len(PUBLIC_FILES)} public files; "
        "local links, Markdown fences, and redaction checks OK."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
