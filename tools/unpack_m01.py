#!/usr/bin/env python3
"""Standalone offline container parser for user-supplied m01-b01 init.bin and m01_sig.bin.

This tool operates strictly offline on files supplied by the caller.
It never executes extracted Lua code or contacts any device or network.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Callable
import zlib

INIT_MAGIC = 0x20180412
SIG_HEADER_SIZES = {
    0x20211115: 20,
    0x20221220: 20,
    0x20251210: 24,
}
MAX_PLAINTEXT_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class ContainerHeader:
    magic: int
    total_size: int
    compressed_size: int
    plaintext_size: int
    header_size: int
    version_bytes: tuple[tuple[int, int, int, int], ...] = ()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_header(data: bytes) -> ContainerHeader:
    if len(data) < 24:
        raise ValueError("Container too short (need at least 24 bytes)")
    magic, total_size, compressed_size, plaintext_size = struct.unpack_from(">4I", data)
    if total_size != len(data):
        raise ValueError(f"Length mismatch: header={total_size}, actual={len(data)}")
    if not 0 < plaintext_size <= MAX_PLAINTEXT_BYTES:
        raise ValueError(f"Out-of-range plaintext length: {plaintext_size}")

    if magic == INIT_MAGIC:
        header_size = 24
        if data[16:24] != struct.pack("<II", 0, plaintext_size):
            raise ValueError("Inconsistent LE32 plaintext length copy in init.bin header")
        versions: tuple[tuple[int, int, int, int], ...] = ()
    elif magic in SIG_HEADER_SIZES:
        header_size = SIG_HEADER_SIZES[magic]
        versions = tuple(
            tuple(data[offset : offset + 4])  # type: ignore[misc]
            for offset in range(16, header_size, 4)
        )
    else:
        raise ValueError(f"Unsupported container magic: {magic:#010x}")

    ciphertext_len = total_size - header_size
    if ciphertext_len % 16 != 0:
        raise ValueError(f"Ciphertext length ({ciphertext_len}) is not a multiple of 16")
    if not 0 < compressed_size <= ciphertext_len <= compressed_size + 16:
        raise ValueError("Invalid compressed length relative to ciphertext padding")

    return ContainerHeader(
        magic=magic,
        total_size=total_size,
        compressed_size=compressed_size,
        plaintext_size=plaintext_size,
        header_size=header_size,
        version_bytes=versions,
    )


def derive_init_key(data: bytes) -> bytes:
    """Derive the 16-byte AES-128-ECB key for init.bin (magic 0x20180412)."""
    header = parse_header(data)
    if header.magic != INIT_MAGIC:
        raise ValueError("Not an init.bin container")
    magic_digits = bytes(int(ch) for ch in data[:4].hex())
    return magic_digits + data[16:24]


def extract_sig_key_prefix(loader_bytes: bytes, expected_magic: int) -> bytes:
    """Read the 12-byte key prefix from a user-supplied appsig_bin.lua file."""
    prefix_match = re.search(rb"\bkey\s*=\s*'((?:\\x[0-9A-Fa-f]{2}){12})'", loader_bytes)
    magic_match = re.search(rb"\bmagic\s*=\s*(0x[0-9A-Fa-f]+)", loader_bytes)
    if not prefix_match or not magic_match:
        raise ValueError("Could not locate key prefix and magic in loader file")
    if int(magic_match.group(1), 16) != expected_magic:
        raise ValueError("Loader magic does not match signature DB magic")
    hex_str = prefix_match.group(1).replace(b"\\x", b"").decode("ascii")
    return bytes.fromhex(hex_str)


def derive_sig_key(data: bytes, key_prefix: bytes) -> bytes:
    """Derive the 16-byte AES-128-ECB key for m01_sig.bin."""
    header = parse_header(data)
    if header.magic not in SIG_HEADER_SIZES:
        raise ValueError("Not a signature DB container")
    if len(key_prefix) != 12:
        raise ValueError("Signature key prefix must be exactly 12 bytes")
    return key_prefix + data[12:16]


def aes_ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-128-ECB using pycryptodome or cryptography."""
    try:
        from Crypto.Cipher import AES  # type: ignore[import-not-found]

        return AES.new(key, AES.MODE_ECB).decrypt(ciphertext)
    except ImportError:
        pass

    try:
        from cryptography.hazmat.primitives.ciphers import (  # type: ignore[import-not-found]
            Cipher,
            algorithms,
            modes,
        )

        decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    except ImportError as exc:
        raise RuntimeError(
            "AES-128-ECB requires either 'pycryptodome' or 'cryptography' installed."
        ) from exc


def unpack_container(
    data: bytes,
    *,
    key_prefix: bytes | None = None,
    loader_bytes: bytes | None = None,
    decrypt_fn: Callable[[bytes, bytes], bytes] = aes_ecb_decrypt,
) -> tuple[dict[str, object], bytes]:
    """Validate, decrypt, and inflate an init.bin or m01_sig.bin container."""
    header = parse_header(data)
    if header.magic == INIT_MAGIC:
        key = derive_init_key(data)
    else:
        if key_prefix is None:
            if loader_bytes is None:
                raise ValueError("Provide --loader (appsig_bin.lua) or --key-prefix-hex")
            key_prefix = extract_sig_key_prefix(loader_bytes, header.magic)
        key = derive_sig_key(data, key_prefix)

    decrypted = decrypt_fn(key, data[header.header_size :])
    inflater = zlib.decompressobj()
    plaintext = inflater.decompress(
        decrypted[: header.compressed_size], header.plaintext_size + 1
    )
    if not inflater.eof or inflater.unused_data or len(plaintext) != header.plaintext_size:
        raise ValueError("Zlib stream boundary or inflated length mismatch")

    meta: dict[str, object] = {
        "magic": f"{header.magic:#010x}",
        "total_size": header.total_size,
        "header_size": header.header_size,
        "compressed_size": header.compressed_size,
        "plaintext_size": header.plaintext_size,
        "padding_bytes": len(decrypted) - header.compressed_size,
        "input_sha256": sha256_hex(data),
        "plaintext_sha256": sha256_hex(plaintext),
    }
    if header.version_bytes:
        meta["version_bytes"] = [list(v) for v in header.version_bytes]
    return meta, plaintext


_LUA_ESCAPE_RE = re.compile(rb"\\(\d{1,3}|x[0-9A-Fa-f]{2}|.)", re.S)
_LUA_SIMPLE_ESCAPES = dict(zip(b"abfnrtv\\\"'\n", b"\a\b\f\n\r\t\v\\\"'\n"))
_MOD_START_RE = re.compile(
    rb'^(?:package\.preload\[\s*"([\w.-]+)"\s*\]\s*=\s*)?'
    rb'assert\( \(loadstring or load\)\(\n"',
    re.M,
)
_MOD_END_RE = re.compile(rb'"\n, \'@\'\.\."[^"\n]+" \) \)', re.M)


def _unescape_lua(match: re.Match[bytes]) -> bytes:
    token = match.group(1)
    if token.isdigit():
        return bytes([int(token)])
    if token.startswith(b"x") and len(token) == 3:
        return bytes([int(token[1:], 16)])
    if token[0] not in _LUA_SIMPLE_ESCAPES:
        raise ValueError(f"Unsupported Lua escape sequence: {token!r}")
    return bytes([_LUA_SIMPLE_ESCAPES[token[0]]])


def split_lua_bundle(plaintext: bytes) -> dict[str, bytes]:
    """Split an unpacked init.bin Lua bundle into module_name -> raw source bytes."""
    modules: dict[str, bytes] = {}
    for match in _MOD_START_RE.finditer(plaintext):
        name = match.group(1).decode("ascii") if match.group(1) else "__main__"
        end = _MOD_END_RE.search(plaintext, match.end())
        if not end or name in modules or name.startswith(".") or ".." in name:
            raise ValueError(f"Malformed or duplicate Lua module entry: {name}")
        modules[name] = _LUA_ESCAPE_RE.sub(_unescape_lua, plaintext[match.end() : end.start()])
    expected_count = len(re.findall(rb"^package\.preload\[", plaintext, re.M)) + 1
    if "__main__" not in modules or len(modules) != expected_count:
        raise ValueError("Input does not match expected Lua preload bundle structure")
    return modules


def match_domain_suffix(host: str, domain_map: dict[str, str]) -> str | None:
    """Reproduce appsig_bin longest-suffix domain lookup (most specific label wins)."""
    candidate = host.strip().lower().rstrip(".")
    while candidate:
        if candidate in domain_map:
            return domain_map[candidate]
        dot = candidate.find(".")
        if dot == -1:
            break
        candidate = candidate[dot + 1 :]
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline metadata/unpack helper for user-supplied m01-b01 containers."
    )
    parser.add_argument("input", type=Path, help="Path to init.bin or m01_sig.bin")
    parser.add_argument(
        "--loader",
        type=Path,
        help="Path to matching appsig_bin.lua (for m01_sig.bin key prefix extraction)",
    )
    parser.add_argument(
        "--key-prefix-hex",
        help="Explicit 24-hex-char (12-byte) key prefix for m01_sig.bin",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Optional output directory to write decoded payload / split modules",
    )
    args = parser.parse_args(argv)

    raw = args.input.read_bytes()
    loader_bytes = args.loader.read_bytes() if args.loader else None
    key_prefix = bytes.fromhex(args.key_prefix_hex) if args.key_prefix_hex else None

    meta, plaintext = unpack_container(
        raw, key_prefix=key_prefix, loader_bytes=loader_bytes
    )

    if int(str(meta["magic"]), 16) == INIT_MAGIC:
        mods = split_lua_bundle(plaintext)
        meta["module_count"] = len(mods)
        if args.out:
            args.out.mkdir(parents=True, exist_ok=True)
            for mod_name, body in mods.items():
                (args.out / f"{mod_name}.lua").write_bytes(body)
    else:
        if args.out:
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / "sigdb.json").write_bytes(plaintext)

    print(json.dumps(meta, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
