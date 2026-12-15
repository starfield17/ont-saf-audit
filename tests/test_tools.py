"""Synthetic-vector unit tests for ont-saf-audit offline tools.

Zero dependency on proprietary vendor binaries, firmware dumps, or network access.
"""

from __future__ import annotations

import struct
import unittest
import zlib

from tools.unpack_m01 import (
    INIT_MAGIC,
    derive_init_key,
    derive_sig_key,
    extract_sig_key_prefix,
    match_domain_suffix,
    parse_header,
    split_lua_bundle,
    unpack_container,
)


def _xor_block_cipher(key: bytes, data: bytes) -> bytes:
    """Deterministic invertible 16-byte block cipher for stdlib-only round-trip tests."""
    assert len(key) == 16 and len(data) % 16 == 0
    return bytes(b ^ key[i % 16] for i, b in enumerate(data))


def _build_synthetic_init(plaintext: bytes) -> bytes:
    compressed = zlib.compress(plaintext)
    pad_len = (16 - (len(compressed) % 16)) % 16
    padded = compressed + (b"\x00" * pad_len)
    total = 24 + len(padded)
    header = struct.pack(">4I", INIT_MAGIC, total, len(compressed), len(plaintext))
    header += struct.pack("<2I", 0, len(plaintext))
    key = bytes(int(ch) for ch in header[:4].hex()) + header[16:24]
    return header + _xor_block_cipher(key, padded)


def _build_synthetic_sig(plaintext: bytes, key_prefix: bytes) -> bytes:
    compressed = zlib.compress(plaintext)
    pad_len = (16 - (len(compressed) % 16)) % 16
    padded = compressed + (b"\x00" * pad_len)
    total = 20 + len(padded)
    header = struct.pack(">4I", 0x20221220, total, len(compressed), len(plaintext))
    header += bytes([23, 2, 6, 15])
    key = key_prefix + header[12:16]
    return header + _xor_block_cipher(key, padded)


class TestUnpackM01(unittest.TestCase):
    def test_init_key_derivation_matches_spec(self) -> None:
        plaintext = b"synthetic" * 10
        container = _build_synthetic_init(plaintext)
        key = derive_init_key(container)
        expected = bytes([2, 0, 1, 8, 0, 4, 1, 2, 0, 0, 0, 0]) + struct.pack(
            "<I", len(plaintext)
        )
        self.assertEqual(key, expected)

    def test_init_round_trip_and_lua_bundle_split(self) -> None:
        bundle = (
            b'package.preload[ "alpha" ] = assert( (loadstring or load)(\n'
            b'"local x = \\"hi\\"\\nreturn x"\n'
            b", '@'..'alpha' ) )\n"
            b'package.preload[ "beta.sub" ] = assert( (loadstring or load)(\n'
            b'"return \\x41\\66"\n'
            b", '@'..'beta.sub' ) )\n"
            b'assert( (loadstring or load)(\n'
            b'"return true"\n'
            b", '@'..'main' ) )\n"
        )
        # Note: END marker in m01 uses double quotes around filename.
        bundle = bundle.replace(b"'alpha'", b'"alpha"').replace(
            b"'beta.sub'", b'"beta.sub"'
        ).replace(b"'main'", b'"main"')

        container = _build_synthetic_init(bundle)
        meta, recovered = unpack_container(container, decrypt_fn=_xor_block_cipher)
        self.assertEqual(meta["magic"], "0x20180412")
        self.assertEqual(recovered, bundle)

        mods = split_lua_bundle(recovered)
        self.assertEqual(sorted(mods.keys()), ["__main__", "alpha", "beta.sub"])
        self.assertEqual(mods["alpha"], b'local x = "hi"\nreturn x')
        self.assertEqual(mods["beta.sub"], b"return AB")
        self.assertEqual(mods["__main__"], b"return true")

    def test_sig_loader_extraction_and_round_trip(self) -> None:
        prefix = bytes(range(0x10, 0x1C))
        escaped = "".join(f"\\x{b:02x}" for b in prefix).encode("ascii")
        synthetic_loader = b"local magic = 0x20221220\nlocal key = '" + escaped + b"'\n"

        extracted = extract_sig_key_prefix(synthetic_loader, 0x20221220)
        self.assertEqual(extracted, prefix)

        payload = b'{"domain":{"simple":{"example.test":1}}}'
        container = _build_synthetic_sig(payload, prefix)
        key = derive_sig_key(container, prefix)
        self.assertEqual(key, prefix + struct.pack(">I", len(payload)))

        meta, recovered = unpack_container(
            container, loader_bytes=synthetic_loader, decrypt_fn=_xor_block_cipher
        )
        self.assertEqual(meta["magic"], "0x20221220")
        self.assertEqual(meta["version_bytes"], [[23, 2, 6, 15]])
        self.assertEqual(recovered, payload)

    def test_header_rejects_bad_magic_or_length(self) -> None:
        with self.assertRaises(ValueError):
            parse_header(b"short")
        bad = struct.pack(">4I", 0xDEADBEEF, 32, 8, 8) + (b"\x00" * 16)
        with self.assertRaises(ValueError):
            parse_header(bad)

    def test_longest_suffix_domain_precedence(self) -> None:
        rules = {
            "example.com": "parent_app",
            "pay.example.com": "payment_app",
            "work.example.com": "work_app",
        }
        self.assertEqual(match_domain_suffix("pay.example.com", rules), "payment_app")
        self.assertEqual(
            match_domain_suffix("API.PAY.EXAMPLE.COM.", rules), "payment_app"
        )
        self.assertEqual(match_domain_suffix("chat.example.com", rules), "parent_app")
        self.assertIsNone(match_domain_suffix("unrelated.test", rules))


if __name__ == "__main__":
    unittest.main()
