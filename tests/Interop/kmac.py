"""Independent pure-Python NIST SP 800-185 KMAC128 / KMAC256 reference and vector tool.

Implements Keccak-f[1600], cSHAKE128/256, and KMAC128/256 from scratch per FIPS 202
and NIST SP 800-185 (no third-party packages; uses stdlib hashlib only for self-checks).

Self-checks:
  1. cSHAKE128/256 with empty N and S against hashlib.shake_128 / hashlib.shake_256.
  2. KMAC128/256 against all 6 official NIST SP 800-185 KMAC_samples.pdf vectors.
  3. KMAC128/256 against vendored C2SP/wycheproof valid vectors (when present).

Modes:
  python tests/Interop/kmac.py              Run self-checks, verify kmac_vectors.json
                                            against pure-Python KMAC, and verify
                                            kmac_vectors.luau matches kmac_vectors.json.
  python tests/Interop/kmac.py --generate   Generate deterministic kmac_vectors.json
                                            (200 cases) and kmac_vectors.luau.
  python tests/Interop/kmac.py --write-luau Regenerate kmac_vectors.luau from
                                            kmac_vectors.json and exit.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
VECTORS_JSON = ROOT / "tests/Interop/kmac_vectors.json"
VECTORS_LUAU = ROOT / "tests/Interop/kmac_vectors.luau"
WYCHEPROOF_DIR = ROOT / "tests/Spec/vectors/wycheproof"

_MASK64 = (1 << 64) - 1

# FIPS 202 Table 2: rotation offsets r[x][y] indexed by lane = x + 5*y
_ROTATIONS = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)

# FIPS 202 Section 3.2.5: 24 Keccak-f[1600] round constants
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)


def _rotl64(x: int, n: int) -> int:
    if n == 0:
        return x
    return ((x << n) | (x >> (64 - n))) & _MASK64


def keccak_f1600(state: bytearray) -> None:
    """In-place Keccak-f[1600] permutation on a 200-byte state."""
    a = list(struct.unpack("<25Q", state))
    for rc in _RC:
        # theta
        c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20]
        c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21]
        c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22]
        c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23]
        c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24]
        d = (
            c4 ^ _rotl64(c1, 1),
            c0 ^ _rotl64(c2, 1),
            c1 ^ _rotl64(c3, 1),
            c2 ^ _rotl64(c4, 1),
            c3 ^ _rotl64(c0, 1),
        )
        for y in range(0, 25, 5):
            a[y] ^= d[0]
            a[y + 1] ^= d[1]
            a[y + 2] ^= d[2]
            a[y + 3] ^= d[3]
            a[y + 4] ^= d[4]

        # rho and pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                nx = y
                ny = (2 * x + 3 * y) % 5
                b[nx + 5 * ny] = _rotl64(a[idx], _ROTATIONS[idx])

        # chi
        for y in range(0, 25, 5):
            b0, b1, b2, b3, b4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
            a[y] = b0 ^ ((~b1 & _MASK64) & b2)
            a[y + 1] = b1 ^ ((~b2 & _MASK64) & b3)
            a[y + 2] = b2 ^ ((~b3 & _MASK64) & b4)
            a[y + 3] = b3 ^ ((~b4 & _MASK64) & b0)
            a[y + 4] = b4 ^ ((~b0 & _MASK64) & b1)

        # iota
        a[0] ^= rc

    state[:] = struct.pack("<25Q", *a)


def keccak_sponge(rate: int, data: bytes, domain_sep: int, out_len: int) -> bytes:
    """Keccak[c] sponge with byte rate, domain-separation byte, and pad10*1."""
    assert 0 < rate < 200
    assert out_len >= 0
    state = bytearray(200)
    offset = 0
    n = len(data)
    while offset + rate <= n:
        for i in range(rate):
            state[i] ^= data[offset + i]
        keccak_f1600(state)
        offset += rate

    rem = n - offset
    for i in range(rem):
        state[i] ^= data[offset + i]
    state[rem] ^= domain_sep
    state[rate - 1] ^= 0x80
    keccak_f1600(state)

    out = bytearray()
    while len(out) < out_len:
        take = min(rate, out_len - len(out))
        out.extend(state[:take])
        if len(out) < out_len:
            keccak_f1600(state)
    return bytes(out)


# --- NIST SP 800-185 encoding primitives ---


def left_encode(x: int) -> bytes:
    assert x >= 0
    n = 1 if x == 0 else (x.bit_length() + 7) // 8
    assert n <= 255
    return bytes([n]) + x.to_bytes(n, "big")


def right_encode(x: int) -> bytes:
    assert x >= 0
    n = 1 if x == 0 else (x.bit_length() + 7) // 8
    assert n <= 255
    return x.to_bytes(n, "big") + bytes([n])


def encode_string(s: bytes) -> bytes:
    return left_encode(len(s) * 8) + s


def bytepad(x: bytes, w: int) -> bytes:
    assert w > 0
    z = left_encode(w) + x
    pad = (-len(z)) % w
    return z + b"\x00" * pad


# --- cSHAKE and KMAC (NIST SP 800-185 Sections 3 & 4) ---


def cshake128(data: bytes, out_bytes: int, func_name: bytes = b"", custom: bytes = b"") -> bytes:
    if not func_name and not custom:
        return keccak_sponge(168, data, 0x1F, out_bytes)
    prefix = bytepad(encode_string(func_name) + encode_string(custom), 168)
    return keccak_sponge(168, prefix + data, 0x04, out_bytes)


def cshake256(data: bytes, out_bytes: int, func_name: bytes = b"", custom: bytes = b"") -> bytes:
    if not func_name and not custom:
        return keccak_sponge(136, data, 0x1F, out_bytes)
    prefix = bytepad(encode_string(func_name) + encode_string(custom), 136)
    return keccak_sponge(136, prefix + data, 0x04, out_bytes)


def kmac128(key: bytes, data: bytes, out_bytes: int, custom: bytes = b"") -> bytes:
    new_x = bytepad(encode_string(key), 168) + data + right_encode(out_bytes * 8)
    return cshake128(new_x, out_bytes, b"KMAC", custom)


def kmac256(key: bytes, data: bytes, out_bytes: int, custom: bytes = b"") -> bytes:
    new_x = bytepad(encode_string(key), 136) + data + right_encode(out_bytes * 8)
    return cshake256(new_x, out_bytes, b"KMAC", custom)


def kmac(variant: int, key: bytes, data: bytes, out_bytes: int, custom: bytes = b"") -> bytes:
    if variant == 128:
        return kmac128(key, data, out_bytes, custom)
    if variant == 256:
        return kmac256(key, data, out_bytes, custom)
    raise ValueError(f"unsupported KMAC variant: {variant}")


# --- Official NIST SP 800-185 KMAC_samples.pdf values (Samples #1-#6) ---

_NIST_KEY = bytes(range(0x40, 0x60))
_NIST_DATA_4 = bytes(range(0x00, 0x04))
_NIST_DATA_200 = bytes(range(0x00, 0xC8))

NIST_KMAC_SAMPLES = (
    (
        "Sample #1",
        128,
        _NIST_KEY,
        _NIST_DATA_4,
        b"",
        32,
        "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e",
    ),
    (
        "Sample #2",
        128,
        _NIST_KEY,
        _NIST_DATA_4,
        b"My Tagged Application",
        32,
        "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5",
    ),
    (
        "Sample #3",
        128,
        _NIST_KEY,
        _NIST_DATA_200,
        b"My Tagged Application",
        32,
        "1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230",
    ),
    (
        "Sample #4",
        256,
        _NIST_KEY,
        _NIST_DATA_4,
        b"My Tagged Application",
        64,
        "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
        "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd",
    ),
    (
        "Sample #5",
        256,
        _NIST_KEY,
        _NIST_DATA_200,
        b"",
        64,
        "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691"
        "589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69",
    ),
    (
        "Sample #6",
        256,
        _NIST_KEY,
        _NIST_DATA_200,
        b"My Tagged Application",
        64,
        "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9"
        "70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965",
    ),
)


def self_check() -> tuple[int, int]:
    """Self-check pure-Python cSHAKE against hashlib SHAKE and KMAC against NIST + Wycheproof."""
    # 1. cSHAKE with empty N and S must match hashlib SHAKE128 / SHAKE256 across rate boundaries.
    msg_lens = (0, 1, 32, 135, 136, 137, 167, 168, 169, 272, 336, 400)
    out_lens = (0, 1, 32, 136, 168, 250)
    shake_checks = 0
    for mlen in msg_lens:
        msg = bytes((i * 173 + 19) % 256 for i in range(mlen))
        for olen in out_lens:
            got128 = cshake128(msg, olen)
            exp128 = hashlib.shake_128(msg).digest(olen)
            assert got128 == exp128, f"cSHAKE128 empty N/S mismatch at mlen={mlen}, olen={olen}"
            got256 = cshake256(msg, olen)
            exp256 = hashlib.shake_256(msg).digest(olen)
            assert got256 == exp256, f"cSHAKE256 empty N/S mismatch at mlen={mlen}, olen={olen}"
            shake_checks += 2

    # 2. Official NIST SP 800-185 KMAC_samples.pdf (Samples #1-#6).
    for label, variant, key, data, custom, length, expected in NIST_KMAC_SAMPLES:
        got = kmac(variant, key, data, length, custom).hex()
        assert got == expected, f"NIST {label} (KMAC{variant}) mismatch:\n  got={got}\n  exp={expected}"

    # 3. Vendored Wycheproof KMAC128 / KMAC256 valid test cases (if present).
    wp_checks = 0
    for variant, fname in (
        (128, "kmac128_no_customization_test.json"),
        (256, "kmac256_no_customization_test.json"),
    ):
        path = WYCHEPROOF_DIR / fname
        if not path.exists():
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        for group in doc["testGroups"]:
            ts = group["tagSize"] // 8
            for tc in group["tests"]:
                got = kmac(variant, bytes.fromhex(tc["key"]), bytes.fromhex(tc["msg"]), ts).hex()
                if tc["result"] == "valid":
                    assert got == tc["tag"], f"Wycheproof KMAC{variant} tcId={tc['tcId']} valid mismatch"
                elif tc["result"] == "invalid":
                    assert got != tc["tag"], f"Wycheproof KMAC{variant} tcId={tc['tcId']} invalid collided"
                wp_checks += 1

    return shake_checks, wp_checks


# --- Deterministic 200-case KMAC128 / KMAC256 test vector generator ---


def _det_bytes(seed: int, length: int) -> bytes:
    """Deterministic byte pattern without RNG state dependencies."""
    if length == 0:
        return b""
    # Linear congruential mixing per byte with full 0..255 coverage.
    return bytes(((seed * 131 + i * 73 + (i * i) * 17 + 29) & 0xFF) for i in range(length))


def build_cases() -> list[dict]:
    """Build 200 deterministic KMAC128/KMAC256 cases (100 per variant)."""
    # 25 key lengths covering 0..200 including left_encode (31/32) & bytepad (131/163) & rate (136/168) boundaries.
    key_lens = (
        0, 1, 2, 15, 16, 31, 32, 33, 48, 64,
        127, 128, 130, 131, 132, 135, 136, 137, 162, 163,
        164, 167, 168, 169, 200,
    )
    # 30 message lengths across 136/168 rate boundaries (1x, 2x, 3x) accounting for 2- and 3-byte right_encode(L).
    msg_lens = (
        0, 1, 2, 4, 16, 31, 32, 64, 131, 132,
        133, 134, 135, 136, 137, 163, 164, 165, 166, 167,
        168, 169, 268, 269, 270, 272, 332, 333, 336, 400,
    )
    # 25 customization lengths covering 0..300 including bytepad(N||S, w) boundaries (125 for w=136, 157 for w=168).
    custom_lens = (
        0, 1, 2, 15, 16, 21, 31, 32, 33, 64,
        124, 125, 126, 127, 135, 136, 137, 156, 157, 158,
        167, 168, 200, 256, 300,
    )
    # 20 output lengths covering 1..200 including right_encode (31/32) & squeeze block (136/168) boundaries.
    out_lens = (
        1, 2, 3, 15, 16, 20, 31, 32, 33, 48,
        64, 96, 128, 135, 136, 137, 167, 168, 169, 200,
    )

    cases: list[dict] = []
    cid = 0

    for variant in (128, 256):
        default_out = 32 if variant == 128 else 64

        # 1. Key length sweep (25 cases)
        for idx, klen in enumerate(key_lens):
            cid += 1
            key = _det_bytes(cid * 3 + 1, klen)
            msg = _det_bytes(cid * 3 + 2, 17 if idx % 2 == 0 else 0)
            custom = b"" if idx % 3 == 0 else _det_bytes(cid * 3 + 3, (idx * 7) % 29)
            tag = kmac(variant, key, msg, default_out, custom)
            cases.append({
                "id": cid,
                "variant": variant,
                "key": key.hex(),
                "msg": msg.hex(),
                "customization": custom.hex(),
                "length": default_out,
                "tag": tag.hex(),
            })

        # 2. Message length sweep across rate boundaries (30 cases)
        for idx, mlen in enumerate(msg_lens):
            cid += 1
            key = _det_bytes(cid * 5 + 1, 32 if idx % 3 != 0 else 16)
            msg = _det_bytes(cid * 5 + 2, mlen)
            custom = b"" if idx % 2 == 0 else b"rate-boundary-check"
            # Alternate 16-byte (2-byte right_encode) and 32/64-byte (3-byte right_encode) outputs
            olen = 16 if idx % 4 == 1 else default_out
            tag = kmac(variant, key, msg, olen, custom)
            cases.append({
                "id": cid,
                "variant": variant,
                "key": key.hex(),
                "msg": msg.hex(),
                "customization": custom.hex(),
                "length": olen,
                "tag": tag.hex(),
            })

        # 3. Customization length sweep (25 cases)
        for idx, slen in enumerate(custom_lens):
            cid += 1
            key = _det_bytes(cid * 7 + 1, 32)
            msg = _det_bytes(cid * 7 + 2, 37)
            custom = _det_bytes(cid * 7 + 3, slen)
            tag = kmac(variant, key, msg, default_out, custom)
            cases.append({
                "id": cid,
                "variant": variant,
                "key": key.hex(),
                "msg": msg.hex(),
                "customization": custom.hex(),
                "length": default_out,
                "tag": tag.hex(),
            })

        # 4. Output length sweep + edge combinations (20 cases)
        for idx, olen in enumerate(out_lens):
            cid += 1
            if idx == 0:
                key, msg, custom = b"", b"", b""
            elif idx == 1:
                key, msg, custom = b"\x00" * 32, b"\x00" * 168, b"\x00" * 64
            elif idx == 2:
                key, msg, custom = b"\xff" * 64, b"\xff" * 136, b"\xff" * 128
            elif idx == 3:
                key = _det_bytes(cid, 163 if variant == 128 else 131)
                msg = _det_bytes(cid + 1, 165 if variant == 128 else 133)
                custom = b"with\x00embedded\x00nuls"
            else:
                klen = (idx * 19 + 11) % 201
                mlen = (idx * 29 + 5) % 350
                slen = (idx * 37 + 13) % 301
                key = _det_bytes(cid * 11 + 1, klen)
                msg = _det_bytes(cid * 11 + 2, mlen)
                custom = _det_bytes(cid * 11 + 3, slen)
            tag = kmac(variant, key, msg, olen, custom)
            cases.append({
                "id": cid,
                "variant": variant,
                "key": key.hex(),
                "msg": msg.hex(),
                "customization": custom.hex(),
                "length": olen,
                "tag": tag.hex(),
            })

    assert len(cases) == 200
    return cases


def build_json_document() -> dict:
    return {
        "spec": "NIST SP 800-185 KMAC128 / KMAC256",
        "generator": "tests/Interop/kmac.py --generate",
        "cases": build_cases(),
    }


# --- Luau module renderer and consistency check (matching tests/Interop/csprng.py) ---


def _wrap_luau_hex(hex_str: str) -> str:
    if len(hex_str) <= 80:
        return f'"{hex_str}"'
    chunks = [hex_str[i : i + 80] for i in range(0, len(hex_str), 80)]
    return "\n\t\t\t.. ".join(f'"{c}"' for c in chunks)


def render_vectors_luau(data: dict) -> str:
    lines = [
        "--!strict",
        "-- Deterministic NIST SP 800-185 KMAC128 / KMAC256 interop vectors (200 cases).",
        "-- key, msg, customization, and tag are lowercase hex; length is output bytes.",
        "-- Generated from tests/Interop/kmac_vectors.json by:",
        "--   python tests/Interop/kmac.py --write-luau",
        "--   stylua tests/Interop/kmac_vectors.luau",
        "",
        "export type Case = {",
        "\tid: number,",
        "\tvariant: number,",
        "\tkey: string,",
        "\tmsg: string,",
        "\tcustomization: string,",
        "\tlength: number,",
        "\ttag: string,",
        "}",
        "",
        "local cases: { Case } = {",
    ]
    for c in data["cases"]:
        lines.append("\t{")
        lines.append(f"\t\tid = {c['id']},")
        lines.append(f"\t\tvariant = {c['variant']},")
        lines.append(f"\t\tkey = {_wrap_luau_hex(c['key'])},")
        lines.append(f"\t\tmsg = {_wrap_luau_hex(c['msg'])},")
        lines.append(f"\t\tcustomization = {_wrap_luau_hex(c['customization'])},")
        lines.append(f"\t\tlength = {c['length']},")
        lines.append(f"\t\ttag = {_wrap_luau_hex(c['tag'])},")
        lines.append("\t},")
    lines.append("}")
    lines.append("")
    lines.append("return cases")
    lines.append("")
    return "\n".join(lines)


def _norm_ws(text: str) -> str:
    return "".join(ch for ch in text if ch not in " \t\r\n")


def _strip_comments(src: str) -> str:
    return "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("--"))


def check_vectors_luau(data: dict) -> None:
    if not VECTORS_LUAU.exists():
        raise AssertionError(
            f"Missing {VECTORS_LUAU}; run `python tests/Interop/kmac.py --write-luau`"
        )
    actual = VECTORS_LUAU.read_text(encoding="utf-8")
    expected = render_vectors_luau(data)
    act_c = _norm_ws(_strip_comments(actual)).replace('".."', "").replace("..", "").replace(",}", "}")
    exp_c = _norm_ws(_strip_comments(expected)).replace('".."', "").replace("..", "").replace(",}", "}")
    if act_c != exp_c:
        raise AssertionError(
            f"{VECTORS_LUAU} does not match {VECTORS_JSON}; "
            "run `python tests/Interop/kmac.py --write-luau && stylua tests/Interop/kmac_vectors.luau`"
        )


def verify_vectors_json(data: dict) -> tuple[int, int]:
    assert data.get("spec") == "NIST SP 800-185 KMAC128 / KMAC256"
    c128 = 0
    c256 = 0
    for c in data["cases"]:
        variant = c["variant"]
        key = bytes.fromhex(c["key"])
        msg = bytes.fromhex(c["msg"])
        custom = bytes.fromhex(c["customization"])
        length = c["length"]
        got = kmac(variant, key, msg, length, custom).hex()
        assert got == c["tag"], f"case id={c['id']} (KMAC{variant}) mismatch"
        if variant == 128:
            c128 += 1
        elif variant == 256:
            c256 += 1
        else:
            raise AssertionError(f"unexpected variant {variant}")
    return c128, c256


def main() -> None:
    shake_n, wp_n = self_check()
    args = sys.argv[1:]

    if args == ["--generate"]:
        doc = build_json_document()
        VECTORS_JSON.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        VECTORS_LUAU.write_text(render_vectors_luau(doc), encoding="utf-8")
        print(
            f"Generated {len(doc['cases'])} KMAC cases -> {VECTORS_JSON.name} & {VECTORS_LUAU.name} "
            f"(self-checks: {shake_n} SHAKE, 6 NIST samples, {wp_n} Wycheproof)"
        )
        return

    data = json.loads(VECTORS_JSON.read_text(encoding="utf-8"))

    if args == ["--write-luau"]:
        VECTORS_LUAU.write_text(render_vectors_luau(data), encoding="utf-8")
        print(f"Wrote {VECTORS_LUAU}")
        return

    if args:
        raise SystemExit(f"Unknown arguments: {args}. Supported: --generate, --write-luau")

    c128, c256 = verify_vectors_json(data)
    check_vectors_luau(data)
    print(
        f"KMAC vectors ok: {c128 + c256} cases ({c128} KMAC128, {c256} KMAC256) verified "
        f"(self-checks: {shake_n} SHAKE, 6 NIST samples, {wp_n} Wycheproof; JSON & Luau agree)"
    )


if __name__ == "__main__":
    main()
