"""Fetches, verifies, trims, and converts official ML-DSA (FIPS 204) test vectors to Luau modules.

Sources:
  1. NIST ACVP-Server (FIPS 204 ML-DSA keyGen, sigGen, sigVer)
     https://github.com/usnistgov/ACVP-Server @ 3adf0837732eab0f801b387692b2db2166687208
     -> tests/Spec/vectors/mldsa_acvp.luau
  2. C2SP/wycheproof v1 (9 ML-DSA suites: verify, sign_seed, sign_noseed for ML-DSA-44/65/87)
     https://github.com/C2SP/wycheproof @ cb2308fa39a7451e03405ef4796d62dc9924d82d
     -> tests/Spec/vectors/wycheproof_mldsa.luau

Upstream JSON files are cached under build/mldsa-vectors/ (git-ignored) and verified
against pinned SHA-256 digests before conversion. Only the trimmed Luau modules are
committed so total new repository bytes stay within the ~3 MB budget.

Usage (from repository root):
    python tools/convert_mldsa_vectors.py --fetch   # download missing upstream JSONs, verify, convert, stylua
    python tools/convert_mldsa_vectors.py           # verify cached JSONs, convert, stylua
    python tools/convert_mldsa_vectors.py --check   # offline gate: validate committed .luau + PROVENANCE (+ byte-for-byte regen if cache exists)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CACHE_DIR = ROOT / "build" / "mldsa-vectors"
VECTORS_DIR = ROOT / "tests" / "Spec" / "vectors"
ACVP_OUT = VECTORS_DIR / "mldsa_acvp.luau"
WYCHEPROOF_OUT = VECTORS_DIR / "wycheproof_mldsa.luau"
ACVP_PROVENANCE = VECTORS_DIR / "PROVENANCE.md"
WYCHEPROOF_PROVENANCE = VECTORS_DIR / "wycheproof" / "PROVENANCE.md"

ACVP_COMMIT = "3adf0837732eab0f801b387692b2db2166687208"
ACVP_BASE_URL = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP_COMMIT}/gen-val/json-files"

WYCHEPROOF_COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
WYCHEPROOF_BASE_URL = f"https://raw.githubusercontent.com/C2SP/wycheproof/{WYCHEPROOF_COMMIT}/testvectors_v1"

# Trimming constants (documented in PROVENANCE.md):
# - ACVP keyGen (25 valid AFT cases per parameter set): keep group indices 0, 12, 24
#   (idx % 12 == 0 or idx == n - 1) -> 9 / 75 (3 per set).
# - ACVP sigGen (360 total; skip 90 preHash + 90 externalMu = 180 skipped; 180 eligible
#   across 12 groups of 15): keep 2 per external group (idx == 0 or idx == n - 1) and
#   1 per internal group (idx == 0) -> 18 / 180 eligible (6 per set).
# - ACVP sigVer (180 total; skip 45 preHash + 45 externalMu = 90 skipped; 90 eligible
#   across 6 groups of 15 = 72 invalid + 18 valid): keep ALL 72 invalid cases plus the
#   first valid case of each eligible group (6 valid: 2 per set, 1 external + 1 internal)
#   -> 78 / 90 eligible.
ACVP_KEYGEN_STEP = 12

# Minimum raw byte length at which a hex string is base64-encoded via dec(...) in Luau
# instead of emitted directly as a lowercase hex string literal.
B64_THRESHOLD_BYTES = 64

ACVP_FILES = [
    {
        "rel_path": "ML-DSA-keyGen-FIPS204/internalProjection.json",
        "local": "acvp/keyGen_internalProjection.json",
        "bytes": 882437,
        "tests": 75,
        "skipped_prehash": 0,
        "skipped_extmu": 0,
        "kept": 9,
        "sha256": "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    },
    {
        "rel_path": "ML-DSA-sigGen-FIPS204/internalProjection.json",
        "local": "acvp/sigGen_internalProjection.json",
        "bytes": 8959562,
        "tests": 360,
        "skipped_prehash": 90,
        "skipped_extmu": 90,
        "kept": 18,
        "sha256": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    },
    {
        "rel_path": "ML-DSA-sigVer-FIPS204/internalProjection.json",
        "local": "acvp/sigVer_internalProjection.json",
        "bytes": 4641144,
        "tests": 180,
        "skipped_prehash": 45,
        "skipped_extmu": 45,
        "kept": 78,
        "sha256": "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
    },
]

WYCHEPROOF_FILES = [
    {
        "name": "mldsa_44_verify_test.json",
        "short": "verify",
        "set": 44,
        "bytes": 1082507,
        "tests": 180,
        "skipped_extmu": 0,
        "kept": 113,
        "invalid": 103,
        "sha256": "f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e",
    },
    {
        "name": "mldsa_44_sign_seed_test.json",
        "short": "sign_seed",
        "set": 44,
        "bytes": 513942,
        "tests": 86,
        "skipped_extmu": 8,
        "kept": 13,
        "invalid": 4,
        "sha256": "cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd",
    },
    {
        "name": "mldsa_44_sign_noseed_test.json",
        "short": "sign_noseed",
        "set": 44,
        "bytes": 542359,
        "tests": 73,
        "skipped_extmu": 7,
        "kept": 12,
        "invalid": 5,
        "sha256": "82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442",
    },
    {
        "name": "mldsa_65_verify_test.json",
        "short": "verify",
        "set": 65,
        "bytes": 1664284,
        "tests": 210,
        "skipped_extmu": 0,
        "kept": 141,
        "invalid": 131,
        "sha256": "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
    },
    {
        "name": "mldsa_65_sign_seed_test.json",
        "short": "sign_seed",
        "set": 65,
        "bytes": 886331,
        "tests": 105,
        "skipped_extmu": 17,
        "kept": 13,
        "invalid": 4,
        "sha256": "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0",
    },
    {
        "name": "mldsa_65_sign_noseed_test.json",
        "short": "sign_noseed",
        "set": 65,
        "bytes": 793290,
        "tests": 78,
        "skipped_extmu": 10,
        "kept": 12,
        "invalid": 5,
        "sha256": "a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223",
    },
    {
        "name": "mldsa_87_verify_test.json",
        "short": "verify",
        "set": 87,
        "bytes": 2590324,
        "tests": 241,
        "skipped_extmu": 0,
        "kept": 181,
        "invalid": 170,
        "sha256": "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14",
    },
    {
        "name": "mldsa_87_sign_seed_test.json",
        "short": "sign_seed",
        "set": 87,
        "bytes": 1114925,
        "tests": 96,
        "skipped_extmu": 17,
        "kept": 13,
        "invalid": 4,
        "sha256": "6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e",
    },
    {
        "name": "mldsa_87_sign_noseed_test.json",
        "short": "sign_noseed",
        "set": 87,
        "bytes": 964790,
        "tests": 69,
        "skipped_extmu": 10,
        "kept": 12,
        "invalid": 5,
        "sha256": "911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad",
    },
]

# Expected FIPS 204 byte lengths per parameter set (hex length = 2 * bytes).
FIPS204_SIZES: dict[int, dict[str, int]] = {
    44: {"seed": 32, "pk": 1312, "sk": 2560, "signature": 2420, "rnd": 32, "c_tilde": 32, "hints": 84},
    65: {"seed": 32, "pk": 1952, "sk": 4032, "signature": 3309, "rnd": 32, "c_tilde": 48, "hints": 61},
    87: {"seed": 32, "pk": 2592, "sk": 4896, "signature": 4627, "rnd": 32, "c_tilde": 64, "hints": 83},
}

EXPECTED_ACVP_COUNTS: dict[str, int] = {
    "keyGen": 9,
    "sigGen": 18,
    "sigVer": 78,
}

HEX_RE = re.compile(r"^[0-9a-f]*$")

LUAU_DEC_HELPER = """local HEX_U16 = buffer.create(512)
do
	local HEX_CHARS = "0123456789abcdef"
	for i = 0, 255 do
		local hi = string.byte(HEX_CHARS, bit32.rshift(i, 4) + 1)
		local lo = string.byte(HEX_CHARS, bit32.band(i, 15) + 1)
		buffer.writeu16(HEX_U16, i * 2, hi + lo * 256)
	end
end

local B64_LUT = buffer.create(256)
do
	local B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i = 1, 64 do
		buffer.writeu8(B64_LUT, string.byte(B64_CHARS, i), i - 1)
	end
end

local function dec(s: string): string
	local n = #s
	if n == 0 then
		return ""
	end
	local src = buffer.fromstring(s)
	local pad = if buffer.readu8(src, n - 1) == 61
		then (if buffer.readu8(src, n - 2) == 61 then 2 else 1)
		else 0
	local outBytes = (n // 4) * 3 - pad
	local out = buffer.create(outBytes * 2)
	local o = 0
	local limit = n - (if pad > 0 then 4 else 0)
	local i = 0
	while i < limit do
		local v = bit32.lshift(buffer.readu8(B64_LUT, buffer.readu8(src, i)), 18)
			+ bit32.lshift(buffer.readu8(B64_LUT, buffer.readu8(src, i + 1)), 12)
			+ bit32.lshift(buffer.readu8(B64_LUT, buffer.readu8(src, i + 2)), 6)
			+ buffer.readu8(B64_LUT, buffer.readu8(src, i + 3))
		buffer.writeu16(out, o, buffer.readu16(HEX_U16, bit32.rshift(v, 16) * 2))
		buffer.writeu16(out, o + 2, buffer.readu16(HEX_U16, bit32.band(bit32.rshift(v, 8), 255) * 2))
		buffer.writeu16(out, o + 4, buffer.readu16(HEX_U16, bit32.band(v, 255) * 2))
		o += 6
		i += 4
	end
	if pad > 0 then
		local v = bit32.lshift(buffer.readu8(B64_LUT, buffer.readu8(src, limit)), 18)
			+ bit32.lshift(buffer.readu8(B64_LUT, buffer.readu8(src, limit + 1)), 12)
			+ (if pad == 1 then bit32.lshift(buffer.readu8(B64_LUT, buffer.readu8(src, limit + 2)), 6) else 0)
		buffer.writeu16(out, o, buffer.readu16(HEX_U16, bit32.rshift(v, 16) * 2))
		if pad == 1 then
			buffer.writeu16(out, o + 2, buffer.readu16(HEX_U16, bit32.band(bit32.rshift(v, 8), 255) * 2))
		end
	end
	return buffer.tostring(out)
end"""

LUAU_PATCH_HELPER = """local function patch(base: string, pos: number, repl: string): string
	return string.sub(base, 1, pos - 1) .. repl .. string.sub(base, pos + #repl)
end"""


def q(s: str) -> str:
    return json.dumps(s)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex_to_b64(hex_s: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_s)).decode("ascii")


def b64_to_hex(b64_s: str) -> str:
    return base64.b64decode(b64_s.encode("ascii"), validate=True).hex()


def encode_hex_expr(hex_s: str) -> str:
    if len(hex_s) >= B64_THRESHOLD_BYTES * 2:
        return f"dec({q(hex_to_b64(hex_s))})"
    return q(hex_s)


def acvp_cache_path(entry: dict[str, Any]) -> Path:
    return CACHE_DIR / entry["local"]


def wp_cache_path(entry: dict[str, Any]) -> Path:
    return CACHE_DIR / "wycheproof" / entry["name"]


def all_cached() -> bool:
    return all(acvp_cache_path(e).is_file() for e in ACVP_FILES) and all(
        wp_cache_path(e).is_file() for e in WYCHEPROOF_FILES
    )


def fetch_upstream() -> None:
    (CACHE_DIR / "acvp").mkdir(parents=True, exist_ok=True)
    (CACHE_DIR / "wycheproof").mkdir(parents=True, exist_ok=True)

    for entry in ACVP_FILES:
        dest = acvp_cache_path(entry)
        url = f"{ACVP_BASE_URL}/{entry['rel_path']}"
        if not dest.is_file():
            print(f"Downloading {url} -> {dest}")
            urllib.request.urlretrieve(url, dest)

    for entry in WYCHEPROOF_FILES:
        dest = wp_cache_path(entry)
        url = f"{WYCHEPROOF_BASE_URL}/{entry['name']}"
        if not dest.is_file():
            print(f"Downloading {url} -> {dest}")
            urllib.request.urlretrieve(url, dest)


def verify_cached_upstream() -> None:
    missing: list[str] = []
    for entry in ACVP_FILES:
        path = acvp_cache_path(entry)
        if not path.is_file():
            missing.append(str(path))
            continue
        raw = path.read_bytes()
        if len(raw) != entry["bytes"]:
            raise SystemExit(f"Size mismatch for {path}: got {len(raw)}, expected {entry['bytes']}")
        digest = sha256_bytes(raw)
        if digest != entry["sha256"]:
            raise SystemExit(f"SHA-256 mismatch for {path}: got {digest}, expected {entry['sha256']}")

    for entry in WYCHEPROOF_FILES:
        path = wp_cache_path(entry)
        if not path.is_file():
            missing.append(str(path))
            continue
        raw = path.read_bytes()
        if len(raw) != entry["bytes"]:
            raise SystemExit(f"Size mismatch for {path}: got {len(raw)}, expected {entry['bytes']}")
        digest = sha256_bytes(raw)
        if digest != entry["sha256"]:
            raise SystemExit(f"SHA-256 mismatch for {path}: got {digest}, expected {entry['sha256']}")

    if missing:
        raise SystemExit(
            f"Missing {len(missing)} cached upstream file(s) under {CACHE_DIR}. "
            f"Run with --fetch to download them."
        )


def render_acvp() -> str:
    kg = json.loads(acvp_cache_path(ACVP_FILES[0]).read_text(encoding="utf-8"))
    sg = json.loads(acvp_cache_path(ACVP_FILES[1]).read_text(encoding="utf-8"))
    sv = json.loads(acvp_cache_path(ACVP_FILES[2]).read_text(encoding="utf-8"))

    sections: dict[str, list[dict[str, Any]]] = {
        "keyGen": [],
        "sigGen": [],
        "sigVer": [],
    }

    # --- keyGen ---
    kg_total = 0
    for g in kg["testGroups"]:
        ps = int(g["parameterSet"].split("-")[-1])
        tests = g["tests"]
        kg_total += len(tests)
        for idx, t in enumerate(tests):
            if idx % ACVP_KEYGEN_STEP == 0 or idx == len(tests) - 1:
                sections["keyGen"].append(
                    {
                        "set": ps,
                        "tcId": t["tcId"],
                        "seed": t["seed"].lower(),
                        "pk": t["pk"].lower(),
                        "sk": t["sk"].lower(),
                    }
                )
    if kg_total != ACVP_FILES[0]["tests"]:
        raise SystemExit(f"ACVP keyGen upstream count mismatch: {kg_total} != {ACVP_FILES[0]['tests']}")
    if len(sections["keyGen"]) != ACVP_FILES[0]["kept"]:
        raise SystemExit(f"ACVP keyGen kept count mismatch: {len(sections['keyGen'])} != {ACVP_FILES[0]['kept']}")

    # --- sigGen ---
    sg_total = 0
    sg_skip_prehash = 0
    sg_skip_extmu = 0
    for g in sg["testGroups"]:
        ps = int(g["parameterSet"].split("-")[-1])
        iface = g["signatureInterface"]
        prehash = g["preHash"]
        extmu = bool(g["externalMu"])
        det = bool(g["deterministic"])
        tests = g["tests"]
        sg_total += len(tests)
        if prehash == "preHash":
            sg_skip_prehash += len(tests)
            continue
        if extmu:
            sg_skip_extmu += len(tests)
            continue
        if iface == "external" and prehash != "pure":
            raise SystemExit(f"Unexpected ACVP sigGen external preHash={prehash!r}")
        if iface not in ("external", "internal"):
            raise SystemExit(f"Unexpected ACVP sigGen signatureInterface={iface!r}")

        n = len(tests)
        for idx, t in enumerate(tests):
            keep = (idx == 0 or idx == n - 1) if iface == "external" else (idx == 0)
            if not keep:
                continue
            row: dict[str, Any] = {
                "set": ps,
                "tcId": t["tcId"],
                "interface": iface,
                "deterministic": det,
                "sk": t["sk"].lower(),
                "message": t["message"].lower(),
            }
            if "context" in t:
                row["context"] = t["context"].lower()
            if "rnd" in t:
                row["rnd"] = t["rnd"].lower()
            row["signature"] = t["signature"].lower()
            sections["sigGen"].append(row)

    if sg_total != ACVP_FILES[1]["tests"]:
        raise SystemExit(f"ACVP sigGen upstream count mismatch: {sg_total} != {ACVP_FILES[1]['tests']}")
    if sg_skip_prehash != ACVP_FILES[1]["skipped_prehash"] or sg_skip_extmu != ACVP_FILES[1]["skipped_extmu"]:
        raise SystemExit(
            f"ACVP sigGen skip mismatch: prehash={sg_skip_prehash}, extmu={sg_skip_extmu}"
        )
    if len(sections["sigGen"]) != ACVP_FILES[1]["kept"]:
        raise SystemExit(f"ACVP sigGen kept count mismatch: {len(sections['sigGen'])} != {ACVP_FILES[1]['kept']}")

    # --- sigVer ---
    sv_total = 0
    sv_skip_prehash = 0
    sv_skip_extmu = 0
    for g in sv["testGroups"]:
        ps = int(g["parameterSet"].split("-")[-1])
        iface = g["signatureInterface"]
        prehash = g["preHash"]
        extmu = bool(g["externalMu"])
        tests = g["tests"]
        sv_total += len(tests)
        if prehash == "preHash":
            sv_skip_prehash += len(tests)
            continue
        if extmu:
            sv_skip_extmu += len(tests)
            continue
        if iface == "external" and prehash != "pure":
            raise SystemExit(f"Unexpected ACVP sigVer external preHash={prehash!r}")
        if iface not in ("external", "internal"):
            raise SystemExit(f"Unexpected ACVP sigVer signatureInterface={iface!r}")

        kept_valid_in_group = False
        for t in tests:
            valid = bool(t["testPassed"])
            if valid:
                if kept_valid_in_group:
                    continue
                kept_valid_in_group = True
            row = {
                "set": ps,
                "tcId": t["tcId"],
                "interface": iface,
                "pk": t["pk"].lower(),
                "message": t["message"].lower(),
            }
            if "context" in t:
                row["context"] = t["context"].lower()
            row["signature"] = t["signature"].lower()
            row["valid"] = valid
            if "reason" in t:
                row["reason"] = t["reason"]
            sections["sigVer"].append(row)

    if sv_total != ACVP_FILES[2]["tests"]:
        raise SystemExit(f"ACVP sigVer upstream count mismatch: {sv_total} != {ACVP_FILES[2]['tests']}")
    if sv_skip_prehash != ACVP_FILES[2]["skipped_prehash"] or sv_skip_extmu != ACVP_FILES[2]["skipped_extmu"]:
        raise SystemExit(
            f"ACVP sigVer skip mismatch: prehash={sv_skip_prehash}, extmu={sv_skip_extmu}"
        )
    if len(sections["sigVer"]) != ACVP_FILES[2]["kept"]:
        raise SystemExit(f"ACVP sigVer kept count mismatch: {len(sections['sigVer'])} != {ACVP_FILES[2]['kept']}")

    hex_fields = {"seed", "pk", "sk", "message", "context", "rnd", "signature"}

    lines = [
        "--!strict",
        "-- Generated by tools/convert_mldsa_vectors.py from usnistgov/ACVP-Server",
        f"-- commit {ACVP_COMMIT}. Do not edit by hand.",
        "-- See tests/Spec/vectors/PROVENANCE.md for upstream SHA-256 hashes, skipped counts, and trimming rules.",
        "--",
        "-- Storage & schema notes:",
        "--   * Covers pure ML-DSA (interface = \"external\", preHash = \"pure\") and raw-message internal",
        "--     interface (interface = \"internal\", externalMu = false). All HashML-DSA (preHash = \"preHash\")",
        "--     and externalMu cases are skipped (270 total: 135 preHash + 135 externalMu).",
        "--   * Byte strings >= 64 bytes are stored as base64 literals and decoded to lowercase hex at module",
        "--     load time via `dec(...)` so the committed module fits within the repository size budget.",
        "--     All returned hex fields are plain lowercase hex strings.",
        "--   * `context` is present on all external cases (\"\" when 0-byte context) and nil on internal cases.",
        "--   * `rnd` is present (32 bytes) on sigGen cases with deterministic = false and nil otherwise.",
        "",
        "export type KeyGenVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\tseed: string,",
        "\tpk: string,",
        "\tsk: string,",
        "}",
        "",
        "export type SigGenVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\tinterface: string,",
        "\tdeterministic: boolean,",
        "\tsk: string,",
        "\tmessage: string,",
        "\tcontext: string?,",
        "\trnd: string?,",
        "\tsignature: string,",
        "}",
        "",
        "export type SigVerVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\tinterface: string,",
        "\tpk: string,",
        "\tmessage: string,",
        "\tcontext: string?,",
        "\tsignature: string,",
        "\tvalid: boolean,",
        "\treason: string?,",
        "}",
        "",
        "export type AcvpVectors = {",
        "\tkeyGen: { KeyGenVector },",
        "\tsigGen: { SigGenVector },",
        "\tsigVer: { SigVerVector },",
        "}",
        "",
        LUAU_DEC_HELPER,
        "",
        "local vectors: AcvpVectors = {",
    ]

    for sec_name, rows in sections.items():
        lines.append(f"\t{sec_name} = {{")
        for row in rows:
            parts: list[str] = []
            for k, v in row.items():
                if isinstance(v, bool):
                    parts.append(f"{k} = {'true' if v else 'false'}")
                elif isinstance(v, int):
                    parts.append(f"{k} = {v}")
                elif k in hex_fields:
                    parts.append(f"{k} = {encode_hex_expr(v)}")
                else:
                    parts.append(f"{k} = {q(v)}")
            lines.append("\t\t{ " + ", ".join(parts) + " },")
        lines.append("\t},")
    lines.append("}")
    lines.append("")
    lines.append("return vectors")
    return "\n".join(lines) + "\n"


def render_wycheproof() -> str:
    raw_rows: list[dict[str, Any]] = []
    # Baseline valid signature per parameter set (group[0] tcId=1 from verify), used for
    # single-region patch / truncation / extension compression of group[0] invalid mutations.
    baseline_sig: dict[int, str] = {}

    for entry in WYCHEPROOF_FILES:
        data = json.loads(wp_cache_path(entry).read_text(encoding="utf-8"))
        ps = entry["set"]
        short = entry["short"]
        up_count = 0
        skip_extmu = 0
        kept_count = 0
        inv_count = 0
        seen_valid_flags: set[str] = set()

        for g in data["testGroups"]:
            for t in g["tests"]:
                up_count += 1
                fl = t.get("flags", [])
                if "Internal" in fl:
                    if "mu" not in t or "msg" in t:
                        raise SystemExit(
                            f"{entry['name']} tcId={t['tcId']}: unexpected Internal test shape"
                        )
                    skip_extmu += 1
                    continue

                if t["result"] != "valid":
                    keep = True
                    inv_count += 1
                else:
                    fl_key = ",".join(sorted(fl))
                    keep = (fl_key not in seen_valid_flags) or ("ctx" in t)
                    if keep:
                        seen_valid_flags.add(fl_key)

                if not keep:
                    continue

                kept_count += 1
                row: dict[str, Any] = {
                    "set": ps,
                    "file": short,
                    "id": t["tcId"],
                    "result": t["result"],
                    "flags": ",".join(fl),
                }
                if "publicKey" in g and g["publicKey"] is not None:
                    row["pk"] = g["publicKey"].lower()
                if "privateKey" in g and g["privateKey"] is not None:
                    row["sk"] = g["privateKey"].lower()
                if "privateSeed" in g and g["privateSeed"] is not None:
                    row["seed"] = g["privateSeed"].lower()
                row["message"] = t["msg"].lower()
                if "ctx" in t:
                    row["context"] = t["ctx"].lower()
                if "rnd" in t:
                    row["rnd"] = t["rnd"].lower()
                sig = t.get("sig", "")
                if sig:
                    row["signature"] = sig.lower()
                    if short == "verify" and t["tcId"] == 1 and ps not in baseline_sig:
                        baseline_sig[ps] = row["signature"]
                raw_rows.append(row)

        if up_count != entry["tests"]:
            raise SystemExit(f"{entry['name']} upstream count mismatch: {up_count} != {entry['tests']}")
        if skip_extmu != entry["skipped_extmu"]:
            raise SystemExit(
                f"{entry['name']} skipped externalMu mismatch: {skip_extmu} != {entry['skipped_extmu']}"
            )
        if kept_count != entry["kept"]:
            raise SystemExit(f"{entry['name']} kept count mismatch: {kept_count} != {entry['kept']}")
        if inv_count != entry["invalid"]:
            raise SystemExit(f"{entry['name']} invalid count mismatch: {inv_count} != {entry['invalid']}")

    # Pre-count shared signature components (zh tails and cz prefixes) per parameter set
    # so ZeroPublicKey (33/49/65 tests sharing one zh tail) and repeated InvalidHintsEncoding
    # prefixes are stored once in the pool.
    zh_counts: dict[tuple[int, str], int] = {}
    cz_counts: dict[tuple[int, str], int] = {}
    for row in raw_rows:
        sig = row.get("signature")
        if not sig:
            continue
        ps = row["set"]
        sz = FIPS204_SIZES[ps]
        if len(sig) == sz["signature"] * 2:
            ct_hex = sz["c_tilde"] * 2
            h_hex = sz["hints"] * 2
            zh_counts[(ps, sig[ct_hex:])] = zh_counts.get((ps, sig[ct_hex:]), 0) + 1
            cz_counts[(ps, sig[:-h_hex])] = cz_counts.get((ps, sig[:-h_hex]), 0) + 1

    # Count non-signature long strings so any string used >= 2 times (or >= B64_THRESHOLD_BYTES
    # and referenced via pool) is stored once in P.
    pool_list: list[str] = []
    pool_index: dict[str, int] = {}

    def intern(hex_s: str) -> int:
        idx = pool_index.get(hex_s)
        if idx is None:
            idx = len(pool_list) + 1  # 1-based Luau index
            pool_list.append(hex_s)
            pool_index[hex_s] = idx
        return idx

    # Pre-intern baseline signatures first so patches always reference a pooled base.
    baseline_idx: dict[int, int] = {ps: intern(sig) for ps, sig in sorted(baseline_sig.items())}

    # Count exact occurrences of non-signature hex strings so repeated ones go in P.
    field_occ: dict[str, int] = {}
    for row in raw_rows:
        for k in ("pk", "sk", "seed", "message", "context", "rnd"):
            v = row.get(k)
            if v:
                field_occ[v] = field_occ.get(v, 0) + 1

    def expr_for_field(val: str) -> str:
        if not val:
            return '""'
        if field_occ.get(val, 0) >= 2 and len(val) >= 32:
            return f"P[{intern(val)}]"
        return encode_hex_expr(val)

    # Also count exact occurrences of full signatures (verify / sign_seed / sign_noseed share them!).
    sig_occ: dict[str, int] = {}
    for row in raw_rows:
        sig = row.get("signature")
        if sig:
            sig_occ[sig] = sig_occ.get(sig, 0) + 1

    def expr_for_sig(ps: int, sig: str) -> str:
        base = baseline_sig[ps]
        b_idx = baseline_idx[ps]
        if sig == base:
            return f"P[{b_idx}]"
        # Short truncation / extension of baseline signature (IncorrectSignatureLength in group[0])
        if base.startswith(sig) and len(base) - len(sig) <= 16:
            return f"string.sub(P[{b_idx}], 1, {len(sig)})"
        if sig.startswith(base) and len(sig) - len(base) <= 16:
            return f"P[{b_idx}] .. {q(sig[len(base):])}"
        # Single-region mutation of baseline signature (ModifiedSignature in group[0])
        if len(sig) == len(base):
            diffs = [i for i, (a, b) in enumerate(zip(base, sig)) if a != b]
            if diffs and diffs[-1] - diffs[0] <= 16:
                start = diffs[0]
                end = diffs[-1] + 1
                # Luau string.sub is 1-indexed
                return f"patch(P[{b_idx}], {start + 1}, {q(sig[start:end])})"

        # Exact repeated signature across verify / sign_seed / sign_noseed
        if sig_occ.get(sig, 0) >= 2:
            return f"P[{intern(sig)}]"

        # Split on shared zh tail (ZeroPublicKey) or shared cz prefix (InvalidHintsEncoding)
        sz = FIPS204_SIZES[ps]
        if len(sig) == sz["signature"] * 2:
            ct_hex = sz["c_tilde"] * 2
            h_hex = sz["hints"] * 2
            zh = sig[ct_hex:]
            cz = sig[:-h_hex]
            if zh_counts.get((ps, zh), 0) >= 2:
                return f"{encode_hex_expr(sig[:ct_hex])} .. P[{intern(zh)}]"
            if cz_counts.get((ps, cz), 0) >= 2:
                return f"P[{intern(cz)}] .. {encode_hex_expr(sig[-h_hex:])}"

        return encode_hex_expr(sig)

    # First build all row expressions so `pool_list` is completely populated.
    rendered_rows: list[str] = []
    for row in raw_rows:
        ps = row["set"]
        parts: list[str] = [
            f"set = {ps}",
            f"file = {q(row['file'])}",
            f"id = {row['id']}",
            f"result = {q(row['result'])}",
            f"flags = {q(row['flags'])}",
        ]
        for k in ("pk", "sk", "seed"):
            if k in row:
                parts.append(f"{k} = {expr_for_field(row[k])}")
        parts.append(f"message = {expr_for_field(row['message'])}")
        if "context" in row:
            parts.append(f"context = {expr_for_field(row['context'])}")
        if "rnd" in row:
            parts.append(f"rnd = {expr_for_field(row['rnd'])}")
        if "signature" in row:
            parts.append(f"signature = {expr_for_sig(ps, row['signature'])}")
        rendered_rows.append("\t{ " + ", ".join(parts) + " },")

    lines = [
        "--!strict",
        "-- Generated by tools/convert_mldsa_vectors.py from C2SP/wycheproof v1",
        f"-- commit {WYCHEPROOF_COMMIT}. Do not edit by hand.",
        "-- See tests/Spec/vectors/wycheproof/PROVENANCE.md for upstream SHA-256 hashes, skipped counts, and trimming rules.",
        "--",
        "-- Schema mapping & storage notes:",
        "--   * Upstream field mapping: group.publicKey -> pk, group.privateKey -> sk, group.privateSeed -> seed,",
        "--     test.msg -> message, test.ctx -> context, test.sig -> signature, test.rnd -> rnd, test.tcId -> id,",
        "--     test.flags -> comma-joined string `flags` (\"\" when upstream flags is []).",
        "--   * Added optional `rnd: string?` (present on the 6 Randomized hedged-signing vectors; nil = deterministic).",
        "--   * Skipped all 69 `Internal` (externalMu) tests that supply `mu` without `msg` (42 sign_seed + 27 sign_noseed).",
        "--     Ignored DER/PKCS#8 wrappers (publicKeyDer, privateKeyPkcs8) and redundant `mu` on message-based signing tests.",
        "--   * Empty upstream `sig` (\"\") on invalid signing tests is omitted (signature = nil). Explicit empty strings",
        "--     (`seed = \"\"`, `message = \"\"`, `context = \"\"`) are preserved when the key is present upstream.",
        "--   * Compact storage: repeated keys/messages/signature parts are stored once in base64 pool `P` and",
        "--     decoded to lowercase hex at module load time (via `dec`/`patch`/`string.sub`). Every returned field",
        "--     is a plain lowercase hex string.",
        "",
        "export type WycheproofMlDsaVector = {",
        "\tset: number,",
        "\tfile: string,",
        "\tid: number,",
        "\tresult: string,",
        "\tflags: string,",
        "\tpk: string?,",
        "\tsk: string?,",
        "\tseed: string?,",
        "\tmessage: string,",
        "\tcontext: string?,",
        "\trnd: string?,",
        "\tsignature: string?,",
        "}",
        "",
        LUAU_DEC_HELPER,
        "",
        LUAU_PATCH_HELPER,
        "",
        "local P: { string } = {",
    ]
    for item in pool_list:
        lines.append(f"\t{encode_hex_expr(item)},")
    lines.append("}")
    lines.append("")
    lines.append("local vectors: { WycheproofMlDsaVector } = {")
    lines.extend(rendered_rows)
    lines.append("}")
    lines.append("")
    lines.append("return vectors")
    return "\n".join(lines) + "\n"


def format_luau_files(mapping: dict[Path, str]) -> dict[Path, str]:
    stylua = shutil.which("stylua") or "stylua"
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        tmp_dir = Path(tmp)
        for path, content in mapping.items():
            (tmp_dir / path.name).write_text(content, encoding="utf-8", newline="\n")
        subprocess.run([stylua, str(tmp_dir)], check=True)
        return {path: (tmp_dir / path.name).read_text(encoding="utf-8") for path in mapping}


def write_outputs() -> None:
    verify_cached_upstream()
    formatted = format_luau_files(
        {
            ACVP_OUT: render_acvp(),
            WYCHEPROOF_OUT: render_wycheproof(),
        }
    )
    for path, content in formatted.items():
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"Wrote {path.relative_to(ROOT)} ({len(content.encode('utf-8')):,} bytes)")


# ---------------------------------------------------------------------------
# Offline parser and validator for --check (no Luau runtime required)
# ---------------------------------------------------------------------------

STR_LIT_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"$')
DEC_CALL_RE = re.compile(r'^dec\(\s*"([^"]*)"\s*\)$')
POOL_REF_RE = re.compile(r"^P\[(\d+)\]$")
SUB_CALL_RE = re.compile(r"^string\.sub\(\s*P\[(\d+)\]\s*,\s*(\d+)\s*,\s*(\d+)\s*\)$")
PATCH_CALL_RE = re.compile(r'^patch\(\s*P\[(\d+)\]\s*,\s*(\d+)\s*,\s*"([^"]*)"\s*\)$')


def _eval_atom(expr: str, pool: list[str]) -> Any:
    s = expr.strip()
    if s == "true":
        return True
    if s == "false":
        return False
    if s.isdigit():
        return int(s)
    m = STR_LIT_RE.match(s)
    if m:
        return json.loads(s)
    m = DEC_CALL_RE.match(s)
    if m:
        return b64_to_hex(m.group(1))
    m = POOL_REF_RE.match(s)
    if m:
        return pool[int(m.group(1)) - 1]
    m = SUB_CALL_RE.match(s)
    if m:
        base = pool[int(m.group(1)) - 1]
        start = int(m.group(2))
        stop = int(m.group(3))
        return base[start - 1 : stop]
    m = PATCH_CALL_RE.match(s)
    if m:
        base = pool[int(m.group(1)) - 1]
        pos = int(m.group(2))
        repl = json.loads(f'"{m.group(3)}"')
        return base[: pos - 1] + repl + base[pos - 1 + len(repl) :]
    raise SystemExit(f"Unsupported Luau expression in vector module: {s!r}")


def _eval_expr(expr: str, pool: list[str]) -> Any:
    # Split top-level `..` concatenation (none of our string literals contain `..`).
    if ".." in expr:
        parts = expr.split("..")
        out = []
        for p in parts:
            v = _eval_atom(p, pool)
            if not isinstance(v, str):
                raise SystemExit(f"Non-string concat operand: {p!r}")
            out.append(v)
        return "".join(out)
    return _eval_atom(expr, pool)


def _split_top_level(body: str, sep: str = ",") -> list[str]:
    """Split a Luau table body on top-level commas, respecting (), {}, and ""."""
    items: list[str] = []
    cur: list[str] = []
    depth_paren = 0
    depth_brace = 0
    in_str = False
    esc = False
    for ch in body:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "(":
            depth_paren += 1
            cur.append(ch)
        elif ch == ")":
            depth_paren -= 1
            cur.append(ch)
        elif ch == "{":
            depth_brace += 1
            cur.append(ch)
        elif ch == "}":
            depth_brace -= 1
            cur.append(ch)
        elif ch == sep and depth_paren == 0 and depth_brace == 0:
            item = "".join(cur).strip()
            if item:
                items.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _extract_brace_block(text: str, marker: str) -> str:
    idx = text.find(marker)
    if idx < 0:
        raise SystemExit(f"Missing marker {marker!r}")
    start = text.find("{", idx + len(marker) - 1)
    if start < 0:
        raise SystemExit(f"Missing opening brace after {marker!r}")
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : i]
    raise SystemExit(f"Unterminated brace block for {marker!r}")


def _parse_record(block: str, pool: list[str]) -> dict[str, Any]:
    s = block.strip()
    if not (s.startswith("{") and s.endswith("}")):
        raise SystemExit(f"Expected record table, got: {s[:60]!r}")
    row: dict[str, Any] = {}
    for entry in _split_top_level(s[1:-1]):
        eq = entry.find("=")
        if eq < 0:
            raise SystemExit(f"Expected key = value entry, got: {entry[:60]!r}")
        key = entry[:eq].strip()
        val_expr = entry[eq + 1 :].strip()
        row[key] = _eval_expr(val_expr, pool)
    return row


def parse_acvp_luau(text: str) -> dict[str, list[dict[str, Any]]]:
    if not text.startswith("--!strict\n"):
        raise SystemExit(f"{ACVP_OUT.name}: missing --!strict header")
    if ACVP_COMMIT not in "\n".join(text.splitlines()[:5]):
        raise SystemExit(f"{ACVP_OUT.name}: missing pinned ACVP commit {ACVP_COMMIT} in header")

    vec_body = _extract_brace_block(text, "local vectors: AcvpVectors = {")
    sections: dict[str, list[dict[str, Any]]] = {}
    for sec_entry in _split_top_level(vec_body):
        eq = sec_entry.find("=")
        if eq < 0:
            raise SystemExit(f"{ACVP_OUT.name}: malformed section {sec_entry[:60]!r}")
        sec_name = sec_entry[:eq].strip()
        sec_val = sec_entry[eq + 1 :].strip()
        if not (sec_val.startswith("{") and sec_val.endswith("}")):
            raise SystemExit(f"{ACVP_OUT.name}: malformed section table {sec_name!r}")
        rows = [_parse_record(rec, []) for rec in _split_top_level(sec_val[1:-1])]
        sections[sec_name] = rows
    return sections


def parse_wycheproof_luau(text: str) -> list[dict[str, Any]]:
    if not text.startswith("--!strict\n"):
        raise SystemExit(f"{WYCHEPROOF_OUT.name}: missing --!strict header")
    if WYCHEPROOF_COMMIT not in "\n".join(text.splitlines()[:5]):
        raise SystemExit(
            f"{WYCHEPROOF_OUT.name}: missing pinned Wycheproof commit {WYCHEPROOF_COMMIT} in header"
        )

    pool_body = _extract_brace_block(text, "local P: { string } = {")
    pool: list[str] = []
    for item in _split_top_level(pool_body):
        val = _eval_expr(item, pool)
        if not isinstance(val, str):
            raise SystemExit(f"{WYCHEPROOF_OUT.name}: non-string pool item: {item[:40]!r}")
        pool.append(val)

    vec_body = _extract_brace_block(text, "local vectors: { WycheproofMlDsaVector } = {")
    return [_parse_record(rec, pool) for rec in _split_top_level(vec_body)]


def check_hex(
    ctx: str,
    val: Any,
    expected_bytes: int | None = None,
    *,
    allow_empty: bool = False,
) -> None:
    if not isinstance(val, str) or len(val) % 2 != 0 or not HEX_RE.match(val):
        raise SystemExit(
            f"{ctx}: invalid lowercase hex string (len={len(val) if isinstance(val, str) else 'n/a'})"
        )
    if not allow_empty and len(val) == 0:
        raise SystemExit(f"{ctx}: unexpectedly empty hex string")
    if expected_bytes is not None and len(val) != expected_bytes * 2:
        raise SystemExit(f"{ctx}: expected {expected_bytes * 2} hex chars, got {len(val)}")


def validate_acvp_module(text: str) -> None:
    sections = parse_acvp_luau(text)
    if set(sections.keys()) != set(EXPECTED_ACVP_COUNTS.keys()):
        raise SystemExit(
            f"ACVP sections mismatch: {sorted(sections.keys())} != {sorted(EXPECTED_ACVP_COUNTS.keys())}"
        )

    for sec, expected_n in EXPECTED_ACVP_COUNTS.items():
        rows = sections[sec]
        if len(rows) != expected_n:
            raise SystemExit(f"ACVP {sec}: got {len(rows)} rows, expected {expected_n}")
        seen_sets: dict[int, int] = {44: 0, 65: 0, 87: 0}
        valid_counts = {True: 0, False: 0}
        iface_counts = {"external": 0, "internal": 0}
        det_counts = {True: 0, False: 0}

        for row in rows:
            ps = row.get("set")
            if ps not in FIPS204_SIZES:
                raise SystemExit(f"ACVP {sec}: invalid parameter set {ps!r}")
            seen_sets[ps] += 1
            sizes = FIPS204_SIZES[ps]
            ctx = f"ACVP {sec} set={ps} tcId={row.get('tcId')}"
            if not isinstance(row.get("tcId"), int):
                raise SystemExit(f"{ctx}: tcId is not int")

            if sec == "keyGen":
                if tuple(row.keys()) != ("set", "tcId", "seed", "pk", "sk"):
                    raise SystemExit(f"{ctx}: unexpected keys {tuple(row.keys())}")
                check_hex(f"{ctx}.seed", row["seed"], sizes["seed"])
                check_hex(f"{ctx}.pk", row["pk"], sizes["pk"])
                check_hex(f"{ctx}.sk", row["sk"], sizes["sk"])
            elif sec == "sigGen":
                iface = row.get("interface")
                if iface not in iface_counts:
                    raise SystemExit(f"{ctx}: invalid interface {iface!r}")
                iface_counts[iface] += 1
                det = row.get("deterministic")
                if not isinstance(det, bool):
                    raise SystemExit(f"{ctx}: deterministic is not bool")
                det_counts[det] += 1
                check_hex(f"{ctx}.sk", row["sk"], sizes["sk"])
                check_hex(f"{ctx}.message", row["message"], allow_empty=True)
                check_hex(f"{ctx}.signature", row["signature"], sizes["signature"])
                if iface == "external":
                    if "context" not in row:
                        raise SystemExit(f"{ctx}: external sigGen missing context")
                    check_hex(f"{ctx}.context", row["context"], allow_empty=True)
                    if len(row["context"]) // 2 > 255:
                        raise SystemExit(f"{ctx}: context > 255 bytes")
                else:
                    if "context" in row:
                        raise SystemExit(f"{ctx}: internal sigGen unexpectedly has context")
                if det:
                    if "rnd" in row:
                        raise SystemExit(f"{ctx}: deterministic sigGen unexpectedly has rnd")
                else:
                    if "rnd" not in row:
                        raise SystemExit(f"{ctx}: hedged sigGen missing rnd")
                    check_hex(f"{ctx}.rnd", row["rnd"], sizes["rnd"])
            elif sec == "sigVer":
                iface = row.get("interface")
                if iface not in iface_counts:
                    raise SystemExit(f"{ctx}: invalid interface {iface!r}")
                iface_counts[iface] += 1
                valid = row.get("valid")
                if not isinstance(valid, bool):
                    raise SystemExit(f"{ctx}: valid is not bool")
                valid_counts[valid] += 1
                check_hex(f"{ctx}.pk", row["pk"], sizes["pk"])
                check_hex(f"{ctx}.message", row["message"], allow_empty=True)
                check_hex(f"{ctx}.signature", row["signature"], sizes["signature"])
                if iface == "external":
                    if "context" not in row:
                        raise SystemExit(f"{ctx}: external sigVer missing context")
                    check_hex(f"{ctx}.context", row["context"], allow_empty=True)
                    if len(row["context"]) // 2 > 255:
                        raise SystemExit(f"{ctx}: context > 255 bytes")
                else:
                    if "context" in row:
                        raise SystemExit(f"{ctx}: internal sigVer unexpectedly has context")
                if not isinstance(row.get("reason"), str) or not row["reason"]:
                    raise SystemExit(f"{ctx}: missing reason")

        if any(v == 0 for v in seen_sets.values()):
            raise SystemExit(f"ACVP {sec}: missing parameter set coverage: {seen_sets}")
        if sec == "sigGen":
            if iface_counts != {"external": 12, "internal": 6}:
                raise SystemExit(f"ACVP sigGen interface breakdown mismatch: {iface_counts}")
            if det_counts != {True: 9, False: 9}:
                raise SystemExit(f"ACVP sigGen deterministic breakdown mismatch: {det_counts}")
        if sec == "sigVer":
            if valid_counts != {True: 6, False: 72}:
                raise SystemExit(f"ACVP sigVer valid/invalid breakdown mismatch: {valid_counts}")
            if iface_counts != {"external": 39, "internal": 39}:
                raise SystemExit(f"ACVP sigVer interface breakdown mismatch: {iface_counts}")


def validate_wycheproof_module(text: str) -> None:
    rows = parse_wycheproof_luau(text)
    expected_total = sum(e["kept"] for e in WYCHEPROOF_FILES)
    expected_invalid = sum(e["invalid"] for e in WYCHEPROOF_FILES)
    if len(rows) != expected_total:
        raise SystemExit(f"Wycheproof total rows mismatch: got {len(rows)}, expected {expected_total}")

    per_file_counts: dict[tuple[int, str], int] = {}
    per_file_invalid: dict[tuple[int, str], int] = {}
    invalid_count = 0
    rnd_count = 0

    for row in rows:
        ps = row.get("set")
        short = row.get("file")
        res = row.get("result")
        if ps not in FIPS204_SIZES:
            raise SystemExit(f"Wycheproof invalid set: {ps!r}")
        if short not in ("verify", "sign_seed", "sign_noseed"):
            raise SystemExit(f"Wycheproof invalid file tag: {short!r}")
        if res not in ("valid", "invalid", "acceptable"):
            raise SystemExit(f"Wycheproof invalid result: {res!r}")
        if not isinstance(row.get("id"), int) or not isinstance(row.get("flags"), str):
            raise SystemExit(f"Wycheproof malformed id/flags in {short} {ps}")

        per_file_counts[(ps, short)] = per_file_counts.get((ps, short), 0) + 1
        sizes = FIPS204_SIZES[ps]
        ctx = f"WP {short} set={ps} id={row['id']}"

        if "message" not in row:
            raise SystemExit(f"{ctx}: missing message")
        check_hex(f"{ctx}.message", row["message"], allow_empty=True)

        if "context" in row:
            check_hex(f"{ctx}.context", row["context"], allow_empty=True)
            if res == "valid" and len(row["context"]) // 2 > 255:
                raise SystemExit(f"{ctx}: valid test has context > 255 bytes")

        if "rnd" in row:
            rnd_count += 1
            check_hex(f"{ctx}.rnd", row["rnd"], sizes["rnd"])

        for f in ("pk", "sk", "seed", "signature"):
            if f in row:
                check_hex(
                    f"{ctx}.{f}",
                    row[f],
                    sizes[f] if res == "valid" else None,
                    allow_empty=(f == "seed" and res != "valid"),
                )

        if res == "valid":
            if short == "verify":
                for req in ("pk", "signature"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: valid verify missing {req}")
            elif short == "sign_seed":
                for req in ("seed", "pk", "signature"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: valid sign_seed missing {req}")
            elif short == "sign_noseed":
                for req in ("sk", "pk", "signature"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: valid sign_noseed missing {req}")
        else:
            invalid_count += 1
            per_file_invalid[(ps, short)] = per_file_invalid.get((ps, short), 0) + 1
            if short == "verify":
                for req in ("pk", "signature"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: invalid verify missing {req}")
            elif short in ("sign_seed", "sign_noseed"):
                if "signature" in row:
                    raise SystemExit(f"{ctx}: invalid {short} unexpectedly contains signature")

    for entry in WYCHEPROOF_FILES:
        key = (entry["set"], entry["short"])
        if per_file_counts.get(key, 0) != entry["kept"]:
            raise SystemExit(
                f"Wycheproof {entry['name']} count mismatch: got {per_file_counts.get(key, 0)}, expected {entry['kept']}"
            )
        if per_file_invalid.get(key, 0) != entry["invalid"]:
            raise SystemExit(
                f"Wycheproof {entry['name']} invalid count mismatch: got {per_file_invalid.get(key, 0)}, expected {entry['invalid']}"
            )
    if invalid_count != expected_invalid:
        raise SystemExit(f"Wycheproof expected all {expected_invalid} invalid cases, got {invalid_count}")
    if rnd_count != 6:
        raise SystemExit(f"Wycheproof expected 6 Randomized signing cases, got {rnd_count}")


def validate_provenance() -> None:
    acvp_md = ACVP_PROVENANCE.read_text(encoding="utf-8")
    if ACVP_COMMIT not in acvp_md or "mldsa_acvp.luau" not in acvp_md:
        raise SystemExit(f"{ACVP_PROVENANCE.relative_to(ROOT)} missing ML-DSA ACVP section/commit")
    for entry in ACVP_FILES:
        skipped = entry["skipped_prehash"] + entry["skipped_extmu"]
        for needle in (
            entry["rel_path"],
            entry["sha256"],
            str(entry["bytes"]),
            str(entry["tests"]),
            str(entry["kept"]),
            str(skipped),
        ):
            if needle not in acvp_md:
                raise SystemExit(
                    f"{ACVP_PROVENANCE.relative_to(ROOT)} missing {needle!r} for {entry['rel_path']}"
                )

    wp_md = WYCHEPROOF_PROVENANCE.read_text(encoding="utf-8")
    if WYCHEPROOF_COMMIT not in wp_md or "wycheproof_mldsa.luau" not in wp_md:
        raise SystemExit(f"{WYCHEPROOF_PROVENANCE.relative_to(ROOT)} missing ML-DSA Wycheproof section/commit")
    for entry in WYCHEPROOF_FILES:
        for needle in (
            entry["name"],
            entry["sha256"],
            str(entry["bytes"]),
            str(entry["tests"]),
            str(entry["kept"]),
            str(entry["skipped_extmu"]),
        ):
            if needle not in wp_md:
                raise SystemExit(
                    f"{WYCHEPROOF_PROVENANCE.relative_to(ROOT)} missing {needle!r} for {entry['name']}"
                )


def check() -> None:
    acvp_text = ACVP_OUT.read_text(encoding="utf-8")
    wp_text = WYCHEPROOF_OUT.read_text(encoding="utf-8")

    validate_acvp_module(acvp_text)
    validate_wycheproof_module(wp_text)
    validate_provenance()

    stylua = shutil.which("stylua")
    if stylua:
        subprocess.run([stylua, "--check", str(ACVP_OUT), str(WYCHEPROOF_OUT)], check=True)

    if all_cached():
        verify_cached_upstream()
        formatted = format_luau_files(
            {
                ACVP_OUT: render_acvp(),
                WYCHEPROOF_OUT: render_wycheproof(),
            }
        )
        stale = [
            path.name
            for path, expected in formatted.items()
            if path.read_text(encoding="utf-8") != expected
        ]
        if stale:
            raise SystemExit(f"ML-DSA vector modules do not match cached upstream JSON: {stale}")
        print(
            "ML-DSA vectors OK (offline validation + PROVENANCE + stylua + byte-for-byte regeneration from cache)"
        )
    else:
        print(
            "ML-DSA vectors OK (offline validation + PROVENANCE + stylua; upstream cache absent, skipped regen)"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="Download missing pinned upstream JSON files into build/mldsa-vectors/ before converting.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed Luau modules and PROVENANCE offline (+ byte-for-byte regen if cache exists).",
    )
    args = parser.parse_args()

    if args.check:
        check()
        return
    if args.fetch:
        fetch_upstream()
    write_outputs()


if __name__ == "__main__":
    main()
