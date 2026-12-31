"""Fetches, verifies, trims, and converts official ML-KEM test vectors to Luau modules.

Sources:
  1. NIST ACVP-Server (FIPS 203 ML-KEM keyGen + encapDecap)
     https://github.com/usnistgov/ACVP-Server @ 3adf0837732eab0f801b387692b2db2166687208
     -> tests/Spec/vectors/mlkem_acvp.luau
  2. C2SP/wycheproof v1 (12 ML-KEM suites: decaps, encaps, keygen_seed, semi_expanded_decaps)
     https://github.com/C2SP/wycheproof @ cb2308fa39a7451e03405ef4796d62dc9924d82d
     -> tests/Spec/vectors/wycheproof_mlkem.luau

Upstream JSON files are cached under build/mlkem-vectors/ (git-ignored) and verified
against pinned SHA-256 digests before conversion. Only the trimmed Luau modules are
committed so repository size stays within budget.

Usage (from repository root):
    python tools/convert_mlkem_vectors.py --fetch   # download missing upstream JSONs, verify, convert, stylua
    python tools/convert_mlkem_vectors.py           # verify cached JSONs, convert, stylua
    python tools/convert_mlkem_vectors.py --check   # offline gate: validate committed .luau + PROVENANCE (+ byte-for-byte regen if cache exists)
"""

from __future__ import annotations

import argparse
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
CACHE_DIR = ROOT / "build" / "mlkem-vectors"
VECTORS_DIR = ROOT / "tests" / "Spec" / "vectors"
ACVP_OUT = VECTORS_DIR / "mlkem_acvp.luau"
WYCHEPROOF_OUT = VECTORS_DIR / "wycheproof_mlkem.luau"
ACVP_PROVENANCE = VECTORS_DIR / "PROVENANCE.md"
WYCHEPROOF_PROVENANCE = VECTORS_DIR / "wycheproof" / "PROVENANCE.md"

ACVP_COMMIT = "3adf0837732eab0f801b387692b2db2166687208"
ACVP_BASE_URL = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP_COMMIT}/gen-val/json-files"

WYCHEPROOF_COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
WYCHEPROOF_BASE_URL = f"https://raw.githubusercontent.com/C2SP/wycheproof/{WYCHEPROOF_COMMIT}/testvectors_v1"

# Trimming constants (documented in PROVENANCE.md):
# - ACVP keyGen and encapsulation (25 valid AFT cases per parameter set): keep group index
#   0, 12, 24 (first, middle, last: idx % 12 == 0 or idx == n - 1). Keep ALL decapsulation,
#   encapsulationKeyCheck, and decapsulationKeyCheck cases.
ACVP_AFT_STEP = 12
# - Wycheproof: keep ALL result != "valid" (invalid/acceptable), ALL flagged tests, plus
#   unflagged valid tests at 0-based unflagged-valid index % 25 == 0 and the last unflagged
#   valid test of each testGroup.
WYCHEPROOF_VALID_STEP = 25

ACVP_FILES = [
    {
        "rel_path": "ML-KEM-keyGen-FIPS203/internalProjection.json",
        "local": "acvp/keygen_internalProjection.json",
        "bytes": 558841,
        "tests": 75,
        "kept": 9,
        "sha256": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    },
    {
        "rel_path": "ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "local": "acvp/encapDecap_internalProjection.json",
        "bytes": 1466549,
        "tests": 165,
        "kept": 99,
        "sha256": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
    },
]

WYCHEPROOF_FILES = [
    {
        "name": "mlkem_512_test.json",
        "short": "decaps",
        "set": 512,
        "bytes": 668135,
        "tests": 200,
        "kept": 56,
        "sha256": "18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20",
    },
    {
        "name": "mlkem_512_encaps_test.json",
        "short": "encaps",
        "set": 512,
        "bytes": 696597,
        "tests": 261,
        "kept": 135,
        "sha256": "85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c",
    },
    {
        "name": "mlkem_512_keygen_seed_test.json",
        "short": "keygen_seed",
        "set": 512,
        "bytes": 519888,
        "tests": 100,
        "kept": 5,
        "sha256": "877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85",
    },
    {
        "name": "mlkem_512_semi_expanded_decaps_test.json",
        "short": "semi_expanded",
        "set": 512,
        "bytes": 61508,
        "tests": 9,
        "kept": 9,
        "sha256": "bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14",
    },
    {
        "name": "mlkem_768_test.json",
        "short": "decaps",
        "set": 768,
        "bytes": 935838,
        "tests": 201,
        "kept": 57,
        "sha256": "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90",
    },
    {
        "name": "mlkem_768_encaps_test.json",
        "short": "encaps",
        "set": 768,
        "bytes": 987465,
        "tests": 265,
        "kept": 139,
        "sha256": "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713",
    },
    {
        "name": "mlkem_768_keygen_seed_test.json",
        "short": "keygen_seed",
        "set": 768,
        "bytes": 750288,
        "tests": 100,
        "kept": 5,
        "sha256": "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4",
    },
    {
        "name": "mlkem_768_semi_expanded_decaps_test.json",
        "short": "semi_expanded",
        "set": 768,
        "bytes": 88008,
        "tests": 9,
        "kept": 9,
        "sha256": "e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a",
    },
    {
        "name": "mlkem_1024_test.json",
        "short": "decaps",
        "set": 1024,
        "bytes": 1269556,
        "tests": 202,
        "kept": 58,
        "sha256": "17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a",
    },
    {
        "name": "mlkem_1024_encaps_test.json",
        "short": "encaps",
        "set": 1024,
        "bytes": 1323251,
        "tests": 269,
        "kept": 143,
        "sha256": "da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e",
    },
    {
        "name": "mlkem_1024_keygen_seed_test.json",
        "short": "keygen_seed",
        "set": 1024,
        "bytes": 980689,
        "tests": 100,
        "kept": 5,
        "sha256": "cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5",
    },
    {
        "name": "mlkem_1024_semi_expanded_decaps_test.json",
        "short": "semi_expanded",
        "set": 1024,
        "bytes": 117386,
        "tests": 9,
        "kept": 9,
        "sha256": "a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c",
    },
]

# Expected FIPS 203 byte lengths per parameter set (hex length = 2 * bytes).
FIPS203_SIZES: dict[int, dict[str, int]] = {
    512: {"ek": 800, "dk": 1632, "c": 768, "d": 32, "z": 32, "m": 32, "k": 32, "seed": 64},
    768: {"ek": 1184, "dk": 2400, "c": 1088, "d": 32, "z": 32, "m": 32, "k": 32, "seed": 64},
    1024: {"ek": 1568, "dk": 3168, "c": 1568, "d": 32, "z": 32, "m": 32, "k": 32, "seed": 64},
}

EXPECTED_ACVP_COUNTS: dict[str, int] = {
    "keyGen": 9,
    "encap": 9,
    "decap": 30,
    "encapKeyCheck": 30,
    "decapKeyCheck": 30,
}

HEX_RE = re.compile(r"^[0-9a-f]+$")


def q(s: str) -> str:
    return json.dumps(s)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    ed = json.loads(acvp_cache_path(ACVP_FILES[1]).read_text(encoding="utf-8"))

    sections: dict[str, list[dict[str, Any]]] = {
        "keyGen": [],
        "encap": [],
        "decap": [],
        "encapKeyCheck": [],
        "decapKeyCheck": [],
    }

    kg_total = 0
    for g in kg["testGroups"]:
        ps = int(g["parameterSet"].split("-")[-1])
        tests = g["tests"]
        kg_total += len(tests)
        for idx, t in enumerate(tests):
            if idx % ACVP_AFT_STEP == 0 or idx == len(tests) - 1:
                sections["keyGen"].append(
                    {
                        "set": ps,
                        "tcId": t["tcId"],
                        "d": t["d"].lower(),
                        "z": t["z"].lower(),
                        "ek": t["ek"].lower(),
                        "dk": t["dk"].lower(),
                    }
                )
    if kg_total != ACVP_FILES[0]["tests"]:
        raise SystemExit(f"ACVP keyGen upstream count mismatch: {kg_total} != {ACVP_FILES[0]['tests']}")

    ed_total = 0
    for g in ed["testGroups"]:
        ps = int(g["parameterSet"].split("-")[-1])
        fn = g["function"]
        tests = g["tests"]
        ed_total += len(tests)
        if fn == "encapsulation":
            for idx, t in enumerate(tests):
                if idx % ACVP_AFT_STEP == 0 or idx == len(tests) - 1:
                    sections["encap"].append(
                        {
                            "set": ps,
                            "tcId": t["tcId"],
                            "ek": t["ek"].lower(),
                            "m": t["m"].lower(),
                            "c": t["c"].lower(),
                            "k": t["k"].lower(),
                        }
                    )
        elif fn == "decapsulation":
            for t in tests:
                sections["decap"].append(
                    {
                        "set": ps,
                        "tcId": t["tcId"],
                        "dk": t["dk"].lower(),
                        "c": t["c"].lower(),
                        "k": t["k"].lower(),
                    }
                )
        elif fn == "encapsulationKeyCheck":
            for t in tests:
                sections["encapKeyCheck"].append(
                    {
                        "set": ps,
                        "tcId": t["tcId"],
                        "ek": t["ek"].lower(),
                        "valid": bool(t["testPassed"]),
                    }
                )
        elif fn == "decapsulationKeyCheck":
            for t in tests:
                sections["decapKeyCheck"].append(
                    {
                        "set": ps,
                        "tcId": t["tcId"],
                        "dk": t["dk"].lower(),
                        "valid": bool(t["testPassed"]),
                    }
                )
        else:
            raise SystemExit(f"Unexpected ACVP encapDecap function: {fn!r}")
    if ed_total != ACVP_FILES[1]["tests"]:
        raise SystemExit(f"ACVP encapDecap upstream count mismatch: {ed_total} != {ACVP_FILES[1]['tests']}")

    lines = [
        "--!strict",
        "-- Generated by tools/convert_mlkem_vectors.py from usnistgov/ACVP-Server",
        f"-- commit {ACVP_COMMIT}. Do not edit by hand.",
        "-- See tests/Spec/vectors/PROVENANCE.md for upstream SHA-256 hashes and trimming rules.",
        "",
        "export type KeyGenVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\td: string,",
        "\tz: string,",
        "\tek: string,",
        "\tdk: string,",
        "}",
        "",
        "export type EncapVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\tek: string,",
        "\tm: string,",
        "\tc: string,",
        "\tk: string,",
        "}",
        "",
        "export type DecapVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\tdk: string,",
        "\tc: string,",
        "\tk: string,",
        "}",
        "",
        "export type EncapKeyCheckVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\tek: string,",
        "\tvalid: boolean,",
        "}",
        "",
        "export type DecapKeyCheckVector = {",
        "\tset: number,",
        "\ttcId: number,",
        "\tdk: string,",
        "\tvalid: boolean,",
        "}",
        "",
        "export type AcvpVectors = {",
        "\tkeyGen: { KeyGenVector },",
        "\tencap: { EncapVector },",
        "\tdecap: { DecapVector },",
        "\tencapKeyCheck: { EncapKeyCheckVector },",
        "\tdecapKeyCheck: { DecapKeyCheckVector },",
        "}",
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
                else:
                    parts.append(f"{k} = {q(v)}")
            lines.append("\t\t{ " + ", ".join(parts) + " },")
        lines.append("\t},")
    lines.append("}")
    lines.append("")
    lines.append("return vectors")
    return "\n".join(lines) + "\n"


def render_wycheproof() -> str:
    rows: list[dict[str, Any]] = []
    for entry in WYCHEPROOF_FILES:
        data = json.loads(wp_cache_path(entry).read_text(encoding="utf-8"))
        ps = entry["set"]
        short = entry["short"]
        up_count = 0
        kept_count = 0
        for g in data["testGroups"]:
            tests = g["tests"]
            up_count += len(tests)
            unflagged_valid_indices = [
                i for i, t in enumerate(tests) if t["result"] == "valid" and not t.get("flags")
            ]
            last_uv = unflagged_valid_indices[-1] if unflagged_valid_indices else -1
            uv_pos = {idx: pos for pos, idx in enumerate(unflagged_valid_indices)}

            for i, t in enumerate(tests):
                keep = (
                    t["result"] != "valid"
                    or bool(t.get("flags"))
                    or (i in uv_pos and (uv_pos[i] % WYCHEPROOF_VALID_STEP == 0 or i == last_uv))
                )
                if not keep:
                    continue
                kept_count += 1
                row: dict[str, Any] = {
                    "set": ps,
                    "file": short,
                    "id": t["tcId"],
                    "result": t["result"],
                    "flags": ",".join(t.get("flags", [])),
                }
                for src_key, dst_key in (
                    ("seed", "seed"),
                    ("ek", "ek"),
                    ("dk", "dk"),
                    ("m", "m"),
                    ("c", "c"),
                    ("K", "k"),
                ):
                    val = t.get(src_key, "")
                    if not val:
                        continue
                    # Omit redundant ek on semi_expanded (embedded verbatim inside dk) and
                    # on invalid decaps cases (decaps rejects length before ek is needed).
                    if dst_key == "ek" and (
                        short == "semi_expanded" or (short == "decaps" and t["result"] != "valid")
                    ):
                        continue
                    row[dst_key] = val.lower()
                rows.append(row)

        if up_count != entry["tests"]:
            raise SystemExit(f"{entry['name']} upstream count mismatch: {up_count} != {entry['tests']}")
        if kept_count != entry["kept"]:
            raise SystemExit(f"{entry['name']} kept count mismatch: {kept_count} != {entry['kept']}")

    lines = [
        "--!strict",
        "-- Generated by tools/convert_mlkem_vectors.py from C2SP/wycheproof v1",
        f"-- commit {WYCHEPROOF_COMMIT}. Do not edit by hand.",
        "-- See tests/Spec/vectors/wycheproof/PROVENANCE.md for upstream SHA-256 hashes and trimming rules.",
        "--",
        "-- Key format notes:",
        "--   * decaps / keygen_seed: `seed` is the 64-byte FIPS 203 (d || z) seed (or malformed length on invalid tests).",
        "--   * semi_expanded: `dk` is the standard FIPS 203 full decapsulation key (dk_PKE || ek_PKE || H(ek) || z,",
        "--     1632 / 2400 / 3168 bytes; called 'semi-expanded' by Wycheproof vs. 64-byte seed). `ek` is omitted here",
        "--     because it is embedded verbatim inside `dk` at bytes [384*k .. 768*k+32).",
        "--   * Empty upstream fields on invalid tests (e.g. c/K on invalid encaps, K on invalid decaps) are omitted (nil).",
        "",
        "export type WycheproofMlKemVector = {",
        "\tset: number,",
        "\tfile: string,",
        "\tid: number,",
        "\tresult: string,",
        "\tflags: string,",
        "\tseed: string?,",
        "\tek: string?,",
        "\tdk: string?,",
        "\tm: string?,",
        "\tc: string?,",
        "\tk: string?,",
        "}",
        "",
        "local vectors: { WycheproofMlKemVector } = {",
    ]
    for row in rows:
        parts = []
        for k, v in row.items():
            if isinstance(v, int):
                parts.append(f"{k} = {v}")
            else:
                parts.append(f"{k} = {q(v)}")
        lines.append("\t{ " + ", ".join(parts) + " },")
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
# Offline parser and validator for --check
# ---------------------------------------------------------------------------

FIELD_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(true|false|\d+|"[^"]*"),\s*$')
SECTION_START_RE = re.compile(r"^\t(keyGen|encap|decap|encapKeyCheck|decapKeyCheck) = \{\s*$")


def _parse_val(raw: str) -> Any:
    if raw == "true":
        return True
    if raw == "false":
        return False
    if raw.startswith('"'):
        return json.loads(raw)
    return int(raw)


def parse_acvp_luau(text: str) -> dict[str, list[dict[str, Any]]]:
    if not text.startswith("--!strict\n"):
        raise SystemExit(f"{ACVP_OUT.name}: missing --!strict header")
    if ACVP_COMMIT not in text.splitlines()[:5]:
        # check substring in header
        if ACVP_COMMIT not in "\n".join(text.splitlines()[:5]):
            raise SystemExit(f"{ACVP_OUT.name}: missing pinned ACVP commit {ACVP_COMMIT} in header")

    sections: dict[str, list[dict[str, Any]]] = {}
    cur_section: str | None = None
    cur_row: dict[str, Any] | None = None

    for lineno, line in enumerate(text.splitlines(), 1):
        m_sec = SECTION_START_RE.match(line)
        if m_sec:
            cur_section = m_sec.group(1)
            sections[cur_section] = []
            continue
        if cur_section is None:
            continue
        if line == "\t},":
            cur_section = None
            continue
        if line == "\t\t{":
            cur_row = {}
            continue
        if line == "\t\t},":
            if cur_row is None:
                raise SystemExit(f"{ACVP_OUT.name}:{lineno}: unexpected closing brace")
            sections[cur_section].append(cur_row)
            cur_row = None
            continue
        if cur_row is not None:
            m_f = FIELD_RE.match(line)
            if not m_f:
                raise SystemExit(f"{ACVP_OUT.name}:{lineno}: unexpected field line: {line!r}")
            cur_row[m_f.group(1)] = _parse_val(m_f.group(2))

    return sections


def parse_wycheproof_luau(text: str) -> list[dict[str, Any]]:
    if not text.startswith("--!strict\n"):
        raise SystemExit(f"{WYCHEPROOF_OUT.name}: missing --!strict header")
    if WYCHEPROOF_COMMIT not in "\n".join(text.splitlines()[:5]):
        raise SystemExit(f"{WYCHEPROOF_OUT.name}: missing pinned Wycheproof commit {WYCHEPROOF_COMMIT} in header")

    rows: list[dict[str, Any]] = []
    in_list = False
    cur_row: dict[str, Any] | None = None

    for lineno, line in enumerate(text.splitlines(), 1):
        if line == "local vectors: { WycheproofMlKemVector } = {":
            in_list = True
            continue
        if not in_list:
            continue
        if line == "}":
            in_list = False
            break
        if line == "\t{":
            cur_row = {}
            continue
        if line == "\t},":
            if cur_row is None:
                raise SystemExit(f"{WYCHEPROOF_OUT.name}:{lineno}: unexpected closing brace")
            rows.append(cur_row)
            cur_row = None
            continue
        if cur_row is not None:
            m_f = FIELD_RE.match(line)
            if not m_f:
                raise SystemExit(f"{WYCHEPROOF_OUT.name}:{lineno}: unexpected field line: {line!r}")
            cur_row[m_f.group(1)] = _parse_val(m_f.group(2))

    return rows


def check_hex(ctx: str, val: str, expected_bytes: int | None = None) -> None:
    if not isinstance(val, str) or not val or len(val) % 2 != 0 or not HEX_RE.match(val):
        raise SystemExit(f"{ctx}: invalid lowercase hex string (len={len(val) if isinstance(val, str) else 'n/a'})")
    if expected_bytes is not None and len(val) != expected_bytes * 2:
        raise SystemExit(f"{ctx}: expected {expected_bytes * 2} hex chars, got {len(val)}")


def validate_acvp_module(text: str) -> None:
    sections = parse_acvp_luau(text)
    if set(sections.keys()) != set(EXPECTED_ACVP_COUNTS.keys()):
        raise SystemExit(f"ACVP sections mismatch: {sorted(sections.keys())} != {sorted(EXPECTED_ACVP_COUNTS.keys())}")

    required_fields = {
        "keyGen": ("set", "tcId", "d", "z", "ek", "dk"),
        "encap": ("set", "tcId", "ek", "m", "c", "k"),
        "decap": ("set", "tcId", "dk", "c", "k"),
        "encapKeyCheck": ("set", "tcId", "ek", "valid"),
        "decapKeyCheck": ("set", "tcId", "dk", "valid"),
    }

    for sec, expected_n in EXPECTED_ACVP_COUNTS.items():
        rows = sections[sec]
        if len(rows) != expected_n:
            raise SystemExit(f"ACVP {sec}: got {len(rows)} rows, expected {expected_n}")
        seen_sets: dict[int, int] = {512: 0, 768: 0, 1024: 0}
        valid_counts = {True: 0, False: 0}
        for row in rows:
            if tuple(row.keys()) != required_fields[sec]:
                raise SystemExit(f"ACVP {sec} tcId={row.get('tcId')}: unexpected keys {tuple(row.keys())}")
            ps = row["set"]
            if ps not in FIPS203_SIZES:
                raise SystemExit(f"ACVP {sec}: invalid parameter set {ps}")
            seen_sets[ps] += 1
            sizes = FIPS203_SIZES[ps]
            for f in ("d", "z", "ek", "dk", "m", "c", "k"):
                if f in row:
                    check_hex(f"ACVP {sec} set={ps} tcId={row['tcId']} .{f}", row[f], sizes[f])
            if "valid" in row:
                if not isinstance(row["valid"], bool):
                    raise SystemExit(f"ACVP {sec} tcId={row['tcId']}: valid is not boolean")
                valid_counts[row["valid"]] += 1
        if any(v == 0 for v in seen_sets.values()):
            raise SystemExit(f"ACVP {sec}: missing parameter set coverage: {seen_sets}")
        if sec in ("encapKeyCheck", "decapKeyCheck") and (valid_counts[True] != 15 or valid_counts[False] != 15):
            raise SystemExit(f"ACVP {sec}: expected 15 valid + 15 invalid, got {valid_counts}")


def validate_wycheproof_module(text: str) -> None:
    rows = parse_wycheproof_luau(text)
    expected_total = sum(e["kept"] for e in WYCHEPROOF_FILES)
    if len(rows) != expected_total:
        raise SystemExit(f"Wycheproof total rows mismatch: got {len(rows)}, expected {expected_total}")

    per_file_counts: dict[tuple[int, str], int] = {}
    invalid_count = 0
    for row in rows:
        ps = row.get("set")
        short = row.get("file")
        res = row.get("result")
        if ps not in FIPS203_SIZES:
            raise SystemExit(f"Wycheproof invalid set: {ps}")
        if short not in ("decaps", "encaps", "keygen_seed", "semi_expanded"):
            raise SystemExit(f"Wycheproof invalid file tag: {short!r}")
        if res not in ("valid", "invalid", "acceptable"):
            raise SystemExit(f"Wycheproof invalid result: {res!r}")
        if not isinstance(row.get("id"), int) or not isinstance(row.get("flags"), str):
            raise SystemExit(f"Wycheproof malformed id/flags in {short} {ps}")

        per_file_counts[(ps, short)] = per_file_counts.get((ps, short), 0) + 1
        sizes = FIPS203_SIZES[ps]
        ctx = f"WP {short} set={ps} id={row['id']}"

        # Validate hex syntax on all present hex fields
        for f in ("seed", "ek", "dk", "m", "c", "k"):
            if f in row:
                check_hex(f"{ctx}.{f}", row[f], sizes[f] if res == "valid" else None)

        if res == "valid":
            if short == "decaps":
                for req in ("seed", "ek", "c", "k"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: valid decaps missing {req}")
            elif short == "encaps":
                for req in ("ek", "m", "c", "k"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: valid encaps missing {req}")
            elif short == "keygen_seed":
                for req in ("seed", "ek", "dk"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: valid keygen_seed missing {req}")
            elif short == "semi_expanded":
                for req in ("dk", "c", "k"):
                    if req not in row:
                        raise SystemExit(f"{ctx}: valid semi_expanded missing {req}")
        else:
            invalid_count += 1
            if "k" in row:
                raise SystemExit(f"{ctx}: invalid test unexpectedly contains k")

    for entry in WYCHEPROOF_FILES:
        got = per_file_counts.get((entry["set"], entry["short"]), 0)
        if got != entry["kept"]:
            raise SystemExit(
                f"Wycheproof {entry['name']} count mismatch: got {got}, expected {entry['kept']}"
            )
    if invalid_count != 534:
        raise SystemExit(f"Wycheproof expected all 534 invalid cases, got {invalid_count}")


def validate_provenance() -> None:
    acvp_md = ACVP_PROVENANCE.read_text(encoding="utf-8")
    if ACVP_COMMIT not in acvp_md:
        raise SystemExit(f"{ACVP_PROVENANCE.relative_to(ROOT)} missing ACVP commit {ACVP_COMMIT}")
    for entry in ACVP_FILES:
        for needle in (entry["sha256"], str(entry["bytes"]), str(entry["tests"]), str(entry["kept"])):
            if needle not in acvp_md:
                raise SystemExit(
                    f"{ACVP_PROVENANCE.relative_to(ROOT)} missing {needle!r} for {entry['rel_path']}"
                )

    wp_md = WYCHEPROOF_PROVENANCE.read_text(encoding="utf-8")
    if WYCHEPROOF_COMMIT not in wp_md:
        raise SystemExit(f"{WYCHEPROOF_PROVENANCE.relative_to(ROOT)} missing Wycheproof commit {WYCHEPROOF_COMMIT}")
    for entry in WYCHEPROOF_FILES:
        for needle in (entry["name"], entry["sha256"], str(entry["bytes"]), str(entry["tests"]), str(entry["kept"])):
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
            raise SystemExit(f"ML-KEM vector modules do not match cached upstream JSON: {stale}")
        print(
            "ML-KEM vectors OK (offline validation + PROVENANCE + stylua + byte-for-byte regeneration from cache)"
        )
    else:
        print(
            "ML-KEM vectors OK (offline validation + PROVENANCE + stylua; upstream cache absent, skipped regen)"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="Download missing pinned upstream JSON files into build/mlkem-vectors/ before converting.",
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
