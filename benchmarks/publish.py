"""Builds the published benchmark data from accepted compare.luau runs:

    python benchmarks/publish.py           write results/published.csv and published.meta.json
    python benchmarks/publish.py --check   fail if either file differs from what this writes

The documentation site reads only these two files. Each row combines Munire and the reference
on one platform, mode, operation and size across the accepted runs, with report.py's median of
medians, spread and noise rule. The accepted runs are listed below. To publish new results, add
their files here, run this, and say in their environment note why they were accepted.
"""

import csv
import io
import json
import pathlib
import sys

from report import REFERENCE, combine, compare, rows

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = "benchmarks/results"
CSV_OUT = f"{RESULTS}/published.csv"
META_OUT = f"{RESULTS}/published.meta.json"

PLATFORMS = {
    "windows-x64": {
        "label": "Windows x64",
        "cpu": "Intel Core i7-12700F, pinned to its performance cores",
        "os": "Windows 11 Home (build 26300), High performance power plan",
        "runtime": "Standalone Luau 0.751.0 at -O2",
        "commit": "6628d91217203dbfd596286f28564fa088575366",
        "date": "2026-12-31",
        "method": (
            "Three fresh processes per mode, each with 15 rotated rounds of at least 100 ms per "
            "library, through benchmarks/pinned.ps1 (Pass 15). PBKDF2 has no reference "
            "counterpart and Pass 15 did not change it; its rows are still the separate runs of "
            "the mac group at f76a4cd, three processes per mode."
        ),
        "files": {
            "native": [f"{RESULTS}/pass15-x64-native-{n}.csv" for n in (1, 2, 3)]
            + [(f"{RESULTS}/luau751-x64-mac-native-{n}.csv", "PBKDF2") for n in (1, 2, 3)],
            "interpreted": [f"{RESULTS}/pass15-x64-interpreted-{n}.csv" for n in (1, 2, 3)]
            + [(f"{RESULTS}/luau751-x64-mac-interp-{n}.csv", "PBKDF2") for n in (1, 2, 3)],
        },
        "environment": [f"{RESULTS}/pass15-x64-env.txt", f"{RESULTS}/luau751-x64-env.txt"],
    },
    "macos-arm64": {
        "label": "Apple Silicon (arm64)",
        "cpu": "Apple M1 (4 performance and 4 efficiency cores)",
        "os": "macOS 26.6.2, on battery",
        "runtime": "Standalone Luau 0.748.0 at -O2, native arm64",
        "commit": "22db2c57bb35e6c926405ad2f7ff42e20c7c0f4f",
        "date": "2026-12-29",
        "method": (
            "Three fresh processes per mode, each with 15 rotated rounds of at least 60 ms per "
            "library, through benchmarks/run_macos.sh. macOS cannot pin a process to its "
            "performance cores. This is an older Luau and an earlier commit than on Windows x64; "
            "the timed algorithms are the same."
        ),
        "files": {
            "native": [f"{RESULTS}/pass14-macos-arm64-final-native-{n}.csv" for n in (1, 2, 3)]
            + [f"{RESULTS}/pass14-macos-arm64-pbkdf2-native.csv"],
            "interpreted": [f"{RESULTS}/pass14-macos-arm64-final-interp-{n}.csv" for n in (1, 2, 3)]
            + [f"{RESULTS}/pass14-macos-arm64-pbkdf2-interp.csv"],
        },
        "environment": [f"{RESULTS}/pass14-macos-arm64-final-env.txt"],
    },
}

REFERENCE_INFO = {
    "name": REFERENCE,
    "version": "6.1.0",
    "url": "https://github.com/daily3014/rbx-cryptography/tree/ed9e39370bbe58413f7ed8cf1d0957f66cd6f937",
}

UNITS = {
    "throughput": "MiB/s (bytes / 1048576 / seconds per call), higher is better",
    "latency": "time per call, lower is better",
    "lead": "the reference's time over Munire's: above 1 favours Munire",
}

NOTES = [
    "Two libraries tie when their medians are within 3%, or when the difference is smaller than "
    "the spread of either: the larger half interquartile range within a run, or half the range of "
    "the medians between runs, both relative to the median.",
    "Every library must give the same bytes before it is timed. Ciphers include key setup, use a "
    "new nonce for each call and have no associated data.",
    "Nothing here measures Roblox or its EncodingService. Do not compare Windows x64 results with "
    "Apple Silicon ones.",
]

# First match wins, so PBKDF2-HMAC is a key derivation and not a MAC.
GROUPS = (
    ("CSPRNG", "random"),
    ("HKDF", "kdf"),
    ("PBKDF2", "kdf"),
    ("BLAKE3 derive key", "kdf"),
    ("HMAC", "mac"),
    ("BLAKE3 keyed", "mac"),
    ("Ed25519", "curve"),
    ("X25519", "curve"),
    ("ChaCha20", "aead"),
    ("AES", "aead"),
    ("encrypt", "envelope"),
    ("decrypt", "envelope"),
    ("base64", "encoding"),
    ("unbase64", "encoding"),
    ("SHA", "hash"),
    ("BLAKE", "hash"),
)

MODES = ("native", "interpreted")
HEADER = [
    "platform", "mode", "group", "operation", "bytes", "metric", "munire_ns", "munire_spread",
    "reference_ns", "reference_spread", "lead", "verdict", "runs", "source",
]


def group_of(operation):
    for prefix, group in GROUPS:
        if operation.startswith(prefix) or prefix in operation.split(" ")[0]:
            return group
    raise ValueError(f"no group for {operation!r}; add one to GROUPS")


def split(entry):
    """A file entry is a path, or a path and the prefix of the only operations taken from it."""
    return entry if isinstance(entry, tuple) else (entry, "")


def collect(entries):
    """Each case's runs per library, in first-seen order, with the files it came from."""
    cases, sources = {}, {}
    for entry in entries:
        path, prefix = split(entry)
        for row in rows(ROOT / path):
            if row["library"] not in ("munire", REFERENCE) or not row["operation"].startswith(prefix):
                continue
            key = row["operation"], int(row["bytes"]) if row["bytes"] else None
            median = float(row["median_ns"])
            spread = (float(row["q3_ns"]) - float(row["q1_ns"])) / 2 / median
            cases.setdefault(key, {}).setdefault(row["library"], []).append((median, spread))
            if row["library"] == "munire":
                sources.setdefault(key, [])
                if path not in sources[key]:
                    sources[key].append(path)
    return cases, sources


def number(value, places):
    return f"{value:.{places}f}"


def build():
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(HEADER)
    meta_platforms = {}
    for platform, info in PLATFORMS.items():
        files = []
        for mode in MODES:
            entries = info["files"][mode]
            files += [split(entry)[0] for entry in entries]
            cases, sources = collect(entries)
            for (operation, size), libraries in cases.items():
                if "munire" not in libraries:
                    raise ValueError(f"{platform} {mode} {operation} {size}: no munire rows")
                ours = combine(libraries["munire"])
                theirs = combine(libraries[REFERENCE]) if REFERENCE in libraries else None
                lead, verdict = compare(ours, theirs) if theirs else (None, "")
                writer.writerow([
                    platform,
                    mode,
                    group_of(operation),
                    operation,
                    "" if size is None else size,
                    "throughput" if size and size >= 64 else "latency",
                    number(ours[0], 1),
                    number(ours[1], 4),
                    "" if theirs is None else number(theirs[0], 1),
                    "" if theirs is None else number(theirs[1], 4),
                    "" if lead is None else number(lead, 4),
                    verdict,
                    len(libraries["munire"]),
                    ";".join(sources[operation, size]),
                ])
        meta_platforms[platform] = {
            key: value for key, value in info.items() if key not in ("files", "environment")
        } | {"files": files + info["environment"]}
    meta = {
        "generated_by": "benchmarks/publish.py",
        "reference": REFERENCE_INFO,
        "platforms": meta_platforms,
        "units": UNITS,
        "notes": NOTES,
    }
    return out.getvalue(), json.dumps(meta, indent=2, ensure_ascii=False) + "\n"


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        sys.exit("usage: python benchmarks/publish.py [--check]")
    for info in PLATFORMS.values():
        for entry in [*info["files"]["native"], *info["files"]["interpreted"], *info["environment"]]:
            path = split(entry)[0]
            if not (ROOT / path).is_file():
                sys.exit(f"missing accepted input: {path}")
    table, meta = build()
    outputs = {CSV_OUT: table, META_OUT: meta}
    if check:
        stale = [path for path, text in outputs.items()
                 if not (ROOT / path).is_file() or (ROOT / path).read_text(encoding="utf-8") != text]
        if stale:
            sys.exit(f"out of date: {', '.join(stale)}; run python benchmarks/publish.py")
        print(f"published benchmark data is current ({table.count(chr(10)) - 1} rows)")
        return
    for path, text in outputs.items():
        (ROOT / path).write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {CSV_OUT} ({table.count(chr(10)) - 1} rows) and {META_OUT}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
