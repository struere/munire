"""Measure Munire import costs in fresh standalone Luau processes."""

import argparse
import csv
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parent.parent
BASE = "0d7b65d"
CONFIGURATIONS = ("original", "full", "lite")
MODES = {"native": ("--codegen",), "interpreted": ()}
HEADER = ("configuration", "mode", "launch", "order_position", "metric", "value", "unit")


def run(configuration, mode, action, snapshot, *sealed):
    command = [
        "luau", *MODES[mode], "-O2", "benchmarks/startup.luau", "-a",
        configuration, action, snapshot, *sealed,
    ]
    return subprocess.check_output(command, cwd=ROOT, encoding="ascii").splitlines()


def probe(configuration, mode, snapshot, *sealed):
    rows = dict(line.split("=", 1) for line in run(configuration, mode, "check", snapshot, *sealed))
    ciphertext = rows.pop("sealed")
    outputs = {name: bytes.fromhex(value) for name, value in rows.items()}
    if len(outputs) != 5 or not bytes.fromhex(ciphertext):
        raise ValueError(f"{configuration}/{mode} did not produce all preflight outputs")
    return ciphertext, outputs


def preflight(snapshot):
    original_seal, expected = probe("original", "interpreted", snapshot)
    seals = [original_seal]
    for mode in MODES:
        for configuration in CONFIGURATIONS:
            if (configuration, mode) == ("original", "interpreted"):
                continue
            seal, outputs = probe(configuration, mode, snapshot, original_seal)
            for name in expected.keys() | outputs.keys():
                if outputs.get(name) != expected.get(name):
                    raise ValueError(f"{configuration}/{mode}: preflight {name} differs from original")
            seals.append(seal)
    probe("original", "interpreted", snapshot, *seals)
    print("Preflight passed for all six configuration/mode pairs, including cross-opening envelopes.", flush=True)
    return {
        "load": "ms", "heap_loaded": "KiB", "first_workload": "us", "heap_first": "KiB",
        **{f"warm_{name}": "us/call" for name in expected},
    }


def measure(snapshot, launches, metrics):
    rows = []
    for launch in range(launches):
        modes = list(MODES)
        if launch % 2:
            modes.reverse()
        for mode in modes:
            offset = (launch + (mode == "interpreted")) % len(CONFIGURATIONS)
            order = CONFIGURATIONS[offset:] + CONFIGURATIONS[:offset]
            for position, configuration in enumerate(order, start=1):
                seen = set()
                for line in run(configuration, mode, "time", snapshot):
                    metric, number, unit = line.split(",")
                    value = float(number)
                    if metric in seen or metrics.get(metric) != unit or not math.isfinite(value) or value < 0:
                        raise ValueError(f"{configuration}/{mode}: invalid metric row {line!r}")
                    seen.add(metric)
                    rows.append((configuration, mode, launch + 1, position, metric, value, unit))
                if seen != metrics.keys():
                    raise ValueError(f"{configuration}/{mode}: missing metrics {sorted(metrics.keys() - seen)}")
    return rows


def summary(rows, metrics):
    results = {}
    for configuration, mode, _, _, metric, value, _ in rows:
        results.setdefault((mode, metric, configuration), []).append(value)
    for mode in MODES:
        print(f"\n{mode}   median [Q1, Q3] (ratio to original)")
        print(f"{'metric':29}{'unit':9}" + "".join(f"  {name:>36}" for name in CONFIGURATIONS))
        for metric, unit in metrics.items():
            baseline = statistics.median(results[mode, metric, "original"])
            cells = []
            for configuration in CONFIGURATIONS:
                values = results[mode, metric, configuration]
                median = statistics.median(values)
                low, _, high = (
                    statistics.quantiles(values, method="inclusive") if len(values) > 1 else [median] * 3
                )
                ratio = f"{median / baseline:.3f}x" if baseline else "n/a"
                cells.append(f"{median:.3f} [{low:.3f}, {high:.3f}] ({ratio})")
            print(f"{metric:29}{unit:9}" + "".join(f"  {cell:>36}" for cell in cells))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launches", type=int, default=8, help="launches per configuration and mode (default: 8)")
    parser.add_argument("--output", required=True, help="CSV filename under benchmarks/results/")
    parser.add_argument("--base", default=BASE, help=f"commit for the original import (default: {BASE})")
    args = parser.parse_args()
    if os.name == "nt" and not os.environ.get("MUNIRE_PINNED"):
        parser.error("Run through benchmarks/pinned.ps1")
    if args.launches < 1:
        parser.error("--launches must be positive")
    if not args.output.endswith(".csv") or any(character in args.output for character in "/\\:"):
        parser.error("--output must be a .csv filename")

    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="startup-", dir=build) as folder:
        archive = Path(folder) / "original.zip"
        subprocess.run(
            ["git", "archive", "--format=zip", f"--output={archive}", args.base, "src"], cwd=ROOT, check=True
        )
        with ZipFile(archive) as snapshot:
            snapshot.extractall(folder)
        archive.unlink()
        original = "../" + (Path(folder) / "src").relative_to(ROOT).as_posix()
        metrics = preflight(original)
        rows = measure(original, args.launches, metrics)

    output = ROOT / "benchmarks" / "results" / args.output
    output.parent.mkdir(exist_ok=True)
    with output.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(HEADER)
        writer.writerows(rows)
    summary(rows, metrics)
    print(f"\nWrote {len(rows)} rows from {args.launches * len(CONFIGURATIONS) * len(MODES)} launches")
    print(output.relative_to(ROOT))


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as failure:
        sys.exit(f"startup benchmark failed: {failure}")
