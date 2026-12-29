"""Turns the CSV output of compare.luau into Markdown tables:

    python benchmarks/report.py results.csv [more.csv from independent runs]

Rows of the same case from several files are combined by the median of their medians. Two
libraries tie when their medians are within 3%, or when the difference is smaller than the
spread of either: the larger half interquartile range within a run, or half the range of the
medians between runs, both relative to the median.
"""

import csv
import math
import statistics
import sys
from collections import defaultdict

MINIMUM_DIFFERENCE = 0.03
REFERENCE = "rbx-cryptography"


def rows(path):
    """The rows of one compare.luau CSV as dictionaries.

    Before the final pass, compare.luau named two rows "PBKDF2-HMAC-SHA256, 1000 iterations"
    without quoting, which gives them one field too many. Their two halves are joined again,
    without the comma, as the current name is.
    """
    with open(path, newline="", encoding="utf-8") as file:
        reader = csv.reader(file)
        header = next(reader)
        for fields in reader:
            if len(fields) == len(header) + 1:
                fields = [fields[0] + fields[1]] + fields[2:]
            if len(fields) != len(header):
                raise ValueError(f"{path}: {len(fields)} fields where {len(header)} were expected: {fields}")
            yield dict(zip(header, fields))


def load(paths):
    cases = defaultdict(lambda: defaultdict(list))
    for path in paths:
        for row in rows(path):
            size = int(row["bytes"]) if row["bytes"] else None
            median = float(row["median_ns"])
            spread = (float(row["q3_ns"]) - float(row["q1_ns"])) / 2 / median
            cases[row["operation"], size][row["library"]].append((median, spread))
    return cases


def combine(runs):
    medians = [median for median, _ in runs]
    middle = statistics.median(medians)
    return middle, max(max(spread for _, spread in runs), (max(medians) - min(medians)) / 2 / middle)


def compare(ours, theirs):
    """How many times faster ours is, and whether that is a win, a tie or a loss."""
    ratio = theirs[0] / ours[0]
    if abs(math.log(ratio)) <= max(math.log(1 + MINIMUM_DIFFERENCE), ours[1], theirs[1]):
        return ratio, "tie"
    return ratio, "win" if ratio > 1 else "loss"


def show(value, size):
    if value is None:
        return "–"
    if size and size >= 64:
        speed = size / 1048576 / (value[0] * 1e-9)
        return f"{speed:.0f} MiB/s" if speed >= 100 else f"{speed:.1f} MiB/s"
    return f"{value[0] / 1000:.2f} µs" if value[0] < 1e5 else f"{value[0] / 1000:.0f} µs"


def main():
    cases = load(sys.argv[1:])
    checkpoint = any("checkpoint" in libraries for libraries in cases.values())
    headings = ["Operation", "Bytes", "Original"]
    if checkpoint:
        headings.append("Checkpoint")
    headings += ["Optimized", "Competitor", "Improvement", "Competitive lead"]
    if checkpoint:
        headings.append("Speedup vs checkpoint")
    print("| " + " | ".join(headings) + " |")
    print("| --- |" + " ---: |" * (len(headings) - 1))
    paired = []
    improvements, leads, verdicts = [], [], defaultdict(list)
    for (operation, size), libraries in cases.items():
        values = {library: combine(runs) for library, runs in libraries.items()}
        ours, original, reference = values["munire"], values.get("original"), values.get(REFERENCE)
        better = lead = "–"
        if original:
            ratio, verdict = compare(ours, original)
            improvements.append(ratio)
            better = f"{ratio:.2f}×" + (" (tie)" if verdict == "tie" else "")
            if verdict == "loss":
                verdicts["slower than the original"].append(f"{operation} {size or ''} {ratio:.2f}×".replace("  ", " "))
        if reference:
            ratio, verdict = compare(ours, reference)
            leads.append(ratio)
            lead = f"{ratio:.2f}×" + ("" if verdict == "win" else f" ({verdict})")
            verdicts[verdict].append(f"{operation} {size or ''}".strip())
        shown = f"{size:,}" if size is not None else ""
        # Curve operations use latency even when the message size is present.
        if operation in ("Warmed verify", "Prepare and verify once"):
            size = None
        cells = [operation, shown, show(original, size), f"**{show(ours, size)}**", show(reference, size), better, lead]
        if checkpoint:
            start = values.get("checkpoint")
            cells.insert(3, show(start, size))
            if start:
                ratio, verdict = compare(ours, start)
                paired.append(ratio)
                cells.append(f"{ratio:.2f}×" + (" (tie)" if verdict == "tie" else ""))
            else:
                cells.append("–")
        print("| " + " | ".join(cells) + " |")

    print()
    if paired:
        print(f"Geometric mean against the checkpoint, {len(paired)} cases: {statistics.geometric_mean(paired):.2f}×")
    if improvements:
        print(f"Geometric mean against the original, {len(improvements)} cases: {statistics.geometric_mean(improvements):.2f}×")
    if leads:
        print(f"Geometric mean against the competitor, {len(leads)} cases: {statistics.geometric_mean(leads):.2f}×")
        print(", ".join(f"{len(verdicts[name])} {name}" for name in ("win", "tie", "loss")))
    for name in ("tie", "loss", "slower than the original"):
        if verdicts[name]:
            print(f"{name}: {', '.join(verdicts[name])}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
