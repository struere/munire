"""Run through benchmarks/pinned.ps1 python benchmarks/first_call.py [snapshot]."""
import csv
import os
import subprocess
import sys

if not os.getenv("MUNIRE_PINNED") and os.name == "nt":
    sys.exit("Run this benchmark through benchmarks/pinned.ps1")

libraries = ["munire", "rbx-cryptography"]
if len(sys.argv) > 1:
    libraries.insert(0, sys.argv[1])
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["process", "mode", "operation", "library", "first_us"])
for i in range(6):
    for mode, flags in [("native", ["--codegen"]), ("interp", [])]:
        for operation in ("edkey", "sign", "verify", "xkey"):
            for j in range(len(libraries)):
                library = libraries[(i + j) % len(libraries)]
                command = ["luau", *flags, "-O2", "benchmarks/first_call.luau", "-a", library, operation]
                elapsed = float(subprocess.check_output(command, text=True))
                writer.writerow([i + 1, mode, operation, library, elapsed])
