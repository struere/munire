"""Run through benchmarks/pinned.ps1 python benchmarks/first_call.py [snapshot].

Optional flags:
  --launches N
  --ops verify,chacha12poly1305.seal
  --libraries munire,pass10/merged-g3
A snapshot argument still loads build/<snapshot> as an extra library.
"""
import csv
import os
import subprocess
import sys

if not os.getenv("MUNIRE_PINNED") and os.name == "nt":
    sys.exit("Run this benchmark through benchmarks/pinned.ps1")

CURVES = ("edkey", "sign", "verify", "xkey")
SYMMETRIC = (
    "sha256",
    "sha512",
    "blake2s",
    "blake3",
    "hmacSha256",
    "chacha20poly1305.seal",
    "chacha12poly1305.seal",
    "chacha8poly1305.seal",
    "chaskey12.mac",
    "asconAead128.seal",
    "xoodyak.seal",
    "schwaemm256128.seal",
    "asconHash256",
    "asconXof128",
    "xoodyakHash",
    "esch256",
    "aesgcm.seal",
    "encrypt",
    "base64",
)
NO_REFERENCE = {
    "blake2s",
    "encrypt",
    "chacha12poly1305.seal",
    "chacha8poly1305.seal",
    "chaskey12.mac",
    "asconAead128.seal",
    "xoodyak.seal",
    "schwaemm256128.seal",
    "asconHash256",
    "asconXof128",
    "xoodyakHash",
    "esch256",
}

launches = 6
operations = CURVES + SYMMETRIC
libraries = ["munire", "rbx-cryptography"]
snapshot = None
args = sys.argv[1:]
while args:
    arg = args.pop(0)
    if arg == "--launches":
        launches = int(args.pop(0))
    elif arg == "--ops":
        operations = tuple(item for item in args.pop(0).split(",") if item)
    elif arg == "--libraries":
        libraries = [item for item in args.pop(0).split(",") if item]
    elif arg.startswith("--"):
        sys.exit(f"unknown flag {arg}")
    elif snapshot is None:
        snapshot = arg
    else:
        sys.exit(f"unexpected argument {arg}")
if snapshot is not None and snapshot not in libraries:
    libraries.insert(0, snapshot)

writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["process", "mode", "operation", "library", "first_us"])
for i in range(launches):
    for mode, flags in [("native", ["--codegen"]), ("interp", [])]:
        for operation in operations:
            present = [library for library in libraries
                       if not (library == "rbx-cryptography" and operation in NO_REFERENCE)]
            for j in range(len(present)):
                library = present[(i + j) % len(present)]
                command = ["luau", *flags, "-O2", "benchmarks/first_call.luau", "-a", library, operation]
                elapsed = float(subprocess.check_output(command, text=True))
                writer.writerow([i + 1, mode, operation, library, elapsed])
