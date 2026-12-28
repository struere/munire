"""Summarize luau-compile function statistics for Munire's five curve modules."""
import csv
import json
import pathlib
import subprocess
import sys
import tempfile

MODULES = ("Ed25519", "Edwards25519", "Field25519", "Invert25519", "Split25519", "X25519")


def main():
    compiler, *roots = sys.argv[1:]
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["source", "target", "module", "source_bytes", "functions", "skips",
                     "errors", "ir", "instructions", "native_bytes", "slot_spills", "restores"])
    with tempfile.TemporaryDirectory(dir="build") as temp:
        stats = pathlib.Path(temp) / "stats.json"
        for root in roots or ["src"]:
            for target in ("x64_ms", "a64"):
                files = [pathlib.Path(root) / (name + ".luau") for name in MODULES]
                # Earlier snapshots predate some modules.
                files = [path for path in files if path.exists()]
                subprocess.run([compiler, "-O2", "--codegennull", "--target=" + target,
                                "--record-stats=function", "--stats-file=" + str(stats), *files],
                               stdout=subprocess.DEVNULL, check=True)
                data = json.loads(stats.read_text(encoding="utf-8"))
                for path in files:
                    lower = next(v for k, v in data.items() if pathlib.Path(k).name == path.name)["lowerStats"]
                    functions = lower["functions"]
                    errors = lower["loweringErrors"] + lower["regAllocErrors"]
                    writer.writerow([root, target, path.stem, path.stat().st_size, lower["totalFunctions"],
                                     lower["skippedFunctions"], errors,
                                     *(sum(fn[key] for fn in functions) for key in ("irCount", "asmCount", "asmSize")),
                                     lower["spillsToSlot"], lower["spillsToRestore"]])
                    if errors or lower["skippedFunctions"] or len(functions) != lower["totalFunctions"]:
                        raise RuntimeError(f"incomplete native compilation for {path} on {target}")


if __name__ == "__main__":
    main()
