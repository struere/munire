"""Prepare the ignored comparison inputs under build/ from pinned Git objects."""
import io
import shutil
import tarfile
from pathlib import Path
from subprocess import check_call, check_output

BASELINES = {
    # The last commit before 0.1.0 rebuilt every algorithm.
    "previous": "83d25eb3d1f404fb0e4c21a9cc9cc85c7dee62f4",
    # 0.1.0, where the current round of optimization started.
    "original": "25a5991f1fbf16488f5baaedf7a50e389ad6ffe5",
}
REFERENCE = "ed9e39370bbe58413f7ed8cf1d0957f66cd6f937"

root = Path(__file__).resolve().parents[1]
build = root / "build"
build.mkdir(exist_ok=True)

repo = build / "reference"
if not repo.exists():
    check_call(["git", "clone", "--depth=1", "--branch=v6.1.0",
                "https://github.com/daily3014/rbx-cryptography.git", str(repo)])
if check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() != REFERENCE:
    raise SystemExit("Unexpected reference revision")
if check_output(["git", "status", "--porcelain"], cwd=repo):
    raise SystemExit("Reference checkout must be clean")

# Luau 0.748 rejects @noinline on three error-message helpers.
for source in (repo / "src").rglob("*.luau"):
    dest = build / "compat" / source.relative_to(repo / "src")
    dest.parent.mkdir(parents=True, exist_ok=True)
    text = source.read_text(encoding="utf8")
    dest.write_text(text.replace("@noinline\nlocal function Format", "local function Format"), encoding="utf8")

for name, commit in BASELINES.items():
    target = build / name
    shutil.rmtree(target, ignore_errors=True)
    archive = check_output(["git", "archive", "--format=tar", f"{commit}:src"], cwd=root)
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(target, filter="data")
print("prepared build/compat, " + " and ".join(f"build/{name}" for name in BASELINES))
