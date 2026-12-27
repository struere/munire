"""Prepare ignored comparison inputs from pinned Git objects."""
from pathlib import Path
from subprocess import check_call, check_output

root = Path(__file__).resolve().parents[1]
build = root / "build"
build.mkdir(exist_ok=True)
repo = build / "reference"
revision = "ed9e39370bbe58413f7ed8cf1d0957f66cd6f937"
if not repo.exists():
    check_call(["git", "clone", "--depth=1", "--branch=v6.1.0",
                "https://github.com/daily3014/rbx-cryptography.git", str(repo)])
if check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() != revision:
    raise SystemExit("Unexpected reference revision")
if check_output(["git", "status", "--porcelain"], cwd=repo):
    raise SystemExit("Reference checkout must be clean")

# Luau 0.748 rejects @noinline on three error-message helpers.
for source in (repo / "src").rglob("*.luau"):
    dest = build / "compat" / source.relative_to(repo / "src")
    dest.parent.mkdir(parents=True, exist_ok=True)
    text = source.read_text(encoding="utf8")
    dest.write_text(text.replace("@noinline\nlocal function Format", "local function Format"), encoding="utf8")

baseline = "5795f32b986a1ee43f8eec154f6ea6e103d8c321"
(build / "Before.luau").write_bytes(check_output(["git", "show", baseline + ":src/AesGcm.luau"], cwd=root))
(build / "OldBlake.luau").write_bytes(check_output(["git", "show", baseline + ":src/Blake3.luau"], cwd=root))
