#!/bin/bash
# Times Munire against rbx-cryptography on an Apple Silicon Mac, as CSV files.
#   benchmarks/run_macos.sh <label> [snapshot] [processes] [rounds] [ms]
# Writes benchmarks/results/<label>-{native,interp}-<process>.csv and <label>-env.txt.
# `snapshot` is a source copy under build/ to time as well (default: none).
# Run benchmarks/prepare.py first, on an idle machine. `luau` must be on PATH.
#
# Both libraries run inside the same process and take turns, so drift hits both. macOS has
# no way to pin a process to performance cores, so check the spread in the CSV instead.
set -euo pipefail
cd "$(dirname "$0")/.."

label=${1:?usage: run_macos.sh <label> [snapshot] [processes] [rounds] [ms]}
snapshot=${2:-none} processes=${3:-3} rounds=${4:-15} ms=${5:-40}
groups=${BENCH_GROUPS:-hash mac aead encoding curve random}
out=benchmarks/results

fail() { echo "run_macos.sh: $*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || fail "this runner is for macOS"
[ "$(uname -m)" = arm64 ] || fail "this shell is not running as arm64 (Rosetta?)"
luau=$(command -v luau) || fail "luau is not on PATH"
file -L "$luau" | grep -q 'arm64' || fail "$luau is not an arm64 binary"
[ -d build/compat ] || fail "run benchmarks/prepare.py first"
if [ "$snapshot" != none ]; then [ -d "build/$snapshot" ] || fail "no build/$snapshot"; fi

{
	echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "chip: $(sysctl -n machdep.cpu.brand_string), $(sysctl -n hw.perflevel0.physicalcpu)P+$(sysctl -n hw.perflevel1.physicalcpu)E"
	echo "macOS: $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
	echo "power: $(pmset -g batt | head -1 | sed "s/.*'\(.*\)'.*/\1/"), low power mode $(pmset -g | awk '/lowpowermode/ {print $2}')"
	echo "load before: $(sysctl -n vm.loadavg)"
	echo "commit: $(git rev-parse HEAD)$(git diff --quiet HEAD -- src || echo ' with uncommitted src changes')"
	echo "settings: $processes processes, $rounds rounds of at least $ms ms, snapshot $snapshot"
} > "$out/$label-env.txt"

run() { # <mode> <process> [luau flags]
	local mode=$1 process=$2 file first=1 group
	shift 2
	file="$out/$label-$mode-$process.csv"
	: > "$file.partial"
	for group in $groups; do
		caffeinate -i "$luau" "$@" -O2 benchmarks/compare.luau -a "$group" "$rounds" "$ms" primary "$snapshot" shared |
			if [ $first = 1 ]; then cat; else tail -n +2; fi >> "$file.partial"
		first=0
	done
	mv "$file.partial" "$file"
	echo "$file"
}

for ((process = 1; process <= processes; process++)); do
	run native "$process" --codegen
	run interp "$process"
done
echo "load after: $(sysctl -n vm.loadavg)" >> "$out/$label-env.txt"
