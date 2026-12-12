#!/bin/bash
# Startup cost of one hook call: switchboard's Python gate against the argv-gate binary.
#
#   bench/startup.sh [runs]            (default 300 runs per command)
#
# Needs a switchboard checkout (SWITCHBOARD_DIR, default ../switchboard next to this repo)
# and python3 3.11+. Builds the release binary, copies the switchboard package into
# bench/.work with its bytecode compiled there (so the checkout is not touched and Python
# starts warm), runs every command the same number of times in interleaved order, and
# writes bench/RESULTS.md. Each run is one process: a JSON payload on stdin, the decision
# on stdout, one audit line appended, the same work the hook does per tool call.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
runs="${1:-300}"
switchboard="${SWITCHBOARD_DIR:-$repo/../switchboard}"
python="${PYTHON:-python3}"

if [ ! -f "$switchboard/switchboard/gate.py" ]; then
    echo "switchboard not found at $switchboard (set SWITCHBOARD_DIR)" >&2
    exit 2
fi
switchboard="$(cd "$switchboard" && pwd)"
python="$(command -v "$python")"

cargo build --release --offline --quiet --manifest-path "$repo/Cargo.toml"
binary="$repo/target/release/argv-gate"

work="$here/.work"
rm -rf "$work"
mkdir -p "$work/pkg" "$work/desk/rules" "$work/desk/tools" "$work/desk/state"
cp -R "$switchboard/switchboard" "$work/pkg/switchboard"
rm -rf "$work/pkg/switchboard/__pycache__"
"$python" -I -m compileall -q "$work/pkg/switchboard"
cp "$switchboard/rules/approvals.toml" "$work/desk/rules/approvals.toml"
for t in _boot handoff ledger pay schedule vendors; do
    printf '# Stub. The gate only checks that this file exists; nothing runs it.\n' > "$work/desk/tools/$t.py"
done

"$python" -I - "$runs" "$python" "$binary" "$work" <<'PY'
import os
import statistics
import subprocess
import sys
import time

runs = int(sys.argv[1])
python, binary, work = sys.argv[2], sys.argv[3], sys.argv[4]
desk = os.path.join(work, "desk")
payload = b'{"tool_name": "Bash", "tool_input": {"command": "python3 tools/ledger.py list"}}'
env = {
    "PATH": "/usr/bin:/bin",
    "CLAUDE_PROJECT_DIR": desk,
    "PYTHONPATH": os.path.join(work, "pkg"),
    "HOME": os.path.join(work, "no-home"),
}
commands = [
    ("/usr/bin/true (process spawn only)", ["/usr/bin/true"]),
    ("switchboard: python3 -m switchboard.gate", [python, "-m", "switchboard.gate"]),
    ("argv-gate (release binary)", [binary]),
]


def run(argv):
    return subprocess.run(argv, input=payload, capture_output=True, env=env, cwd=desk)


# Both gates must give the same answer before their speed means anything.
answers = {name: run(argv).stdout for name, argv in commands[1:]}
if len(set(answers.values())) != 1:
    sys.exit(f"the gates disagree: {answers}")

for _, argv in commands:  # warm the file cache
    for _ in range(10):
        run(argv)

times = {name: [] for name, _ in commands}
for i in range(runs):
    order = commands if i % 2 == 0 else commands[::-1]
    for name, argv in order:
        t0 = time.perf_counter_ns()
        out = run(argv)
        t1 = time.perf_counter_ns()
        if out.returncode != 0:
            sys.exit(f"{name} exited {out.returncode}: {out.stderr!r}")
        times[name].append((t1 - t0) / 1e6)

lines = len(open(os.path.join(desk, "state", "gate.jsonl")).read().splitlines())
expected = 2 * (1 + 10 + runs)
if lines != expected:
    sys.exit(f"expected {expected} audit lines, found {lines}")

with open(os.path.join(work, "table.md"), "w") as f:
    f.write("| command | median | p10 | p90 | min |\n|---|---|---|---|---|\n")
    for name, _ in commands:
        t = sorted(times[name])
        q = statistics.quantiles(t, n=10)
        f.write(f"| {name} | {statistics.median(t):.2f} ms | {q[0]:.2f} ms | {q[-1]:.2f} ms | {t[0]:.2f} ms |\n")
    py = statistics.median(times[commands[1][0]])
    rs = statistics.median(times[commands[2][0]])
    f.write(f"\nMedian ratio, Python gate to argv-gate: {py / rs:.1f}x.\n")
    f.write(f"\nRuns per command: {runs}, interleaved; {lines} audit lines written and counted.\n")
print(open(os.path.join(work, "table.md")).read(), end="")
PY

if [ "$(uname -s)" = Darwin ]; then
    cpu="$(sysctl -n machdep.cpu.brand_string)"
    os="$(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
else
    cpu="$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    os="$(uname -sr)"
fi

{
    echo "# Startup benchmark"
    echo
    echo "Written by \`bench/startup.sh $runs\`. Wall time of one hook call, measured from a"
    echo "Python parent with \`time.perf_counter_ns\` around each \`subprocess.run\`, so every row"
    echo "includes the same spawn cost that the \`/usr/bin/true\` row shows on its own."
    echo
    echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC')"
    echo "- CPU: $cpu"
    echo "- OS: $os"
    echo "- Python: $("$python" -c 'import sys; print(sys.version.split()[0])') ($python), bytecode compiled ahead"
    echo "- argv-gate: $("$binary" --version), $(rustc --version), release profile (LTO, one codegen unit, stripped)"
    echo "- switchboard: $(git -C "$switchboard" rev-parse --short HEAD 2>/dev/null || echo 'not a git checkout')"
    echo "- Payload: an allowed Bash command (\`python3 tools/ledger.py list\`), so each call parses"
    echo "  JSON, reads the rules file, checks the script exists and appends one audit line."
    echo
    cat "$work/table.md"
} > "$here/RESULTS.md"
echo "wrote $here/RESULTS.md"
