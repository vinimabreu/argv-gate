# Startup benchmark

Written by `bench/startup.sh 300`. Wall time of one hook call, measured from a
Python parent with `time.perf_counter_ns` around each `subprocess.run`, so every row
includes the same spawn cost that the `/usr/bin/true` row shows on its own.

- Date: 2026-12-12 17:49 UTC
- CPU: Apple M5 Max
- OS: macOS 27.2.1 (26B131)
- Python: 3.14.7 (/opt/homebrew/bin/python3), bytecode compiled ahead
- argv-gate: argv-gate 0.1.0, rustc 1.100.1 (20ddd0171 2026-11-25), release profile (LTO, one codegen unit, stripped)
- switchboard: 41066fb
- Payload: an allowed Bash command (`python3 tools/ledger.py list`), so each call parses
  JSON, reads the rules file, checks the script exists and appends one audit line.

| command | median | p10 | p90 | min |
|---|---|---|---|---|
| /usr/bin/true (process spawn only) | 1.96 ms | 1.72 ms | 2.25 ms | 1.42 ms |
| switchboard: python3 -m switchboard.gate | 26.54 ms | 26.09 ms | 27.22 ms | 25.70 ms |
| argv-gate (release binary) | 2.74 ms | 2.45 ms | 3.00 ms | 2.23 ms |

Median ratio, Python gate to argv-gate: 9.7x.

Runs per command: 300, interleaved; 622 audit lines written and counted.
