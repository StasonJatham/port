# Performance audit

## Reproduce

Run on macOS ARM with Python 3.9 or later and the normal release executable. The harness binds four ephemeral IPv4 loopback listeners and uses an independent socket check before and after each workload. It requires exact coverage and a matching open-port set. API polling runs against a loopback-only process, requires byte-identical terminal responses, and measures the time to read the entire response.

```sh
cargo build --workspace --release --locked
python3 benchmarks/measure.py --output target/performance.json
```

Use `--binary` to compare another revision, `--workload` to select cases, and `--samples` to repeat them. Save the original executable before rebuilding. Run the trials serially on an idle machine. Full-range trials pause two seconds between runs to reduce loopback socket pressure.

## Original baseline

Revision `7813db9`, Apple M4, macOS 27.2.1, Rust 1.96.0. Latency uses wall time, CPU adds user and system time, and RSS is the median of process high-water marks. p95 and p99 use nearest rank. At seven full-range samples both percentiles report the slowest sample. The first small scan includes a cold launch.

| Workload | Samples | p50 | p95 | p99 | Ports/s at p50 | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 TCP ports | 25 | 4.83 ms | 8.31 ms | 184.64 ms | 6,628 | 3.09 ms | 6.56 MiB |
| 4,096 TCP ports | 12 | 55.84 ms | 82.69 ms | 82.69 ms | 73,347 | 52.49 ms | 7.19 MiB |
| 65,535 TCP ports | 7 | 817.40 ms | 891.73 ms | 891.73 ms | 80,175 | 795.74 ms | 7.36 MiB |
| Terminal API poll, 16,388 findings | 30 | 1.587 ms | 1.728 ms | 1.756 ms | — | 253.34 ms | 17.63 MiB |

API CPU and RSS cover the server lifetime, including startup, discovery, progress polls, 30 measured terminal polls, and shutdown. A terminal response was about 1.64 MB. Median input and output block counts were zero across all four workloads. Loopback traffic and cached I/O do not contribute to these file block counters. The kernel's cumulative socket memory-denial count stayed at 116 throughout.
