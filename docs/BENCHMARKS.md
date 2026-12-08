# Benchmarks

[Release results](#v060-verification) · [CLI rendering](#cli-rendering) · [Named port selection](#named-port-selection) · [UDP discovery](#udp-discovery) · [Reproduce TCP tests](#reproduce-tcp-tests)

## v0.6.0 verification

All runs used Apple M4 and loopback fixtures. Wall time includes startup and report output. CPU time includes child processes. Peak RSS is the largest process peak in each run.

### TCP discovery

Three rounds scanned 65,535 TCP ports against 14 listeners. Exact matches were checked against an independent TCP connect pass.

| Scanner | Median wall | Slowest wall | Median CPU | Median peak RSS | Exact matches |
| --- | ---: | ---: | ---: | ---: | ---: |
| Port v0.6.0 | 0.936 s | 0.948 s | 0.881 s | 3.4 MiB | 3/3 |
| Port baseline `245779b` | 1.016 s | 1.126 s | 0.900 s | 3.4 MiB | 3/3 |
| Nmap 7.993 | 1.062 s | 1.358 s | 0.956 s | 13.3 MiB | 3/3 |
| RustScan 2.4.1 | 0.950 s | 1.039 s | 0.897 s | 4.7 MiB | 3/3 |
| Naabu 2.8.0 | 4.300 s | 4.427 s | 5.071 s | 348.1 MiB | 2/3 |

Use the timings from scanners with 3/3 exact matches for speed comparisons.

### TCP service inventory

Two rounds scanned 128 ports. Every run found the same three open endpoints and matched the OpenSSH version and CPE, plus the HTTP and HTTPS Server headers and titles. RustScan invoked Nmap with the same version and script settings as the direct Nmap run.

| Scanner | Median wall | Slowest wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Port v0.6.0 | 1.801 s | 1.809 s | 0.177 s | 64.78 MiB |
| Port baseline `245779b` | 1.779 s | 1.790 s | 0.160 s | 63.86 MiB |
| Nmap 7.993 | 14.037 s | 14.275 s | 0.173 s | 176.74 MiB |
| RustScan 2.4.1 with Nmap follow-up | 11.725 s | 11.781 s | 0.171 s | 179.20 MiB |

## CLI rendering

Eleven alternating pairs on Apple M4 compared release builds at baseline `c2c619a` and with inline rendering. JSON, plain text, and the 80-column terminal table each checked 4,096 loopback TCP ports. The terminal progress fixture checked one silent UDP port with a 450 ms deadline. Values are medians, baseline → inline.

| Output | Wall time | CPU time | Peak RSS | Endpoints/s |
| --- | ---: | ---: | ---: | ---: |
| JSON | 56.15 → 52.14 ms | 53.94 → 50.00 ms | 4.06 → 4.00 MiB | 72,953 → 78,564 |
| Plain text | 68.56 → 69.34 ms | 62.94 → 65.03 ms | 4.06 → 4.08 MiB | 59,744 → 59,075 |
| Terminal table | 67.69 → 62.81 ms | 58.68 → 56.35 ms | 4.09 → 4.47 MiB | 60,507 → 65,208 |
| Terminal progress | 465.41 → 465.78 ms | 12.08 → 11.71 ms | 4.12 → 3.88 MiB | 2 → 2 |

The progress fixture wrote 2,157 bytes before the change and 818 bytes with inline rendering. The terminal table used 0.38 MiB more peak memory. These are end-to-end measurements, including discovery, process startup, and output.

```sh
python3 scripts/cli_bench.py /path/to/baseline/port target/release/port --rounds 11
```

## Named port selection

The named-range optimization compared locked release builds on macOS ARM64 with Rust 1.96 and a `3d560b8` baseline. Both builds completed all 131 endpoints and found the same three open TCP ports. Warm REST submissions reused the original job ID.

| Workload | Pairs | Median wall before → after | p95 wall before → after | p99 wall before → after |
| --- | ---: | ---: | ---: | ---: |
| Warm REST resubmission | 30 | 10.98 → 8.40 ms | 30.53 → 16.65 ms | 33.79 → 19.48 ms |
| CLI scan | 15 | 112.75 → 102.34 ms | 3,244 → 19,962 ms | 3,244 → 19,962 ms |

CLI median CPU fell from 18.86 to 16.19 ms. Median peak RSS was 5.11 MiB for both builds. Host contention affected CLI tail latency. [Fixture and measurement commands](https://github.com/StasonJatham/port/blob/1be5e99b438b565152e5ea368d3c2cdda61da630/docs/PORT-SELECTION-PERFORMANCE.md#reproduce)

## UDP discovery

Seven rounds on macOS ARM scanned 128 loopback UDP ports with one attempt and a 300 ms deadline. Four endpoints replied and 124 stayed silent. Every run matched the four-port open set. Port completed all 128 checks in every run.

| Scanner | Median wall | Slowest wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Port `091ecbd` | 0.620 s | 0.791 s | 0.0163 s | 3.05 MiB |
| RustScan 2.4.1 | 0.619 s | 0.626 s | 0.0164 s | 6.84 MiB |
| Naabu 2.8.0 | 1.678 s | 1.682 s | 0.0931 s | 60.77 MiB |

Port and RustScan used a 64-probe socket budget. Naabu's wall time includes its one-second warmup.

## Reproduce TCP tests

1. Build with `cargo build --locked --release`. Run the benchmark tools on the same host with fixed settings and an isolated fixture.
2. Start the loopback listeners and record the open set with an independent TCP connect pass. Repeat the reference check at the end.
3. Warm each tool, rotate the run order, and measure wall time, CPU time, and peak RSS. Record the version, port range, timeout, retry count, and socket budget.
4. Check the completed count and exact open set before comparing timings. For service inventory, use the same upstream catalog revision and verify the service fields as well.

Record a full-range discovery run on macOS.

```sh
/usr/bin/time -l target/release/port --json --open -sT -p- 127.0.0.1
```

The published run used discovery only. The archived fixture records Nmap, RustScan, and Naabu settings, listener ports, and the longer paired trials. [TCP fixture](https://github.com/StasonJatham/port/blob/1be5e99b438b565152e5ea368d3c2cdda61da630/docs/BENCHMARKS.md#tcp-fixture) · [Tool commands](https://github.com/StasonJatham/port/blob/1be5e99b438b565152e5ea368d3c2cdda61da630/docs/BENCHMARKS.md#reproduce-the-tcp-tests)

## Historical results

[Release and workload history](https://github.com/StasonJatham/port/blob/1be5e99b438b565152e5ea368d3c2cdda61da630/docs/BENCHMARKS.md) covers earlier releases, routed TCP, and inventory fixtures. [Optimization audit](https://github.com/StasonJatham/port/blob/1be5e99b438b565152e5ea368d3c2cdda61da630/docs/PERFORMANCE.md) records the baseline, profiling, and former saved OS matcher.
