# Performance audit

The 8,192-port Nmap report imported 1.70× faster with byte-identical JSON. Median CPU time fell 45.1%, allocation calls fell from 163,970 to 113, and peak RSS stayed near 24.7 MiB.

## Import results

The final comparison used 51 alternating release runs per build on an Apple M4 with Rust 1.96. Times, throughput and peak RSS show the original build followed by the combined changes.

| Ports | p50 ms | p95 ms | p99 ms | CPU ms | Peak RSS MiB | Ports/s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 10.383 → 10.223 | 13.069 → 12.870 | 13.252 → 13.020 | 6.107 → 5.877 | 2.734 → 2.766 | 3,082 → 3,130 |
| 1,024 | 22.282 → 17.642 | 23.103 → 18.533 | 23.435 → 20.333 | 16.449 → 11.859 | 5.250 → 5.203 | 45,957 → 58,042 |
| 8,192 | 86.521 → 50.807 | 89.681 → 52.717 | 90.175 → 53.601 | 77.700 → 42.671 | 24.719 → 24.484 | 94,682 → 161,236 |

| Ports | Allocation calls | Requested MiB | Read calls | Stdout writes |
| ---: | ---: | ---: | ---: | ---: |
| 32 | 754 → 105 | 0.36 → 0.25 | 11 → 11 | 22 → 3 |
| 1,024 | 20,604 → 110 | 11.13 → 7.28 | 16 → 16 | 674 → 85 |
| 8,192 | 163,970 → 113 | 88.95 → 58.08 | 19 → 19 | 5,384 → 673 |

## Scope and findings

The audit traced CLI and HTTP requests through target validation, the shared scan engine, service rules, catalog leases, diagnostics, and report rendering. The measured changes are in offline Nmap XML import. TCP and UDP behavior, the REST contract, and the release build profile use the existing paths.

| Area | Finding |
| --- | --- |
| CLI and reporting | The importer made thousands of writes for one JSON document. An 8 KiB stdout buffer groups writes and flushes before success. JSON serialization now visits child nodes directly and sorts up to eight attributes on the stack. Larger sets use the existing ordered map. |
| Saved OS matching | The baseline Mac sample showed repeated catalog field comparisons and ordered map operations. The 16-subject baseline repeated the full catalog pass per IPv4 subject. |
| Scan engine and inventory | Socket budgets, deadlines, cancellation, and uncertain results remain part of the shared execution path. Catalog readers hold one generation through matching. The audit used only offline data and loopback fixtures. |
| HTTP and terminal | The loopback API validates targets before work, bounds its cache and in-flight work, and separates blocking fingerprint work from the async runtime. Terminal output and scan JSON use separate output paths. |

## Correctness

The importer retains its 16 MiB, 500,000-node and nesting limits, DTD restrictions, and report validation. The benchmark checks JSON output byte for byte against the baseline. The regression test covers omitted `args`, XML comments and CDATA, mixed text, attribute ordering and duplicate local attribute names through both attribute paths. The implementation uses Rust's standard library and adds no dependencies or unsafe Rust.

Formatting, Clippy with warnings denied, all 75 tests, and the macOS release build passed. Loopback integration covered CLI and API agreement, saved OS matching and cancellation. The RustSec audit passed for 181 locked dependencies. Release-profile compile checks passed for `x86_64-pc-windows-gnu`, `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`.

## Saved OS matching baseline

Each row contains 15 offline release runs. The 95th and 99th percentiles both select the slowest run at this sample size. Allocation and I/O counts come from a separate instrumented run.

| Subjects | p50 / p95 / p99 ms | Subjects/s | CPU ms | Peak RSS MiB | Allocations | Requested MiB | Reads / stdout writes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 168.603 / 292.723 / 292.723 | 5.93 | 131.297 | 10.188 | 103,123 | 49.27 | 27 / 2 |
| 4 | 649.061 / 984.083 / 984.083 | 6.16 | 517.799 | 10.328 | 440,685 | 158.46 | 48 / 4 |
| 16 | 1,462.624 / 2,451.804 / 2,451.804 | 10.94 | 1,457.222 | 10.578 | 1,738,122 | 574.64 | 131 / 16 |

## Optimization trials

| Change | 8,192-port p50 before → after | Evidence |
| --- | ---: | --- |
| Buffer stdout | 46.713 → 27.737 ms | Stdout writes fell from 5,384 to 673. |
| Stream child elements | 31.787 → 30.573 ms | Allocation calls fell from 163,971 to 106,613 with output buffering in both builds. |
| Sort short attribute lists on the stack | 31.413 → 28.269 ms | Allocation calls fell from 106,613 to 113 with the preceding changes in both builds. |
| Traverse nesting levels recursively | 33.329 → 33.728 ms | Median CPU was effectively flat and tail latency rose. The candidate was removed. |

Each trial alternated the two builds in the comparison. The first three used 31 runs per build and the depth trial used 51. Compare timings within each trial because host load varied between trials. A baseline stack sample put XML name and content parsing at the top, with element serialization, ordered map collection and vector construction also visible. Peak RSS moved modestly, consistent with keeping the parsed XML document resident.

The reported builds used the project's portable release settings with thin LTO and one code generation unit. Host memory pressure interrupted the full LTO trial before it produced a comparable binary.

## Reproduce the benchmark

Run on macOS with Rust, Python 3 and a C compiler. Use two release builds of the same workspace and copy their binaries before switching revisions. Keep the Cargo lockfile and target settings for each revision. The pre-change revision for this audit is `3d560b8`.

```bash
audit_dir=$(mktemp -d)
git worktree add --detach "$audit_dir/baseline" 3d560b8
cargo build --locked --release --manifest-path "$audit_dir/baseline/Cargo.toml" --target-dir "$audit_dir/base-target"
cargo build --locked --release --target-dir "$audit_dir/current-target"
cc -std=c11 -O2 -dynamiclib tools/perf_counters.c -o "$audit_dir/counters.dylib"
python3 tools/benchmark_offline.py \
  --baseline "$audit_dir/base-target/release/port" \
  --candidate "$audit_dir/current-target/release/port" \
  --counters "$audit_dir/counters.dylib" --runs 51
```

The importer cases scale a captured loopback HTTP report with service and NSE evidence to 32, 1,024 and 8,192 ports. `--report` accepts another saved XML report. The output comparison requires byte-for-byte identical JSON and the expected record count on every run. Throughput divides the record count by median elapsed time. The runner alternates warmed binaries, captures stdout through a pipe, calculates nearest-rank percentiles, and reports the largest process RSS seen across runs. CPU includes user and system time. A separate instrumented process counts allocation calls, cumulative bytes requested, and selected libc reads and writes.

Add `--database /path/to/nmap-os-db` to include offline saved OS matching with the same runner. The audit used the 6,108-reference catalog at Nmap revision `049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35` with SHA-256 `133f6c908a404e6cd5cf221bee4b82a91fe50bac19a47a1cbda4cb32d4a061e9`. Use two `--subject` arguments to substitute the published Linux and Windows fingerprints used in the audit. The remaining subjects come from concrete values derived from the same catalog. [Published OS fixtures](docs/BENCHMARKS.md#v060-verification)
