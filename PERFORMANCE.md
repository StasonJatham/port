# Performance audit

## Reproduce

Run on macOS ARM with Python 3.9 or later and the normal release executable. The harness binds four ephemeral IPv4 loopback listeners and uses an independent socket check before and after each workload. It requires exact coverage and a matching open-port set. API polling runs against a loopback-only process, requires byte-identical terminal responses, and measures the time to read the entire response.

```sh
cargo build --workspace --release --locked
python3 benchmarks/measure.py --output target/performance.json
```

Use `--binary` to compare another revision, `--workload` to select cases, and `--samples` to repeat them. Save the original executable before rebuilding. Run the trials serially on an idle machine. Full-range trials pause two seconds between runs to reduce loopback socket pressure.

The JSON discovery cases pass `--open`. The `full-text` case uses normal native output and verifies the open rows and coverage summary. The `tty` case runs a 128-port scan under a pseudo-terminal and verifies the banner and final coverage summary.

Collect profiling evidence separately from timing trials. The allocation pass runs `malloc_history` under malloc stack logging and compares cumulative allocation events immediately before and after the 30 terminal polls.

```sh
python3 benchmarks/measure.py --workload api --allocations
target/release/port --json --open -sT -p- 127.0.0.1 > target/profile-scan.json &
scan_pid=$!
sample "$scan_pid" 1 1 -file target/port-sample.txt
wait "$scan_pid"
```

## Original baseline

Revision `7813db9`, Apple M4, macOS 27.2.1, Rust 1.96.0. Latency uses wall time, CPU adds user and system time, and RSS is the median of process high-water marks. p95 and p99 use nearest rank. At seven full-range samples both percentiles report the slowest sample. The first small scan includes a cold launch.

| Workload | Samples | p50 | p95 | p99 | Ports/s at p50 | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 TCP ports | 25 | 4.83 ms | 8.31 ms | 184.64 ms | 6,628 | 3.09 ms | 6.56 MiB |
| 4,096 TCP ports | 12 | 55.84 ms | 82.69 ms | 82.69 ms | 73,347 | 52.49 ms | 7.19 MiB |
| 65,535 TCP ports | 7 | 817.40 ms | 891.73 ms | 891.73 ms | 80,175 | 795.74 ms | 7.36 MiB |
| Terminal API poll, 16,388 findings | 30 | 1.587 ms | 1.728 ms | 1.756 ms | — | 253.34 ms | 17.63 MiB |

API CPU and RSS cover the server lifetime, including startup, discovery, progress polls, 30 measured terminal polls, and shutdown. A terminal response was about 1.64 MB. Median input and output block counts were zero across all four workloads. Loopback traffic and cached I/O do not contribute to these file block counters. The kernel's cumulative socket memory-denial count stayed at 116 throughout.

## Audit release measurements at `c0ca0e0`

| Workload | p50 | p95 | p99 | Ports/s at p50 | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 TCP ports | 5.67 ms | 11.97 ms | 253.01 ms | 5,648 | 3.28 ms | 6.38 MiB |
| 4,096 TCP ports | 51.32 ms | 64.39 ms | 64.39 ms | 79,807 | 47.46 ms | 6.99 MiB |
| 65,535 TCP ports | 817.33 ms | 954.36 ms | 954.36 ms | 80,182 | 787.00 ms | 7.16 MiB |
| 65,535 TCP ports, native text | 828.76 ms | 853.92 ms | 853.92 ms | 79,076 | 795.47 ms | 7.19 MiB |
| Interactive 128-port scan | 5.21 ms | 6.48 ms | 6.48 ms | — | 4.05 ms | 6.58 MiB |
| Terminal API poll, 16,388 findings | 0.200 ms | 0.289 ms | 0.307 ms | — | 198.75 ms | 12.00 MiB |

Full-range native text started at 843.03 ms p50, 912.81 ms p95 and p99, 820.60 ms CPU, and 17.55 MiB peak RSS. The final median uses 59% less memory with the same open rows and coverage. Full-range JSON throughput remains near 80,000 ports/s. The small JSON case includes process launch, and its p99 is one cold sample.

The interactive scan started at 146.97 ms p50, 150.48 ms p95 and p99, 13.29 ms CPU, and 6.75 MiB peak RSS. Completion latency fell by 28× at the median.

The completed API response is 7.9× faster at p50 and 83% faster at p95. Server CPU fell by 22% and peak RSS by 32% across the complete API trial. Response size and open-port coverage stayed constant. A separate allocation profiling run counted 1,110 allocation events totaling 133,816,980 bytes during the original 30 polls. The final executable recorded 930 events totaling 106,500 bytes. These are cumulative allocation bytes under instrumentation.

## Release options evaluated

| Candidate | 4,096 TCP p50 | 65,535 TCP p50 | Full TCP CPU | Full TCP peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cargo default release settings, refactored source | 55.59 ms | 826.48 ms | 808.99 ms | 7.31 MiB |
| Thin LTO, one codegen unit | 51.32 ms | 817.33 ms | 787.00 ms | 7.16 MiB |
| Thin LTO with secure mimalloc 0.1.52 | 57.96 ms | 831.38 ms | 810.64 ms | 8.64 MiB |
| Thin LTO with profile-guided optimization | 57.71 ms | 873.17 ms | 846.20 ms | 7.13 MiB |
| Thin LTO with `target-cpu=native` | 60.32 ms | 918.81 ms | 897.97 ms | 7.11 MiB |

The portable release uses Thin LTO and one codegen unit. The executable fell from 2,479,808 to 1,987,216 bytes, a 20% reduction. The medium TCP workload gained 8.3% throughput on the same refactored source. Full-range gains were small and timing varied between runs. The allocator, profile-guided, and native-CPU experiments had five full-range samples apiece. Profile training mixed small, medium, full-range, API, and interactive runs. [Cargo release profiles](https://doc.rust-lang.org/cargo/reference/profiles.html) · [Rust PGO workflow](https://doc.rust-lang.org/rustc/profile-guided-optimization.html) · [Secure mimalloc](https://github.com/purpleprotocol/mimalloc_rust#usage-with-secure-mode)

## What changed

- **API polling.** Running requests serialize a borrowed snapshot. At completion the worker encodes the final snapshot once, keeps shareable bytes, and releases the findings allocation. Retention and deduplication still count the original findings. The API continues to return the same JSON schema and exact terminal response bytes across polls.
- **Text report memory.** The text-only CLI drops each closed finding after accounting for its completed probe. Native text has always omitted closed rows. JSON output and the original library entry point still retain the full report under their existing options.
- **Interactive latency.** Scan completion signals the Ratatui worker immediately. Live frames retain their 125 ms interval. Cancellation or dropping the display ends the worker and clears its line.
- **Probe correctness.** Service probes share the discovery descriptor limit and surface local socket exhaustion in the report. HTTP reuses its read buffer, validates raw response status before cleaning evidence, and can inspect the final response after interim headers. The Windows receive path recognizes a truncated nonempty UDP reply and classifies a Winsock ICMP port-unreachable indication as closed. [Winsock receive errors](https://learn.microsoft.com/windows/win32/api/winsock2/nf-winsock2-recv)
- **Lifecycle and input.** API shutdown cancels and joins its active worker and releases pending request handlers. The CLI passes native filesystem paths to report writes. The allowlist, address pinning, loopback and origin checks, deadlines, and coverage checks remain in effect.
- **Dependencies.** Ratatui 0.30.2 and Crossterm 0.29 replaced dependencies associated with three RustSec warnings. The upgrade uses the supported color conversion API. [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436) · [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253) · [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002)

## Bottlenecks and scope

The original full-range profile recorded 436 of 729 main-thread samples inside Darwin's `connect()`. Socket creation and readiness registration also appeared in the profile. The shared portable TCP engine still pays kernel costs for each attempted connection. The previous [competitor study](docs/BENCHMARKS.md) found no throughput benefit from `futures-buffered` and inconclusive results from multiple workers under kernel socket pressure.

The profiling and timing fixtures exercise loopback inventory. Routed hosts and filtered UDP ports have different response and timeout characteristics. Raw discovery throughput remained near the original baseline. The largest wall-time gains came from terminal rendering and repeated API polling.

For the newer portable TCP scheduler and macOS startup memory measurements, see the [paired RustScan comparison](docs/BENCHMARKS.md#portable-mio-tcp-discovery).

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --release
cargo audit --deny warnings
```

All gates passed on macOS ARM, including nine Rust tests. The loopback integration checks covered CLI and API parity, service versions, deduplication, partial progress, cancellation, shutdown during a pending POST, and API request boundaries. The built executable matched the benchmarked binary byte for byte. The audit used RustSec database revision [`7720381`](https://github.com/RustSec/advisory-db/commit/7720381ba9643c278c87f0a39c94c5e129d1522d) with zero advisories or warnings for the locked dependencies.

All-targets compilation checks passed for Windows x86 and x86-64 and for Linux x86, x86-64, ARMv7, and ARM64. Runtime validation was performed on macOS ARM.
