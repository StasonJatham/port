# Port performance audit

The audit compared release commit `3d560b8` with the optimized build on Apple M4 using Rust 1.96.0. It covered TCP discovery, HTTP inventory, the saved OS matcher, and its REST endpoint. The same pinned catalog and six saved IPv4 captures were used on both sides. The 16-subject workload cycles through those six captures.

A separate named-port selection comparison reduced warm REST resubmission median latency from 10.98 to 8.40 ms with identical coverage. [Named port selection measurements and reproduction](docs/PORT-SELECTION-PERFORMANCE.md)

## What changed

The macOS sampling profile showed that saved IPv4 matching repeatedly parsed the catalog and spent substantial CPU time inserting fields into B-trees. Port now indexes upstream MatchPoints by group and field once per batch, parses each reference once, and reuses bounded arrays for field and group accounting. Candidate keys reuse their normalized spelling across references. Catalog reads size their initial buffer from the file length while retaining the existing byte limit.

The matcher retains the upstream weights, candidate ordering, confidence thresholds, and duplicate-field checks. Mixed IPv4, IPv6, and sparse batches keep their original result order. Target admission, dial schedules, probe payloads, and report schemas retain their existing behavior.

## Measured iterations

| Saved subjects | Baseline p50 | Dense fields p50 | Shared pass p50 | Grouped weights p50 |
| --- | ---: | ---: | ---: | ---: |
| 1 | 89.10 ms | 53.04 ms | 59.49 ms | 43.87 ms |
| 6 | 503.76 ms | 291.06 ms | 91.69 ms | 80.06 ms |
| 16 | 1,331.70 ms | 767.11 ms | 149.66 ms | 140.50 ms |

These are successive paired trials, each comparing adjacent implementations. Each workload returned identical results across the paired trials. Fixed-size field accounting reduced median CPU time in the 16-subject workload from 1,329 ms to 764 ms. The shared pass reduced it to 144 ms in the next trial. Grouped lookup reached 135 ms in its trial. Peak RSS stayed near 11–12 MiB across these builds.

Separate allocator traces counted 275,730 heap allocation events from the baseline process and 2,220 from the final build over process startup and three identical API requests. Cumulative requested bytes fell from 142.2 MB to 17.0 MB. This is roughly 124× fewer allocation events in that workload. Peak resident memory and elapsed time are reported separately.

An alternate Fat LTO build gave mixed discovery results with a substantial HTTP-inventory outlier. The shared release profile keeps Thin LTO and one codegen unit. The observed OS timing improvements apply to scoring saved subjects. Discovery and service-probe execution have different bottlenecks.

## Final build checks

The table gives five alternating trials for each completed workload. Values are baseline → optimized. The p95 and p99 both equal the slowest observed run at this sample size. The volume was under memory and storage pressure during this rerun. The earlier batch trials above are the timing evidence for six and sixteen subjects.

| Workload | Wall p50 ms | Wall p95 and p99 ms | CPU ms | Peak RSS MiB | Units/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| TCP, 64 ports | 13.95 → 12.18 | 21.06 → 14.54 | 5.93 → 5.88 | 3.16 → 3.14 | 4,589 → 5,256 |
| TCP, 4,096 ports | 116.71 → 125.31 | 126.17 → 145.95 | 105.56 → 110.06 | 3.94 → 4.03 | 35,095 → 32,687 |
| TCP, 65,535 ports with all states | 2,307.56 → 2,863.19 | 3,086.08 → 3,737.27 | 1,554.53 → 1,573.84 | 14.19 → 14.30 | 28,400 → 22,889 |
| TCP, 65,535 ports with open-only output | 2,613.67 → 2,534.56 | 3,292.36 → 3,331.12 | 1,533.28 → 1,531.32 | 3.42 → 3.52 | 25,074 → 25,857 |
| HTTP inventory, 64 ports | 356.58 → 365.85 | 700.92 → 497.81 | 241.71 → 240.45 | 60.36 → 59.53 | 180 → 175 |
| Saved OS, one subject | 242.61 → 100.24 | 311.02 → 160.89 | 154.92 → 66.70 | 10.38 → 8.39 | 4.1 → 10.0 |

Discovery covered every requested port and returned identical findings after excluding elapsed time. The HTTP fixture returned the expected titles and test headers in both builds. The fixture server also supplied a changing Date header. All-state discovery wrote approximately 6.61 MB of JSON in both builds. I/O block counters were zero on the RAM volume. Discovery CPU time stayed close while wall times varied. Separate checks of the final binary returned byte-identical JSON against the baseline for six and sixteen saved subjects.

Forty serial API requests for the same saved subject produced a p50 of 218.79 → 98.82 ms, p95 of 290.19 → 142.42 ms, and p99 of 329.82 → 180.28 ms. The API still reads the cached catalog once per match request. Saved OS matching is CPU-bound on its worker. Detailed service inventory also pays for rule preparation and network response waits.

## How to reproduce

1. Build the baseline and the candidate on the same Mac with `cargo build --release --locked`. Copy each executable to a separate path. Run `port update` once with an isolated `PORT_CACHE_DIR` and use the same directory for both binaries.
2. Start four HTTP listeners on an owned fixture at TCP ports 39440 through 39443. Use the same response status, headers, and title for both builds. Ensure both discover the same open set. These are the timed scan commands, with `BIN` set to the executable under test.

   ```sh
   "$BIN" -sT --json -p 39424-39487 127.0.0.1
   "$BIN" -sT --json -p 38000-42095 127.0.0.1
   "$BIN" -sT --json -p- 127.0.0.1
   "$BIN" -sT --json --open -p- 127.0.0.1
   "$BIN" -sT --json -p 39424-39487 --version-light \
     --http-ports 39440,39441,39442,39443 --script http-title \
     --script http-headers 127.0.0.1
   ```

3. Keep the saved captures fixed across runs. Supply one, six, or sixteen capture paths to `"$BIN" match-os "$@"`. Use captured Nmap XML containing one host and one OS fingerprint per file, or the equivalent fingerprint text. Compare the complete result JSON. Scan coverage, open sets, and inventory findings must agree after excluding runtime fields.
4. Warm up each workload once and alternate the executable order between rounds. On macOS, collect wall time and process resource counters with `os.wait4` or `/usr/bin/time -lp`. Derive throughput from completed ports or subjects divided by median elapsed time. The p95 and p99 are nearest-rank observations from the recorded sample.
5. To repeat CPU and allocation attribution, start a separate local `port serve` process and POST the same saved subject to `/v1/os/match`. Use `sample <pid> 3 1` during serial requests for CPU stacks. Start a fresh server with `MallocStackLogging=full MallocStackLoggingNoCompact=1`, submit three serial requests, and count lines starting with `ALLOC ` from `malloc_history <pid> -allEvents -noContent`. Keep allocation instrumentation out of timed runs. [Apple malloc history documentation](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/ManagingMemory/Articles/FindingPatterns.html)

## Verification scope

The matcher changes add no dependencies or unsafe code. The existing OS socket readers keep their typed output buffers live across the system call and check the returned length before reading TCP metadata. Resource counters consume successful platform responses, and the Windows route path reads initialized reply storage after an accepted reply and closes the valid ICMP handle once.

The macOS build passed formatting, Clippy with warnings denied, all 75 Port tests, the web UI example test, and the release build. Release-profile compile checks passed for Windows x86-64 GNU, Linux x86-64 GNU, and Linux ARM64 GNU. RustSec reported no advisories for the locked dependencies. PGO and native-CPU tuning were outside the measured comparisons for this change.
