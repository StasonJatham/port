# Benchmarks and performance history

The fixture opens and drains four owned TCP listeners on `127.0.0.1` at ports 18080, 18443, 31080, and 60221. An independent, sequential TCP connect pass checks all 65,535 ports before and after the benchmark. A run is comparable only if that reference set remains stable. Each tool's results are checked against the exact set, including existing listeners on the development machine.

The timed runs use TCP connect only, with service identification and scripts disabled. The harness rotates the tool order, reports median wall time, process CPU time, and peak RSS, and includes startup and result formatting in wall time. It validates `port`'s completed count and Nmap's reported range. Naabu and RustScan specify the full range on the command line and report open endpoints.

Nmap uses `-T4` and skips host discovery, DNS, and retries. Naabu uses connect mode, one attempt, a 500 ms timeout, and a configured rate of 25,000 ports/s. RustScan uses one attempt, a 500 ms timeout, and a batch of 512, matching `port`'s socket budget on this host. These are single-host local measurements. A routed or filtered network can produce very different times.

## Results

Measured on an Apple M4 with 16 GiB RAM and macOS 27.2.1 using three full-range runs per tool in the same session. The reference set contained four owned listeners and eight ambient listeners. The initial `port` release (`984a11a`) reported all 65,535 attempts complete in every run.

| Scanner | Median wall | Median CPU | Median peak RSS | Exact open set |
|---|---:|---:|---:|---:|
| port 0.1.0, release | 0.923 s | 0.847 s | 7.3 MiB | 3/3 |
| Nmap 7.993 | 0.922 s | 0.842 s | 13.3 MiB | 3/3 |
| Naabu 2.8.0, `0c92bf0` | 4.346 s | 5.255 s | 346.9 MiB | 2/3 |
| RustScan 2.4.1, `b46f982` | 0.862 s | 0.827 s | 4.1 MiB | 3/3 |

Naabu missed one owned listener in one run. In an earlier paired experiment, batching ready results was 5.0% slower by median wall time (0.948 s versus 0.903 s). The final build retains the simpler per-result processing. Small timing differences varied between sessions.

## RustScan follow-up

A seven-round rerun of the original binaries produced 0.908 s median for `port` and 0.917 s for RustScan. The order flipped relative to the initial run. A separate profile of `port` recorded 390 of 726 main-thread samples inside Darwin's `connect()`. Most of the measured work was in socket setup and connection attempts.

RustScan processes bounded rounds of socket work and enables full link-time optimization in release builds. On `port`, Thin LTO was 6.6% slower by median paired wall time. Charging Tokio's TCP work budget once per completed probe was 10.2% slower. Reusing the cancellation waiter had a 0.983 s median versus 0.981 s after fixing the same connection error in both builds. Full LTO took 1.105 s versus 1.003 s for the same corrected source. [RustScan socket scheduler](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/scanner/mod.rs#L208), [RustScan release profile](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/Cargo.toml#L60)

Repeated runs exposed an early-abort bug in `port`. Darwin returns `EINVAL` if an ephemeral source endpoint matches the destination. `port` now retries that TCP connect once on a fresh socket under the existing deadline. A macOS regression test forces the collision and verifies the retry. Eight full-range trials with the fix reported complete coverage and the exact open set. [Apple XNU TCP source](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_usrreq.c#L1545)

| Scanner | Median wall | Median CPU | Median peak RSS | Exact open set |
|---|---:|---:|---:|---:|
| port, Darwin retry | 0.981 s | 0.903 s | 7.3 MiB | 8/8 |
| RustScan 2.4.1, `b46f982` | 0.938 s | 0.875 s | 4.7 MiB | 8/8 |

A two-worker prototype split the range across two processes with 256 sockets each. Three complete pairs had medians of 0.767 s with two workers and 1.019 s with one. During the fourth pair, the single-process control returned a local `ENOBUFS` error under repeated load. These provisional results leave parallel socket processing as an experiment.

## macOS performance research

A macOS prototype used bounded `kqueue` workers and batched event registration. The timings above are historical results from the stated commits. Performance testing focuses on macOS ARM. [XNU socket readiness source](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/uipc_socket.c#L6707)

`futures-buffered` did not improve speed in the initial complete trials. Compio and Monoio also use platform polling on macOS. Linux's `io_uring` is a separate platform technique. [Buffered futures benchmarks](https://docs.rs/futures-buffered/0.2.14/futures_buffered/struct.BufferUnordered.html), [Compio](https://docs.rs/crate/compio/0.19.2), [Monoio](https://github.com/monoio-rs/monoio), [liburing connect](https://man7.org/linux/man-pages/man3/io_uring_prep_connect.3.html)

The earlier portable Tokio build completed all 65,535 probes in three paced macOS ARM trials. Both tools matched the reference open-port set in every trial.

| Scanner | Median wall | Median CPU | Median peak RSS |
|---|---:|---:|---:|
| RustScan 2.4.1, `b46f982` | 0.811 s | 0.782 s | 4.7 MiB |
| `port`, portable build | 0.818 s | 0.795 s | 7.3 MiB |

## Portable Mio TCP discovery

The comparison uses the full release at `1c9fc7c`, RustScan 2.4.1 at `b46f982`, and the earlier full release at `aaa463f`. An Apple M4 with macOS 27.2.1 ran the tools in rotating order with TCP connect, a 500 ms deadline, and a 512-socket budget. Each full-range run was followed by a two-second pause. Both tools matched the independent loopback reference in every trial. `port` also verified the requested, attempted, and completed counts.

| Workload | Scanner | Median wall | Median CPU | Median peak RSS |
| --- | --- | ---: | ---: | ---: |
| Launch through `--version` | Earlier `port` | 3.76 ms | 2.62 ms | 6.02 MiB |
| | RustScan | 2.68 ms | 1.62 ms | 2.56 MiB |
| | Mio `port` | 2.89 ms | 1.80 ms | 1.95 MiB |
| 32 TCP ports | Earlier `port` | 4.79 ms | 3.37 ms | 6.42 MiB |
| | RustScan | 3.79 ms | 2.45 ms | 3.27 MiB |
| | Mio `port` | 3.87 ms | 2.57 ms | 2.69 MiB |
| 4,096 TCP ports | Earlier `port` | 63.95 ms | 61.67 ms | 7.05 MiB |
| | RustScan | 63.04 ms | 60.17 ms | 4.47 MiB |
| | Mio `port` | 58.86 ms | 55.08 ms | 2.75 MiB |

The table uses 31 runs per executable per workload. RustScan had small median wall and CPU leads at launch and on the 32-port workload. For the 4,096-port workload, `port` led on all three medians and RustScan led at p95 (77 ms versus 107 ms). The three slowest `port` runs each spent 42–62 ms off CPU. The measurement combines socket waits and host scheduling time. The headless benchmark disables interactive rendering and service probes. It includes each tool's output formatting, with JSON for `port` and greppable output for RustScan. A separate 31-pair control on `port` measured 3.93 ms median with JSON and 4.07 ms with native text for 32 ports. Both modes reported the same coverage and open set.

An earlier nine-round full-range series found 0.744 s wall, 0.723 s CPU, and 2.88 MiB peak RSS for the Mio candidate. RustScan recorded 0.823 s wall, 0.802 s CPU, and 4.73 MiB peak RSS. The original `port` recorded 0.823 s wall, 0.800 s CPU, and 7.22 MiB peak RSS. The slowest run in that series was 0.973 s for the candidate and 0.908 s for RustScan.

The final release repeated the full 65,535-port workload in 21 paired rounds. Percentiles use nearest rank, so p95 is the second-slowest sample and p99 is the slowest.

| Scanner | Median wall | p95 wall | p99 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| `port` | 0.765 s | 0.813 s | 0.865 s | 0.746 s | 2.88 MiB |
| RustScan | 0.849 s | 0.896 s | 0.947 s | 0.831 s | 4.73 MiB |

`port` used about 10% less wall and CPU time at the median and 39% less peak RSS. It used less wall time and memory in all 21 pairs and less CPU time in 20. The full-range median rates were about 85,700 ports/s for `port` and 77,200 ports/s for RustScan. All 42 runs matched the reference open set.

### Why the results changed

- **Startup memory.** Earlier builds initialized Apple system frameworks used for TLS before the scan started. A linker-only build brought `--version` to about 2.27 MiB RSS, versus 6.02 MiB before. In a separate seven-round comparison, the linker-only build used 3.5 MiB full-scan RSS. The full executable still calls the same native TLS code when a service check needs it. The build probes linker support and falls back to ordinary linking when the hint is unavailable. [Apple dyld dependency attributes](https://github.com/apple-oss-distributions/dyld/blob/main/other-tools/dyld_info.cpp)
- **Socket scheduling.** RustScan services batches of Tokio futures with an explicit work limit per turn. The earlier `port` used Tokio TCP futures with a buffered stream, per-socket timeouts, and reporting checks. The new implementation uses Tokio for orchestration and a single portable Mio readiness poller for TCP. It reuses bounded socket slots and drives progress with one shared wait, while keeping per-socket deadlines and checking connection errors. Short scans get one nonblocking pass on the calling thread, and the worker takes over when sockets still need to wait. [RustScan scheduler](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/scanner/mod.rs#L208) · [Mio TCP connection checks](https://docs.rs/mio/1.2.5/mio/net/struct.TcpStream.html)
- **Remaining kernel cost.** Separate 1 ms samples found `connect()` in 428 of 676 samples on the original `port` thread, 421 of 727 on the new `port` TCP worker, and roughly 435 of 729 on RustScan's main thread. The lower user-space cost helps the full run, and the kernel connection call still dominates all three profiles.

## Four-scanner loopback comparison

The full release with the Mio TCP engine at `1c9fc7c` ran against RustScan 2.4.1 (`b46f982`), Nmap 7.993, and Naabu 2.8.0 (`0c92bf0`). Three full-range runs per scanner used the same Apple M4 fixture and tool flags listed below. Run order varied, with a two-second pause after each scan. All 12 runs matched the independent reference of four fixture listeners and eight ambient listeners.

| Scanner | Median wall | Median CPU | Median peak RSS | Exact open set |
| --- | ---: | ---: | ---: | ---: |
| `port` | 0.803 s | 0.783 s | 2.88 MiB | 3/3 |
| RustScan | 0.928 s | 0.895 s | 4.58 MiB | 3/3 |
| Nmap | 0.893 s | 0.873 s | 13.27 MiB | 3/3 |
| Naabu | 4.326 s | 5.126 s | 354.94 MiB | 3/3 |

## Routed TCP comparison

These runs measured the route from the same Mac to an anonymous public IPv4 endpoint. Both tools used TCP connect, a 500 ms deadline, and a 512-socket budget. The order alternated across three pairs per workload. The endpoint resolved to the same address at the end of the run.

| TCP ports | Scanner | Median wall | Median CPU | Median peak RSS |
| ---: | --- | ---: | ---: | ---: |
| 4,096 | `port` | 4.052 s | 0.207 s | 2.72 MiB |
| 4,096 | RustScan | 4.055 s | 0.193 s | 4.50 MiB |
| 65,535 | `port` | 64.254 s | 3.790 s | 2.86 MiB |
| 65,535 | RustScan | 64.339 s | 3.536 s | 4.73 MiB |

The 4,096-port findings matched in all three pairs. Full-range findings matched in two of three pairs. A separate full-range diagnostic classified 61 ports as closed and 65,474 as inconclusive after their deadlines expired. Both full-range wall times were close to the roughly 64 seconds required for 128 waves of 500 ms timeouts.

## UDP loopback comparison

Seven rounds compared `port` at `091ecbd`, RustScan 2.4.1, and Naabu 2.8.0 on the same macOS ARM host. Each round rotated the scanner order. A fixture bound 128 UDP ports on loopback. Four returned a datagram regardless of the probe payload and 124 stayed silent. The fixture recorded exactly one datagram per endpoint in every run. All 21 runs reported the exact four-port open set, and `port` recorded 128/128 completed probes each time.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` | 0.620 s | 0.791 s | 0.0163 s | 3.05 MiB |
| RustScan | 0.619 s | 0.626 s | 0.0164 s | 6.84 MiB |
| Naabu | 1.678 s | 1.682 s | 0.0931 s | 60.77 MiB |

All three used a 300 ms deadline and one attempt per port. `port` and RustScan used a 64-probe socket budget, so two waves of silent probes account for about 600 ms. Naabu used UDP connect ports (`u:<port>`), a rate limit of 25,000, and `-warm-up-time 1`. Its median wall time includes that one-second wait. The pinned Naabu version normalizes a zero warm-up to two seconds. [Naabu warm-up validation](https://github.com/projectdiscovery/naabu/blob/0c92bf095e9a6cd886966b9d646f790d9834f52f/pkg/runner/validate.go#L199-L202)

With seven samples, p95 is the slowest run. An earlier seven-pair comparison measured medians of 0.618 s wall, 0.0137 s CPU, and 2.97 MiB peak RSS for `port`, and 0.620 s, 0.0143 s, and 6.84 MiB for RustScan. Nmap's UDP scan required elevated privileges on this host.

## TCP fingerprint discovery control

Seven rounds compared `port` at `091ecbd`, the preceding build at `e4899b8`, and RustScan 2.4.1 over all 65,535 loopback TCP ports with service identification and OS diagnostics disabled. All 21 runs matched the reference open set.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` with optional fingerprint support | 0.721 s | 0.912 s | 0.716 s | 3.05 MiB |
| `port` baseline | 0.760 s | 1.222 s | 0.746 s | 2.97 MiB |
| RustScan | 0.811 s | 0.865 s | 0.794 s | 4.73 MiB |

An initial three-round run favored the `port` baseline by 28 ms at the median. The elapsed-time ordering varied across the two runs. The seven-round median peak RSS was 0.08 MiB higher for `port` with optional fingerprint support.

## Passive rule metadata discovery control

Five alternating pairs per output mode compared `2ffd3cc` with the passive rule metadata build. Both executables scanned all 65,535 loopback TCP ports with `-sT -p- --json`. The open-only case added `--open`. All 20 runs completed the full range and matched the reference open set. The all-ports JSON runs also returned one row per port.

| Output | Build | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | --- | ---: | ---: | ---: | ---: |
| Open-only JSON | Baseline | 0.768 s | 0.838 s | 0.752 s | 3.05 MiB |
| Open-only JSON | Passive metadata | 0.752 s | 0.777 s | 0.737 s | 3.03 MiB |
| All-ports JSON | Baseline | 0.765 s | 0.820 s | 0.758 s | 13.27 MiB |
| All-ports JSON | Passive metadata | 0.735 s | 0.788 s | 0.708 s | 13.84 MiB |

Median peak RSS grew by 0.58 MiB in all-ports JSON. The finding layout has an extra optional metadata pointer, so retaining every closed port exposes that cost. Timing reflects five samples per build per output mode.

## Inventory check discovery control

The build with HTTP title, banner, and certificate checks was compared with `9b61516` on macOS ARM. Startup used 21 alternating `--version` pairs. A seven-pair confirmation used `--json --open -sT -p-` against the loopback fixture. Software identification and inventory checks were disabled in the measured scans. Both full-range series, the initial five pairs and the seven-pair confirmation, matched the reference open set in all 24 runs.

| Workload | Build | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | --- | ---: | ---: | ---: | ---: |
| Startup | Baseline | 2.648 ms | 2.886 ms | 1.673 ms | 2.02 MiB |
| Startup | Inventory checks | 2.680 ms | 2.902 ms | 1.697 ms | 2.08 MiB |
| Full TCP range | Baseline | 0.729 s | 1.160 s | 0.722 s | 3.05 MiB |
| Full TCP range | Inventory checks | 0.738 s | 0.832 s | 0.722 s | 3.19 MiB |

The initial five pairs measured 0.710 s and 0.761 s median wall times for the baseline and inventory builds respectively. The confirmation showed a 9 ms median wall difference and nearly identical median CPU time. The executable grew from 3,447,344 to 3,996,208 bytes.

## Reproduce locally

Start the four loopback listeners and run the standalone executables with their working directories free of scan configuration overrides. The Naabu run used an empty YAML configuration file. Rotate the command order between rounds and compare the reported open ports to the independent reference.

For the full-range paired comparison, warm each executable with `--version`, run 21 pairs, and pause two seconds after each scan. On macOS, prefix each scan command with `/usr/bin/time -l` to record wall time, process CPU time, and peak RSS.

```sh
cargo build --locked --release
target/release/port --json --open -sT -p- 127.0.0.1
nmap -n -Pn -sT -p- --open -T4 --max-retries 0 -oX - 127.0.0.1
naabu -config empty.yaml -host 127.0.0.1 -s c -p 1-65535 -rate 25000 -timeout 500ms -retries 1 -warm-up-time 0 -silent -json -nc -duc
rustscan --no-config --greppable --scripts none -a 127.0.0.1 -r 1-65535 -b 512 -t 500 --tries 1
```

## Scanme reachability check

The [Scanme service](http://scanme.nmap.org/) authorizes limited testing with port scanners. One TCP connect run per tool checked ports 22, 80, 443, 9929, and 31337 on the same address. Both tools found 22, 80, 9929, and 31337 open and 443 closed. Wall time was 174 ms for `port` and 248 ms for Nmap. This is a five-port external reachability check.

The [README screenshot](../assets/scanme-detailed-scan.png) is a separate terminal capture on the same five ports. A detailed `port` scan completed all five, confirmed four open, and observed an Apache header that supplied a Linux hint.

## Masscan source review

Masscan separates packet transmission and response processing into paired workers and uses its own TCP/IP stack. Separating I/O from downstream work is useful for `port`'s connect scanner too. Raw packet rates and completed TCP connect scans measure different operations. Masscan's source was reviewed at revision `8e6b3b0c07a81e8ea61d557c06134a21a6881614` under AGPL-3.0. [Worker orchestration](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/src/main.c#L1161), [license](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/LICENSE)

The native Masscan 1.3.9-integration build passed `--selftest`. A one-port probe bound to `lo0` failed with `FAIL: permission denied` and `if:lo0:init: failed`. macOS restricts the packet capture device on this host. A live Masscan result requires an isolated fixture with packet-capture privileges.

The offline run exercised the full iteration range and sent zero packets. It provides no live timing, coverage, or speed ranking against the connect scanners. [Masscan offline mode](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/README.md#L584)

## Scanner source review

These notes pin the upstream source reviewed during the design of `port`.

### Nmap

The scan engine tracks timing at both group and host scope, while the connect path maps socket outcomes to port states. Service detection has its own lifecycle and matcher. NSE adds rule selection, script loading, and a runtime contract for host and port rules. Carry forward evidence-based states and the separation between discovery and identification. [Scan engine](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/scan_engine.cc#L322), [connect scan](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/scan_engine_connect.cc#L236), [service detection](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/service_scan.cc#L362), [NSE rules](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/nse_main.lua#L614)

### Naabu

The runner can stream discoveries while separate workers enrich them. Its connect verification distinguishes local resource failures from remote refusals. Use separate discovery and enrichment budgets, and make local resource errors visible in the report. [Discovery and enrichment handoff](https://github.com/projectdiscovery/naabu/blob/0c92bf095e9a6cd886966b9d646f790d9834f52f/pkg/runner/runner.go#L351), [connect verification](https://github.com/projectdiscovery/naabu/blob/0c92bf095e9a6cd886966b9d646f790d9834f52f/pkg/scan/connect.go#L14)

### RustScan

RustScan iterates endpoints lazily, limits in-flight socket futures, and bounds work per poll so timeouts and completed sockets can be serviced. It also derives scan capacity from the descriptor limit. Start with standard async socket APIs, bounded concurrency, and measurements under realistic latency and filtering. [Socket scheduler](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/scanner/mod.rs#L218), [descriptor budget](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/main.rs#L321)

## Historical performance audit

### Reproduce

Run on macOS ARM with the normal release executable. The recorded workloads used four ephemeral IPv4 loopback listeners and an independent socket check before and after each workload. They required exact coverage and a matching open-port set. API polling ran against a loopback-only process and measured the time to read each complete, byte-identical terminal response.

```sh
cargo build --workspace --release --locked
/usr/bin/time -l target/release/port --json --open -sT -p- 127.0.0.1
```

Save the original executable before rebuilding. Run trials serially on an idle machine at the sample counts below. Pause two seconds between full-range runs to reduce loopback socket pressure. Record wall time, process CPU time, and peak RSS from `/usr/bin/time -l`.

The JSON discovery cases pass `--open`. The native text case uses `--plain` and verifies the open rows and coverage summary. The interactive case runs a 128-port scan under a pseudo-terminal and verifies the banner and final coverage summary.

Collect profiling evidence separately from timing trials. The allocation pass runs `malloc_history` under malloc stack logging and compares cumulative allocation events immediately before and after the 30 terminal polls.

```sh
target/release/port --json --open -sT -p- 127.0.0.1 > target/profile-scan.json &
scan_pid=$!
sample "$scan_pid" 1 1 -file target/port-sample.txt
wait "$scan_pid"
```

### Original baseline

Revision `7813db9`, Apple M4, macOS 27.2.1, Rust 1.96.0. Latency uses wall time, CPU adds user and system time, and RSS is the median of process high-water marks. p95 and p99 use nearest rank. At seven full-range samples both percentiles report the slowest sample. The first small scan includes a cold launch.

| Workload | Samples | p50 | p95 | p99 | Ports/s at p50 | CPU | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 TCP ports | 25 | 4.83 ms | 8.31 ms | 184.64 ms | 6,628 | 3.09 ms | 6.56 MiB |
| 4,096 TCP ports | 12 | 55.84 ms | 82.69 ms | 82.69 ms | 73,347 | 52.49 ms | 7.19 MiB |
| 65,535 TCP ports | 7 | 817.40 ms | 891.73 ms | 891.73 ms | 80,175 | 795.74 ms | 7.36 MiB |
| Terminal API poll, 16,388 findings | 30 | 1.587 ms | 1.728 ms | 1.756 ms | — | 253.34 ms | 17.63 MiB |

API CPU and RSS cover the server lifetime, including startup, discovery, progress polls, 30 measured terminal polls, and shutdown. A terminal response was about 1.64 MB. Median input and output block counts were zero across all four workloads. Loopback traffic and cached I/O do not contribute to these file block counters. The kernel's cumulative socket memory-denial count stayed at 116 throughout.

### Audit release measurements at `c0ca0e0`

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

### Release options evaluated

| Candidate | 4,096 TCP p50 | 65,535 TCP p50 | Full TCP CPU | Full TCP peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Cargo default release settings, refactored source | 55.59 ms | 826.48 ms | 808.99 ms | 7.31 MiB |
| Thin LTO, one codegen unit | 51.32 ms | 817.33 ms | 787.00 ms | 7.16 MiB |
| Thin LTO with secure mimalloc 0.1.52 | 57.96 ms | 831.38 ms | 810.64 ms | 8.64 MiB |
| Thin LTO with profile-guided optimization | 57.71 ms | 873.17 ms | 846.20 ms | 7.13 MiB |
| Thin LTO with `target-cpu=native` | 60.32 ms | 918.81 ms | 897.97 ms | 7.11 MiB |

The portable release uses Thin LTO and one codegen unit. The executable fell from 2,479,808 to 1,987,216 bytes, a 20% reduction. The medium TCP workload gained 8.3% throughput on the same refactored source. Full-range gains were small and timing varied between runs. The allocator, profile-guided, and native-CPU experiments had five full-range samples apiece. Profile training mixed small, medium, full-range, API, and interactive runs. [Cargo release profiles](https://doc.rust-lang.org/cargo/reference/profiles.html) · [Rust PGO workflow](https://doc.rust-lang.org/rustc/profile-guided-optimization.html) · [Secure mimalloc](https://github.com/purpleprotocol/mimalloc_rust#usage-with-secure-mode)

### What changed

- **API polling.** Running requests serialize a borrowed snapshot. At completion the worker encodes the final snapshot once, keeps shareable bytes, and releases the findings allocation. Retention and deduplication still count the original findings. The API continues to return the same JSON schema and exact terminal response bytes across polls.
- **Text report memory.** The text-only CLI drops each closed finding after accounting for its completed probe. Native text has always omitted closed rows. JSON output and the original library entry point still retain the full report under their existing options.
- **Interactive latency.** Scan completion signals the Ratatui worker immediately. Live frames retain their 125 ms interval. Cancellation or dropping the display ends the worker and clears its line.
- **Probe correctness.** Service probes share the discovery descriptor limit and surface local socket exhaustion in the report. HTTP reuses its read buffer, validates raw response status before cleaning evidence, and can inspect the final response after interim headers. The Windows receive path recognizes a truncated nonempty UDP reply and classifies a Winsock ICMP port-unreachable indication as closed. [Winsock receive errors](https://learn.microsoft.com/windows/win32/api/winsock2/nf-winsock2-recv)
- **Lifecycle and input.** API shutdown cancels and joins its active worker and releases pending request handlers. The CLI passes native filesystem paths to report writes. The allowlist, address pinning, loopback and origin checks, deadlines, and coverage checks remain in effect.
- **Dependencies.** Ratatui 0.30.2 and Crossterm 0.29 replaced dependencies associated with three RustSec warnings. The upgrade uses the supported color conversion API. [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436) · [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253) · [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002)

### Bottlenecks and scope

The original full-range profile recorded 436 of 729 main-thread samples inside Darwin's `connect()`. Socket creation and readiness registration also appeared in the profile. The shared portable TCP engine still pays kernel costs for each attempted connection. The previous [competitor study](#results) found no throughput benefit from `futures-buffered` and inconclusive results from multiple workers under kernel socket pressure.

The profiling and timing fixtures exercise loopback inventory. Routed hosts and filtered UDP ports have different response and timeout characteristics. Raw discovery throughput remained near the original baseline. The largest wall-time gains came from terminal rendering and repeated API polling.

For the newer portable TCP scheduler and macOS startup memory measurements, see the [paired RustScan comparison](#portable-mio-tcp-discovery).

### Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --release
cargo audit --deny warnings
```

All gates passed on macOS ARM, including nine Rust tests. The loopback integration checks covered CLI and API parity, service versions, deduplication, partial progress, cancellation, shutdown during a pending POST, and API request boundaries. The built executable matched the benchmarked binary byte for byte. The audit used RustSec database revision [`7720381`](https://github.com/RustSec/advisory-db/commit/7720381ba9643c278c87f0a39c94c5e129d1522d) with zero advisories or warnings for the locked dependencies.

All-targets compilation checks passed for Windows x86 and x86-64 and for Linux x86, x86-64, ARMv7, and ARM64. Runtime validation was performed on macOS ARM.
