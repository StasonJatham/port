# TCP discovery benchmarks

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

Seven alternating pairs compared `port` and RustScan 2.4.1 on the same macOS ARM host. A fixture bound 128 UDP ports on loopback. Four returned a datagram and 124 stayed silent. Both scanners used 64 in-flight probes, a 300 ms deadline, and one attempt per port. All 14 runs reported exactly the four responding ports, and `port` recorded complete coverage.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` | 0.618 s | 0.852 s | 0.0137 s | 2.97 MiB |
| RustScan | 0.620 s | 0.622 s | 0.0143 s | 6.84 MiB |

Two waves of silent probes account for about 600 ms of each run. With seven samples, p95 is the slowest observed run. Nmap's UDP scan required elevated privileges on this host.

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

## Masscan source review

Masscan separates packet transmission and response processing into paired workers and uses its own TCP/IP stack. Separating I/O from downstream work is useful for `port`'s connect scanner too. Raw packet rates and completed TCP connect scans measure different operations. Masscan's source was reviewed at revision `8e6b3b0c07a81e8ea61d557c06134a21a6881614` under AGPL-3.0. [Worker orchestration](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/src/main.c#L1161), [license](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/LICENSE)

The native Masscan 1.3.9-integration build passed `--selftest`. A one-port probe bound to `lo0` failed with `FAIL: permission denied` and `if:lo0:init: failed`. macOS restricts the packet capture device on this host. A live Masscan result requires an isolated fixture with packet-capture privileges.

The offline run exercised the full iteration range and sent zero packets. It provides no live timing, coverage, or speed ranking against the connect scanners. [Masscan offline mode](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/README.md#L584)
