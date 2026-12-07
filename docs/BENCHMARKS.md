# Full-range TCP loopback benchmark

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

## macOS native TCP discovery

The new path runs two `kqueue` workers within the same 512-socket budget. It batches event registrations and reads Darwin's refusal error from the readiness notification, avoiding a separate socket-error lookup for each refused port. The discovery-only build uses this engine without starting Tokio or loading the system TLS frameworks. The default build retains the CLI, API, and enrichment features. [XNU socket readiness source](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/uipc_socket.c#L6707)

`futures-buffered` was evaluated as a pooled replacement for the existing futures queue. Its lower allocation count in library benchmarks did not translate to a speed win in our initial complete trials. Compio and Monoio also use platform polling on macOS. Linux's `io_uring` can submit asynchronous TCP connects and remains a separate platform result to measure. [Buffered futures benchmarks](https://docs.rs/futures-buffered/0.2.14/futures_buffered/struct.BufferUnordered.html), [Compio](https://docs.rs/crate/compio/0.19.2), [Monoio](https://github.com/monoio-rs/monoio), [liburing connect](https://man7.org/linux/man-pages/man3/io_uring_prep_connect.3.html)

The first unpaced trial hit system socket-buffer pressure and was discarded. In paced tests, the three-worker variant used more CPU with similar wall time. The `poll()` variant took 0.536 s versus 0.429 s for the two-worker `kqueue` build.

The final comparison used five rotating rounds and a two-second pause between runs. Each tool matched the stable reference set. Both `port` builds completed all 65,535 probes per run, and the system counter for denied network memory requests stayed constant.

| Scanner | Median wall | Median CPU | Median peak RSS | Exact open set |
|---|---:|---:|---:|---:|
| RustScan 2.4.1, `b46f982` | 0.812 s | 0.779 s | 4.7 MiB | 5/5 |
| `port`, full | 0.441 s | 0.852 s | 6.8 MiB | 5/5 |
| `port`, discovery-only | 0.438 s | 0.850 s | 2.2 MiB | 5/5 |

The discovery-only build delivered 1.85× the throughput and used 53% less peak memory in this comparison. Aggregate CPU time was 9% higher. [Build command and supported options](../README.md#macos-discovery-only-build)

## Reproduce locally

Start the four loopback listeners and run the standalone executables with their working directories free of scan configuration overrides. The Naabu run used an empty YAML configuration file. Rotate the command order between rounds and compare the reported open ports to the independent reference.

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
