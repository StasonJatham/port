# port

<img src="assets/port.png" width="96" height="96" alt="Black-and-white pixel-art network jack">

`port` is a Rust TCP and UDP port scanner for authorized inventory of a single host. Run it unprivileged from the terminal or through a loopback HTTP API.

## Run

```sh
cargo build --release --locked
target/release/port -sT -p- --open 127.0.0.1
target/release/port -sT -sU -p T:8080,U:53 --json 127.0.0.1
target/release/port -sV -sC -p 8080,8443 -oJ inventory.json 127.0.0.1
```

With no port list, TCP checks 34 common ports and UDP checks 12 common ports. `-p-` selects 1 through 65,535 for each chosen protocol. `-oN` writes native text and `-oJ` writes JSON. Native text omits closed ports from the table. Use `--open` to limit either format to confirmed open ports.

Interactive scans show the pixel-art logo. Longer scans open a live dashboard with coverage, elapsed time, probe counts, and recent findings. The layout adapts when you resize the terminal. At completion, the full report prints in normal terminal scrollback. Use `--plain` for plain text or set `NO_COLOR` for a monochrome dashboard.

`-sV` identifies recognized service greetings, HTTP response headers on conventional ports, and TLS peer fingerprints. `-sC` enables the read-only `http-headers` and `ssh-greeting` checks. Select either check with `--script`. `--details` combines identification and the default checks. Nmap's `-A` and `-O` return an unsupported diagnostic.

UDP reports a nonempty reply as open and a connection refusal as closed when the OS delivers it. Silence and empty replies are reported as `open|filtered`. The latter also avoids counting the scanner's own empty datagrams on loopback.

## Portability

Each supported platform uses one build with the full CLI, service checks, Ratatui view, and HTTP API. The same TCP and UDP scanner runs on Apple silicon, Windows x86 and x86-64, and Linux x86, x86-64, ARMv7, and ARM64. The startup logo is embedded, and the executable can run from any directory.

Build with `cargo build --release --locked`. On Linux, install your distribution's OpenSSL development package and `pkg-config` before building. Windows uses the MSVC Rust toolchain. [Native TLS backends](https://docs.rs/native-tls/latest/native_tls/)

Windows x86 and x86-64, plus Linux x86, x86-64, ARMv7, and ARM64, pass `cargo check --all-targets`. Runtime tests and benchmarks run on macOS ARM.

## HTTP API

```sh
target/release/port serve --allow 127.0.0.1
curl -sS http://127.0.0.1:8080/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","flags":["-sT","-p","8080,8443"]}'
```

Poll `GET /v1/scans/{id}` for status, coverage, and current findings. Use `DELETE /v1/scans/{id}` to cancel. Equivalent requests share a job ID while active and for up to 60 seconds afterward. The API accepts one active job and scans addresses explicitly supplied with `--allow`. [OpenAPI contract](docs/openapi.yaml)

## Benchmarks

These are TCP connect scans on an Apple M4 with macOS 27.2.1. Values are medians. Wall time includes process startup and output formatting. [Methodology and reproduction commands](docs/BENCHMARKS.md)

### Current full-range loopback

In 21 paired runs over 65,535 ports, `port` used about **10% less wall and CPU time** and **39% less peak memory** than RustScan. All 42 runs matched the reference open set.

![Current loopback benchmark comparing port and RustScan on wall time, CPU time, and peak RSS.](assets/benchmark-loopback-current.png)

| Scanner | Wall time | CPU time | Peak RSS |
| --- | ---: | ---: | ---: |
| `port` | 0.765 s | 0.746 s | 2.88 MiB |
| RustScan 2.4.1 | 0.849 s | 0.831 s | 4.73 MiB |

### Four-scanner loopback comparison

The current `port` executable ran alongside RustScan, Nmap, and Naabu on the same fixture. All 12 full-range runs matched the reference open set. Masscan's live benchmark stopped at macOS packet-capture permissions. [Four-scanner methodology](docs/BENCHMARKS.md#four-scanner-loopback-comparison) · [Masscan test notes](docs/BENCHMARKS.md#masscan-source-review)

![Current loopback comparison of port, RustScan, Nmap, and Naabu. Peak RSS uses a logarithmic scale.](assets/benchmark-loopback-four-way.png)

| Scanner | Wall time | CPU time | Peak RSS |
| --- | ---: | ---: | ---: |
| `port` | 0.803 s | 0.783 s | 2.88 MiB |
| RustScan 2.4.1 | 0.928 s | 0.895 s | 4.58 MiB |
| Nmap 7.993 | 0.893 s | 0.873 s | 13.27 MiB |
| Naabu 2.8.0 | 4.326 s | 5.126 s | 354.94 MiB |

### Routed TCP comparison

Three paired runs per workload used the same anonymous IPv4 endpoint, a 500 ms deadline, and 512 sockets in flight. In a separate diagnostic, **65,474 of 65,535 probes hit the deadline**, which put both scanners near 64 seconds. Their open-port sets matched in two of the three full-range pairs. [Routed benchmark details](docs/BENCHMARKS.md#routed-tcp-comparison)

![Routed benchmark showing similar wall time for port and RustScan, with lower peak RSS for port and lower CPU time for RustScan.](assets/benchmark-routed.png)

| TCP ports | Scanner | Wall time | CPU time | Peak RSS |
| ---: | --- | ---: | ---: | ---: |
| 4,096 | `port` | 4.052 s | 0.207 s | 2.72 MiB |
| 4,096 | RustScan 2.4.1 | 4.055 s | 0.193 s | 4.50 MiB |
| 65,535 | `port` | 64.254 s | 3.790 s | 2.86 MiB |
| 65,535 | RustScan 2.4.1 | 64.339 s | 3.536 s | 4.73 MiB |

## What’s still missing

| Area | Remaining work |
| --- | --- |
| TCP service fingerprinting | Broader service identification and compatibility with Nmap's service fingerprint rules. The current checks cover recognized greetings, HTTP headers on selected ports, and TLS fingerprints. |
| UDP service identification | Protocol-aware UDP probes and version detection. UDP discovery currently sends empty datagrams and uses port-based service hints. |
| Script compatibility | Nmap NSE compatibility. `-sC` and `--script` select the built-in `http-headers` and `ssh-greeting` checks. |
| Nmap flags | OS fingerprinting (`-O`), traceroute, full `-A` behavior, and named port selections such as `-p http`. |
| Scan controls | User-configurable deadlines, retry counts, and rate limits. |
| Validation | Live Masscan and comparative UDP benchmarks, plus runtime testing on Windows and Linux. |

The current scope is unprivileged discovery of one target per scan, with text and JSON output. The loopback API runs one active job at a time and retains completed results in memory for up to 60 seconds. [Project plan and compatibility details](docs/PLAN.md)

## Sources

`port` implements its scanner and inventory checks independently. The competitor tools are separate benchmark executables. Upstream code, service databases, and NSE scripts are excluded from the build. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)

- [Performance audit and reproduction commands](PERFORMANCE.md)
- [Project plan, compatibility, and source review](docs/PLAN.md)
- [Agent instructions](AGENTS.md)
