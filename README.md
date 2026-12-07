# port · TCP and UDP port scanner

<img src="assets/port.png" width="96" height="96" alt="Black-and-white pixel-art network jack">

`port` is a fast TCP and UDP port scanner written in Rust for macOS, Linux, and Windows. Find open ports and identify running services on a single host without administrator privileges. Follow scans in a live terminal UI, export text or JSON reports, or submit scans through the loopback REST API.

**Topics** · [port-scanner](https://github.com/topics/port-scanner) · [port-enumeration](https://github.com/topics/port-enumeration) · [service-discovery](https://github.com/topics/service-discovery) · [rust](https://github.com/topics/rust) · [cli](https://github.com/topics/cli)

Scan only systems you own or have explicit permission to test.

## Install

On macOS or Linux, paste this into sh, Bash, or Zsh.

```sh
port_installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/port/main/install.sh) && sh -c "$port_installer" && export PATH="$HOME/.local/bin${PATH:+:$PATH}"
```

On Windows, paste this into PowerShell.

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/StasonJatham/port/main/install.ps1)))
```

The installer verifies the latest release binary and installs it for your user account. Run `port --version` in the same terminal. Run the same installer again to upgrade. [GitHub releases](https://github.com/StasonJatham/port/releases)

## Run

```sh
port -sT -p- --open 127.0.0.1
port -sT -sU -p T:8080,U:53 --json 127.0.0.1
port -sV -sC -p 8080,8443 -oJ inventory.json 127.0.0.1
port -A -p http,https --tcp-timeout 750ms --max-rate 100 127.0.0.1
```

With no port list, TCP checks 34 common ports and UDP checks 12 common ports. `-p-` selects 1 through 65,535 for each chosen protocol. `-oN` writes native text and `-oJ` writes JSON. Native text omits closed ports from the table. Use `--open` to limit either format to confirmed open ports.

Interactive scans show the pixel-art logo. Longer scans open a live dashboard with coverage, elapsed time, probe counts, and recent findings. The layout adapts when you resize the terminal. At completion, the full report prints in normal terminal scrollback. Use `--plain` for plain text or set `NO_COLOR` for a monochrome dashboard.

`-sV` identifies SSH, SMTP, FTP, and VNC greetings, HTTP response headers and TLS peer fingerprints on selected ports, and supported MySQL, MariaDB, Redis, and Memcached services. For UDP it uses protocol-aware DNS and NTP probes on their standard ports. `-sC`, `--script default`, and `--script safe` select the built-in read-only `http-headers` and `ssh-greeting` checks. Use `--details` to combine identification and the default checks.

`-O` reports OS hints inferred from service evidence. `--traceroute` uses the operating system's route utility when available. `-A` combines these diagnostics with service identification and the default read-only checks.

Use `--tcp-timeout` and `--udp-timeout` to set the deadline per attempt. Values default to milliseconds and accept the suffixes `ms`, `s`, and `m`. `--max-retries` retries timed-out discovery probes. `--max-rate` limits discovery starts per second across TCP and UDP. The default deadlines remain 500 ms for TCP and 300 ms for UDP.

Run `port update <service-matches-file>` to validate and cache an independently licensed passive TCP fingerprint file. CLI service detection (`-sV`, `-A`, `-O`, or `--details`) reads the cached copy. Run `port update` with a newer file to refresh it. Set `PORT_CACHE_DIR` to use a custom cache directory, or pass `--service-matches <file>` for a one-off override. [Match-rule syntax and update workflow](docs/PLAN.md#service-match-rules)

UDP reports a nonempty reply as open and a connection refusal as closed when the OS delivers it. Silence and empty replies are reported as `open|filtered`. The latter also avoids counting the scanner's own empty datagrams on loopback.

## Portability

Each supported platform uses one build with the full CLI, service checks, Ratatui view, and HTTP API. Releases cover Apple silicon and Intel Macs, Windows x86 and x86-64, and Linux x86, x86-64, ARMv7 hard-float, and ARM64. The startup logo is embedded, and the executable can run from any directory.

Build with `cargo build --release --locked`. On Linux, install your distribution's OpenSSL development package and `pkg-config` before building. Windows uses the MSVC Rust toolchain. [Native TLS backends](https://docs.rs/native-tls/latest/native_tls/)

Windows x86 and x86-64, plus Linux x86, x86-64, ARMv7, and ARM64, pass `cargo check --all-targets`. Runtime tests and benchmarks run on macOS ARM.

## HTTP API

```sh
port serve --allow 127.0.0.1
curl -sS http://127.0.0.1:8080/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","flags":["-sT","-p","8080,8443"]}'
```

Poll `GET /v1/scans/{id}` for status, coverage, and current findings. Use `DELETE /v1/scans/{id}` to cancel. Equivalent requests share a job ID while active and for up to 60 seconds afterward. The API accepts one active job and scans addresses explicitly supplied with `--allow`. [OpenAPI contract](docs/openapi.yaml)

Run the standalone Rust web UI example to submit scans from a browser and watch results as they arrive. [Web UI example](examples/web-ui/README.md)

## Benchmarks

These benchmarks ran on an Apple M4 with macOS 27.2.1. Values are medians. Wall time includes process startup and output formatting. [Methodology and reproduction commands](docs/BENCHMARKS.md)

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

### UDP loopback comparison

Both scanners found the same four responders in seven paired scans across 128 UDP ports. [UDP methodology and tail latency](docs/BENCHMARKS.md#udp-loopback-comparison)

| Scanner | Wall time | CPU time | Peak RSS |
| --- | ---: | ---: | ---: |
| `port` | 0.618 s | 0.0137 s | 2.97 MiB |
| RustScan 2.4.1 | 0.620 s | 0.0143 s | 6.84 MiB |

## What’s still missing

| Area | Remaining work |
| --- | --- |
| Service fingerprinting | Full Nmap probe database and rule compatibility. Passive match rules and the built-in probes cover a subset of services. |
| Script compatibility | Full NSE script execution is outside the read-only inventory scope. The supported selectors run built-in checks. |
| OS detection | Native TCP/IP stack fingerprints and Nmap's OS database. The current diagnostics report service-derived OS hints. |
| Validation | Live Masscan measurements and runtime testing on Windows and Linux. |

The current scope is unprivileged discovery of one target per scan, with text and JSON output. The loopback API runs one active job at a time and retains completed results in memory for up to 60 seconds. [Project plan and compatibility details](docs/PLAN.md)

## Sources

The Nmap Project informed `port`'s CLI conventions and passive rule syntax. The Nmap Public Source License (NPSL) describes the terms for Nmap's upstream code and fingerprint data. `port` ships independently implemented scanner and inventory checks. The benchmark tools run as separate executables. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)

- [Performance audit and reproduction commands](PERFORMANCE.md)
- [Project plan, compatibility, and source review](docs/PLAN.md)
- [Agent instructions](AGENTS.md)
