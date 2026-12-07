# port · TCP and UDP port scanner

<img src="assets/port.png" width="96" height="96" alt="Black-and-white pixel-art network jack">

`port` is a fast TCP and UDP port scanner written in Rust for macOS, Linux, and Windows. Find open ports, identify services, and follow scans in a live terminal UI. Export results as text or JSON, or submit scans through the loopback REST API.

![Completed port scan of scanme.nmap.org with four open ports, Apache version and header, and a service-derived Linux hint.](assets/scanme-detailed-scan.png)

Scan only systems you own or have explicit permission to test. [Nmap’s Scanme test host](http://scanme.nmap.org/)

## Quickstart

**macOS and Linux**

```sh
port_installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/port/main/install.sh) && sh -c "$port_installer" && export PATH="$HOME/.local/bin${PATH:+:$PATH}"
```

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/StasonJatham/port/main/install.ps1)))
```

Run `port --version` in the same terminal. Use the same installer to upgrade. [GitHub releases](https://github.com/StasonJatham/port/releases)

## Examples

### CLI

```sh
port -p 22,80,443 --open 127.0.0.1
port --details -p 22,80,443 -oJ inventory.json 127.0.0.1
port -sT -sU -p T:8080,U:53 --json 127.0.0.1
```

Run `port --help` for the full menu. Use `-p-` to select all 65,535 ports, `-sV` for service identification, `-sC` for built-in read-only checks, and `-O` for TCP fingerprints and OS hints. [Agent skill and CLI reference](.agents/skills/port/SKILL.md)

Select individual inventory checks with `--script`, such as `banner`, `http-title`, `http-server-header`, or `ssl-cert`.

### API

Start the API with an explicit target allowlist.

```sh
port serve --allow 127.0.0.1
```

Submit a scan from another terminal and replace `SCAN_ID` with the returned `id` to follow its progress.

```sh
curl -fsS http://127.0.0.1:8080/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","flags":["-sV","-p","8080,8443"]}'
curl -fsS 'http://127.0.0.1:8080/v1/scans/SCAN_ID'
```

Equivalent submissions share a job ID while active and for up to 60 seconds after completion. [OpenAPI spec](docs/openapi.yaml) · [Standalone Rust web UI example](examples/web-ui/README.md)

## Benchmarks

These measurements ran on an Apple M4 with macOS 27.2.1. The charts show median wall time, CPU time, and peak memory. [Benchmark methods, data, and performance history](docs/BENCHMARKS.md)

### Full-range loopback TCP

All 42 runs in the paired RustScan comparison found the reference open ports. `port` finished in 0.765 s at the median and used 2.88 MiB of peak memory.

![Full-range loopback TCP comparison of port and RustScan.](assets/benchmark-loopback-current.png)

### Four-scanner loopback TCP

All 12 runs found the reference open ports. [Masscan test notes](docs/BENCHMARKS.md#masscan-source-review)

![Full-range TCP loopback comparison of port, RustScan, Nmap, and Naabu. Peak memory uses a logarithmic scale.](assets/benchmark-loopback-four-way.png)

### Routed TCP

Both scanners spent most of the full-range run waiting for probe deadlines. [Coverage and open-set comparisons](docs/BENCHMARKS.md#routed-tcp-comparison)

![Routed TCP benchmark comparing port and RustScan across 4,096 and 65,535 ports.](assets/benchmark-routed.png)

Across 21 UDP loopback scans, `port`, RustScan, and Naabu all found the same four responders. `port` and RustScan finished near 0.62 s at the median. [UDP results and Naabu warm-up notes](docs/BENCHMARKS.md#udp-loopback-comparison)

## Sources and License

`port` and its examples are released under the [MIT License](LICENSE).

Thank you to the maintainers and contributors of [Nmap](https://github.com/nmap/nmap), [Naabu](https://github.com/projectdiscovery/naabu), [RustScan](https://github.com/bee-san/RustScan), [Masscan](https://github.com/robertdavidgraham/masscan), and [Ratatui](https://ratatui.rs/). The scanners informed the design and run as separate benchmark tools. Nmap publishes its own licensing terms for its code and fingerprint data. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)
