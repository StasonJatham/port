# port · TCP and UDP port scanner

<img src="assets/port.png" width="64" height="64" alt="Black-and-white pixel-art network jack">

## Intro

`port` is a fast Rust port scanner for macOS, Linux, and Windows. Discover open TCP and UDP ports, identify services and versions, and watch findings appear in the terminal. Report in text or JSON, or submit scans through the local REST API.

![Finished detailed scan of scanme.nmap.org, showing four open TCP ports, the observed Apache version, and a service-derived Linux hint.](assets/scanme-detailed-scan.png)

Run the examples on loopback or use a target you have permission to scan.

## Quickstart

**macOS and Linux**

```sh
port_installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/port/main/install.sh) && sh -c "$port_installer" && export PATH="$HOME/.local/bin${PATH:+:$PATH}"
```

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/StasonJatham/port/main/install.ps1)))
```

Check `port --version` and `port --help` in the same terminal. Use the same installer to upgrade. [GitHub releases](https://github.com/StasonJatham/port/releases)

## Examples

### CLI

```sh
port -p 22,80,443 --open 127.0.0.1
port --details -p 22,80,443 -oJ inventory.json 127.0.0.1
port -sT -sU -p T:8080,U:53 --json 127.0.0.1
```

`--details` and `-sV` fetch supported passive Nmap fingerprints on first use and refresh them after seven days. The CLI and API share the cache. Use `port -update` to refresh it immediately. [Nmap data source](https://github.com/nmap/nmap/blob/master/nmap-service-probes) · [CLI reference and agent skill](.agents/skills/port/SKILL.md)

### Nmap reports

Run your installed Nmap to use its fingerprint databases and scripts. Import a saved report to view Nmap’s service versions, script output, OS matches, and routes in `port`.

```sh
nmap -sT -sV -p 8080 -oX scan.xml 127.0.0.1
port import-nmap scan.xml
port import-nmap --json scan.xml
```

The installed Nmap release supplies the rule and script versions. `port` reads the saved file and outputs text or JSON. [Nmap XML format](https://nmap.org/book/output-formats-xml-output.html)

### API

Start the API with an explicit target allowlist. Its version scans use the same fingerprint cache as the CLI and pick up cache updates on new jobs.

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

Poll `GET /v1/scans/{id}` for status, coverage, and current findings. `DELETE /v1/scans/{id}` requests cancellation. Equivalent submissions share a job ID while active or retained. [OpenAPI spec](docs/openapi.yaml) · [Rust web UI example](examples/web-ui/README.md)

## Benchmarks

These Apple M4 measurements cover discovery and service identification. [Methods, versions, and results](docs/BENCHMARKS.md)

### Service versions and HTTP headers

RustScan with its Nmap follow-up and `port` discovery followed by the same Nmap run took 6.689 s and 6.671 s respectively, including JSON import. Both returned the same versions, fingerprints, and HTTP details. Native `port -sV` identified OpenSSH passively. HTTP headers and page titles came from the external Nmap follow-up. [Service benchmark](docs/BENCHMARKS.md#tcp-inventory-with-service-versions-and-http-headers)

### Full-range loopback TCP

All 42 runs in the paired RustScan comparison found the reference open ports. `port` finished in 0.765 s at the median and used 2.88 MiB of peak memory.

![Full-range loopback TCP comparison of port and RustScan.](assets/benchmark-loopback-current.png)

### Four-scanner loopback TCP

All 12 runs found the reference open ports. Masscan's live run required packet-capture privileges on the test Mac. [Masscan test notes](docs/BENCHMARKS.md#masscan-source-review)

![Full-range TCP loopback comparison of port, RustScan, Nmap, and Naabu. Peak memory uses a logarithmic scale.](assets/benchmark-loopback-four-way.png)

### Routed TCP

Both scanners spent most of the full-range run waiting for probe deadlines. The routed target is anonymous. [Coverage and open-set comparisons](docs/BENCHMARKS.md#routed-tcp-comparison)

![Routed TCP benchmark comparing port and RustScan across 4,096 and 65,535 ports.](assets/benchmark-routed.png)

Across 21 UDP loopback scans, `port`, RustScan, and Naabu all found the same four responders. `port` and RustScan finished near 0.62 s at the median. [UDP results and Naabu warm-up notes](docs/BENCHMARKS.md#udp-loopback-comparison)

## Sources and License

`port` and its examples use the permissive MIT License. [License text](LICENSE)

Thank you to the maintainers and contributors of the scanners that informed the design and to the Ratatui team for the terminal UI library. [Nmap](https://github.com/nmap/nmap) · [Naabu](https://github.com/projectdiscovery/naabu) · [RustScan](https://github.com/bee-san/RustScan) · [Masscan](https://github.com/robertdavidgraham/masscan) · [Ratatui](https://ratatui.rs/)

Nmap publishes separate license terms for its code, scripts, and fingerprint data. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)
