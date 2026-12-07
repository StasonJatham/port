# port · TCP and UDP port scanner

<img src="assets/port.png" width="64" height="64" alt="Black-and-white pixel-art network jack">

## Intro

`port` is a fast Rust port scanner for macOS, Linux, and Windows. Discover open TCP and UDP ports, identify services and versions, and watch findings appear in the terminal. Report in text or JSON, or submit scans through the local REST API.

![Finished detailed scan of scanme.nmap.org, showing four open TCP ports, the observed Apache version, and a service-derived Linux hint.](assets/scanme-detailed-scan.png)

Run the examples on loopback or use a target you have permission to scan.

## Quickstart

**macOS and Linux (zsh, Bash, or sh)**

```sh
port_installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/port/main/install.sh) && eval "$port_installer"
```

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/StasonJatham/port/main/install.ps1)))
```

`port` is available immediately in the same shell and in new terminals. Use the same installer to upgrade. [GitHub releases](https://github.com/StasonJatham/port/releases)

## Examples

### CLI

```sh
port -p 22,80,443 --open 127.0.0.1
port --details -p 22,80,443 -oJ inventory.json 127.0.0.1
port -sT -sU -sV -p T:8080,U:53 --json 127.0.0.1
port -sC --http-ports 8080 -p 8080 --json 127.0.0.1
```

`--details` and `-sV` match passive TCP fingerprints and use reviewed upstream probes, including HTTP, HTTPS, Redis, and Remote Desktop. For web services on nonstandard ports, pass `--http-ports` or `--https-ports` with the selected TCP ports. UDP inventory uses upstream DNS, NTP, SIP, CoAP, rpcbind, XDMCP, and OpenAFS probes on their supported ports. The executable fetches rules on first use and refreshes them after seven days. [Nmap probe data](https://github.com/nmap/nmap/blob/master/nmap-service-probes)

Version detection defaults to intensity 9 (`--version-all`). TCP prioritizes the probes registered for each open port, then tries other reviewed probes by rarity. UDP selects reviewed probes by upstream port registrations and uses their fallback rules to identify replies. Below intensity 9, a `softmatch` narrows follow-up probes to those that can identify the tentative service. Unidentified open TCP and UDP endpoints can receive a service-name hint from the full cached upstream catalog. [Nmap probe selection](https://nmap.org/book/vscan-fileformat.html)

`port update` publishes the complete service-name, service-probe, and OS-reference files together with the reviewed NSE scripts. Each scan pins its cache generation. A successful update reclaims obsolete managed generations after their readers release them. The update prints the generation’s coverage report path, including upstream revisions, digests, record counts, and live inventory omissions. [Nmap data](https://github.com/nmap/nmap)

`-sC` and `--script http-title` display the title from a captured HTTP response. `--script http-headers` displays the headers from the captured GET response, including duplicates in wire order. Both run the digest-verified upstream scripts in a bounded Lua environment. [Nmap http-title](https://nmap.org/nsedoc/scripts/http-title.html) · [Nmap http-headers](https://nmap.org/nsedoc/scripts/http-headers.html)

Use `-F` for the 100 highest-frequency ports per protocol, `--top-ports <count>` to choose the count, or `--port-ratio <ratio>` to set a frequency threshold. `-p` and `--exclude-ports` accept service names, wildcard masks, and bracketed ranges from the cached Nmap service table. Quote selectors such as `'http*'` so your shell passes them to `port`. [Nmap service table](https://github.com/nmap/nmap/blob/master/nmap-services) · [CLI reference and agent skill](.agents/skills/port/SKILL.md)

The live view and default text report show confirmed open and closed ports. Use `--open` to show only open ports or `--reason` to include uncertain states and reasons in the text report. JSON and API results include uncertain states by default.

`--scan-delay 50ms` spaces discovery attempts. `--host-timeout 2s` stops a running scan at its deadline and preserves partial results in a `failed` report. `--traceroute` uses native ICMP. Linux reports a notice if the host denies unprivileged ICMP sockets. [Hoptrace permission behavior](https://docs.rs/hoptrace/0.1.0/hoptrace/#permissions)

`-O` reports the local OS on loopback. For remote hosts, it collects OS labels and CPEs emitted by upstream Nmap service matches and includes the source ports in the report. Missing, unclassified, and conflicting evidence yields `unknown`. TCP socket diagnostics and the catalog’s family reference are separate fields. [Nmap OS database format](https://nmap.org/book/osdetect-fingerprint-format.html)

`port match-os fingerprint.txt` or `port match-os scan.xml` compares a saved Nmap IPv4 subject against upstream reference weights and prints JSON. Pass up to 16 files for an ordered JSON array. Each XML file must contain one host and one OS fingerprint. The report includes up to five ranked family candidates when enough comparable evidence is available. Sparse, ambiguous, and IPv6 subjects return `unknown`. The command works offline with a cached catalog. A reference label describes the matched network stack. Use guest inventory to verify the installed OS release. [Nmap OS database format](https://nmap.org/book/osdetect-fingerprint-format.html)

### Nmap reports

Import an existing Nmap XML report to view its service versions, script output, OS matches, and routes in `port`.

```sh
port import-nmap scan.xml
port import-nmap --json scan.xml
```

`port` reads the saved file and outputs text or JSON. [Nmap XML format](https://nmap.org/book/output-formats-xml-output.html)

### API

Start the loopback API with `port serve` and specify the target in each scan request. Use `--allow <ip>` to opt into an IP allowlist. Version scans use the same fingerprint cache as the CLI and pick up cache updates on new jobs.

```sh
port serve
```

Submit a scan from another terminal and replace `SCAN_ID` with the returned `id` to follow its progress.

```sh
curl -fsS http://127.0.0.1:8080/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","flags":["-sV","-p","8080,8443"]}'
curl -fsS 'http://127.0.0.1:8080/v1/scans/SCAN_ID'
```

Poll `GET /v1/scans/{id}` for status, coverage, and current findings. `DELETE /v1/scans/{id}` requests cancellation. Equivalent requests share an active job and reuse the newest completed result for up to 30 minutes. Add `"ignore_cache": true` to the POST body to request a fresh scan. [OpenAPI spec](docs/openapi.yaml) · [Rust web UI example](examples/web-ui/README.md)

Two distinct loopback scans can run together and share the process socket budget. A remote scan uses the exclusive slot. [OpenAPI spec](docs/openapi.yaml)

Submit one saved Nmap subject as `{"fingerprint":"..."}` to `POST /v1/os/match`. It returns the same JSON as `port match-os` using the installed catalog. [OS matching endpoint](docs/openapi.yaml)

Each snapshot includes `stats` with elapsed time, phase durations, scan rate, outcome counts, process CPU time, peak resident memory, and probe traffic. `port_timings` gives discovery duration and attempts plus separate timing for TCP service probes or completed UDP response matching when available. Traffic measures socket data from TCP service probes and UDP discovery. [Metrics schema](docs/openapi.yaml)

## Benchmarks

On Apple M4, Port v0.6.0 took 0.936 s to scan all 65,535 TCP ports and 1.801 s for matched service inventory on a separate 128-port fixture. [Wall time, CPU, peak memory, and coverage](docs/BENCHMARKS.md#v060-verification)

These Apple M4 measurements cover discovery and service identification. [Methods, versions, and results](docs/BENCHMARKS.md)

### Service versions and web metadata

Native `port` v0.5.0 with `-sV --script http-title` took 2.305 s at the median versus 12.499 s for RustScan with Nmap at light version intensity. Both found the same open ports, OpenSSH and HTTPS product versions and CPEs, and HTTP and HTTPS headers and titles across five rounds of 65,527 loopback ports. [Service benchmark](docs/BENCHMARKS.md#native-web-and-dns-version-inventory)

![Median wall time, CPU time, and peak memory for native port v0.5.0 and RustScan with Nmap service inventory.](assets/benchmark-service-inventory.png)

### Full-range loopback TCP

All 27 runs found the reference open ports. `port` v0.5.0 took 0.734 s and used 3.27 MiB peak memory at the median. RustScan 2.4.1 took 0.823 s and used 4.73 MiB. [Discovery benchmark](docs/BENCHMARKS.md#v050-verification)

![Median wall time, CPU time, and peak memory for full-range TCP discovery with port v0.5.0, port v0.4.0, and RustScan 2.4.1.](assets/benchmark-loopback-current.png)

### Four-scanner loopback TCP

Eight rounds per scanner covered all 65,535 TCP ports using the published macOS ARM build of `port` v0.5.0. [Results and coverage checks](docs/BENCHMARKS.md#four-scanner-loopback-comparison)

![Median wall time, CPU time, and peak memory for full-range TCP discovery with port v0.5.0, RustScan 2.4.1, Nmap 7.993, and Naabu 2.8.0. Peak memory uses a logarithmic scale.](assets/benchmark-loopback-four-way.png)

### Historical routed TCP

Both scanners spent most of the full-range run waiting for probe deadlines. The routed target is anonymous. [Coverage and open-set comparisons](docs/BENCHMARKS.md#routed-tcp-comparison)

![Median wall time, CPU time, and peak memory for port and RustScan across 65,535 routed TCP ports.](assets/benchmark-routed.png)

Across 21 UDP loopback scans, `port`, RustScan, and Naabu all found the same four responders. `port` and RustScan finished near 0.62 s at the median. Separate inventory runs confirmed the SIP and CoAP fixtures in 11.5 ms and returned the OpenAFS fixture version in 11.0 ms at the median. [UDP discovery](docs/BENCHMARKS.md#udp-loopback-comparison) · [SIP and CoAP](docs/BENCHMARKS.md#udp-sip-and-coap-inventory) · [OpenAFS](docs/BENCHMARKS.md#cached-service-names-and-udp-openafs-inventory)

## Sources and License

`port` and its examples use the permissive MIT License. [License text](LICENSE)

Thank you to the maintainers and contributors of the scanners that informed the design and to the Ratatui team for the terminal UI library. [Nmap](https://github.com/nmap/nmap) · [Naabu](https://github.com/projectdiscovery/naabu) · [RustScan](https://github.com/bee-san/RustScan) · [Masscan](https://github.com/robertdavidgraham/masscan) · [Ratatui](https://ratatui.rs/)

Nmap publishes separate license terms for its code, scripts, and fingerprint data. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)

PCRE2 provides a bounded interpreter for compatible upstream fingerprints outside Rust's linear regex engine. Hoptrace provides native ICMP tracing on macOS and Linux. Lua and mlua run the reviewed NSE inventory script. [Third-party notices](THIRD_PARTY_NOTICES.md)
