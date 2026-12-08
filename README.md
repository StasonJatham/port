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

## Usage

### CLI

```sh
port -p 22,80,443 --open 127.0.0.1
port --details -p 22,80,443 -oJ inventory.json 127.0.0.1
port -sT -sU -sV -p T:8080,U:53 --json 127.0.0.1
```

- Use `-sV` for service and version detection. Add `-sC` for HTTP titles or `--script http-headers` for HTTP response headers.
- Use `-F`, `--top-ports`, or `--port-ratio` to select ports by frequency. `-p` and `--exclude-ports` also accept service names and patterns.
- Use `-O` for OS evidence, `--traceroute` for route diagnostics, and `port match-os fingerprint.txt` to score a saved plain-text OS fingerprint.
- Use `--json` for stdout, `-oJ` for a JSON file, or `-oN` for a text file. Add `--reason` to show uncertain states in text output.

Port downloads upstream fingerprint data on first use and refreshes it after seven days. Run `port update` to refresh it immediately. [CLI reference](.agents/skills/port/SKILL.md) · [Nmap data](https://github.com/nmap/nmap)

### REST API

```sh
port serve
```

From another terminal, submit a scan and poll the returned job ID.

```sh
curl -fsS http://127.0.0.1:8080/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","flags":["-sV","-p","8080,8443"]}'
curl -fsS 'http://127.0.0.1:8080/v1/scans/SCAN_ID'
```

The API listens on loopback and reports coverage, latency, CPU, peak memory, and measured probe traffic. [OpenAPI spec](docs/openapi.yaml) · [Rust web UI example](examples/web-ui/README.md)

## Benchmarks

Median wall time across three runs scanning all 65,535 TCP ports on Apple M4 loopback. Each build listed here found the reference open set in every run.

| Scanner | Median wall time |
| --- | ---: |
| Port v0.6.0 | 0.936 s |
| RustScan 2.4.1 | 0.950 s |
| Nmap 7.993 | 1.062 s |

[Methods, CPU, memory, and service inventory results](docs/BENCHMARKS.md#v060-verification)

## License

Port and its examples are MIT licensed. [License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)
