# port · TCP and UDP port scanner

<img src="assets/port.png" width="64" height="64" alt="Black-and-white pixel-art network jack">

## Intro

`port` is a fast Rust port scanner for macOS, Linux, and Windows. Discover open TCP and UDP ports, identify services and versions, and watch findings appear in the terminal. Report in text or JSON, or submit scans through the local REST API.

![Finished detailed scan of scanme.nmap.org, showing four open TCP ports, the observed Apache version, and a service-derived Linux hint.](docs/figures/scanme-detailed-scan.png)

Run the examples on loopback or use a target you have permission to scan.

## Quickstart

**macOS and Linux (zsh, Bash, or sh)**

```sh
port_installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/port/main/scripts/install.sh) && eval "$port_installer"
```

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/StasonJatham/port/main/scripts/install.ps1)))
```

`port` is available immediately in the same shell and in new terminals. Run `port update` to upgrade Port and refresh its catalogs. [GitHub releases](https://github.com/StasonJatham/port/releases)

## Usage

```sh
port -p 22,80,443 --open 127.0.0.1
port -sV -p 22,80,443 --json 127.0.0.1
port serve
```

[CLI reference](docs/USAGE.md#cli) · [API examples](docs/USAGE.md#rest-api) · [OpenAPI](docs/openapi.yaml)

### Configuration

Set `PORT_CACHE_DIR` to choose where Port stores upstream fingerprint data. Run `port update` to refresh it. The API defaults to `127.0.0.1:8080`. Use `port serve --bind` to set its loopback address and `--allow <ip>` to restrict scan targets. [Web UI example](examples/web-ui/README.md)

## Benchmarks

Median wall time across three runs scanning all 65,535 TCP ports on Apple M4 loopback. Each build listed here found the reference open set in every run.

| Scanner | Median wall time |
| --- | ---: |
| Port v0.6.0 | 0.936 s |
| RustScan 2.4.1 | 0.950 s |
| Nmap 7.993 | 1.062 s |

[Methods, CPU, memory, and service inventory results](docs/BENCHMARKS.md#v060-verification)

## Development

Use stable Rust and run `cargo test --locked` from the checkout. [Project layout and verification](docs/CONTRIBUTING.md) · [Security reporting](docs/SECURITY.md)

## License

Port and its examples are MIT licensed. [License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)
