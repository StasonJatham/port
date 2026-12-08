# port · TCP and UDP port scanner

<img src="assets/port.png" width="64" height="64" alt="Black-and-white pixel-art network jack">

## Intro

`port` inventories TCP and UDP services on macOS, Linux, and Windows. Scan from the terminal, export JSON, or submit jobs to the local REST API.

## Quickstart

**macOS and Linux (zsh, Bash, or sh)**

```sh
port_installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/port/main/scripts/install.sh) && eval "$port_installer"
```

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/StasonJatham/port/main/scripts/install.ps1)))
```

`port` is available in the same shell and in new terminals. The installers fetch the latest published build. [GitHub releases](https://github.com/StasonJatham/port/releases)

## Usage

```sh
port -p 22,80,443 127.0.0.1
```

[CLI examples](docs/USAGE.md#cli) · [REST API walkthrough](docs/USAGE.md#rest-api) · [OpenAPI](docs/openapi.yaml) · [Web UI example](examples/web-ui/README.md)

## Benchmarks

Compare discovery and service inventory by coverage, wall time, CPU time, and memory. [Benchmark results and method](docs/BENCHMARKS.md)

## Development

Use stable Rust and run `cargo test --locked` from the checkout. [Project layout and verification](docs/CONTRIBUTING.md) · [Security reporting](docs/SECURITY.md)

## License

Port and its examples are MIT licensed. [License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)
