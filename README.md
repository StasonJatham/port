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

## Sources and benchmarks

`port` implements its scanner and inventory checks independently. The competitor tools are separate benchmark executables. Upstream code, service databases, and NSE scripts are excluded from the build. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)

- [Full-range TCP benchmark](docs/BENCHMARKS.md)
- [Performance audit and reproduction commands](PERFORMANCE.md)
- [Project plan, compatibility, and source review](docs/PLAN.md)
- [Agent instructions](AGENTS.md)
