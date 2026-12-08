# Agent instructions for Port

Port is a cross-platform TCP and UDP service inventory tool written in Rust. Correctness, security, and complete coverage are prerequisites. Optimize discovery speed first, resource efficiency second, and feature depth third. Keep the implementation maintainable.

Before changing public behavior, read the [Port skill](.agents/skills/port/SKILL.md), the [usage guide](docs/USAGE.md), and the applicable contracts.

## Architecture and Rust

- Maintain one shared Rust library and one standalone executable. Separate the scan engine, service identification, terminal rendering, and HTTP transport. Share scan and result logic across CLI and API.
- Keep one full build on macOS, Linux, and Windows. Embed runtime assets in the executable and handle platform differences explicitly.
- Use stable Rust 2024 and standard Cargo conventions. Keep modules cohesive and private where possible. Reuse parsing, validation, and state transitions. Prefer clear types and ownership to additional allocation, shared state, or abstraction.
- Prefer safe Rust and maintained dependencies. Keep necessary unsafe code small and validate its invariants. Review maintenance, features, security advisories, and licenses before adding dependencies. Keep custom implementations where measurements justify them.
- Report recoverable errors with context. Use checked conversions at input boundaries. Keep code free of comments and doc comments. Express intent through names, types, and structure.
- Preserve public Rust APIs, CLI flags and exit codes, JSON schemas, and HTTP behavior unless the task explicitly changes them.

## Scan safety and correctness

- Treat arguments, requests, network responses, catalogs, and scripts as untrusted. Validate sizes, counts, timeouts, redirects, memory, and computational work. Sanitize output and paths. Keep untrusted data out of shell commands.
- Validate every resolved target address before admitting a job. Enforce configured IP allowlists and pin approved addresses. Keep the API loopback-only. Isolate scan-target TLS from authenticated downloads and preserve download certificate and hostname verification.
- Bound sockets, tasks, queues, retries, buffers, and in-flight work. Preserve admission control, deadlines, cancellation, partial findings, and coverage from every entry point. Release resources on success, error, timeout, and cancellation.
- Preserve state and uncertainty. TCP timeouts and silent UDP responses are inconclusive without confirming evidence. Treat local socket exhaustion and resource failures as scan errors.
- Test on loopback or isolated fixtures by default. Scan only authorized assets. Keep private targets and captured data out of public commits, docs, fixtures, logs, and CI.

## Upstream inventory and cache

- Follow documented Nmap flag semantics. Use upstream Nmap service fingerprints, full TCP and UDP service tables, port frequencies, OS references, and reviewed scripts. Keep registration hints, response-derived evidence, and OS references distinct.
- Keep Port scans standalone. Use upstream data directly in Rust, without Nmap subprocesses. Run RustScan's actual Nmap follow-up in service benchmarks. Keep reference checkouts in ignored `.references/` and review licensing and provenance before integrating upstream material.
- Preserve upstream probe registration, rarity, and fallback semantics. Keep linear regex matching as the default. Bound PCRE2 fallback work and memory.
- Use only reviewed, digest-validated inventory probes on their approved ports. The reviewed probes are `GetRequest`, `redis-server`, `DNSVersionBindReq`, `NTPRequest`, `SIPOptions`, `coap-request`, `RPCCheck`, `xdmcp`, and `AFSVersionRequest`. Restrict explicit HTTP and HTTPS probes to selected TCP ports.
- Run only the reviewed upstream `http-title.nse` and `http-headers.nse`. Verify each pinned SHA-256 digest and give the bounded Lua environment access only to the captured response.
- Keep upstream fingerprints, catalogs, and scripts out of Git. Use one managed cache with first-use retrieval, seven-day refresh, and immediate `port update`. Validate replacements and retain the last valid data after failure.
- Pin one complete catalog generation per applicable scan, with source revisions, digests, and record counts. Report live inventory omissions while keeping probe traffic within the reviewed set.

## CLI, API, and reports

- Use Ratatui for terminal presentation. Keep banners and live progress on stderr and JSON on stdout. Cap updates and restore terminal state on every exit.
- Keep the standard text footer concise. Show collected host diagnostics in verbose text output. Preserve a shared, versioned result model for CLI files and the HTTP API.
- Keep the [OpenAPI contract](docs/openapi.yaml) and [usage guide](docs/USAGE.md) in sync with public behavior.
- Resolve equivalent API submissions to one job ID before execution, including concurrent submissions and cancellation races.

## Performance and verification

- Capture a release baseline before optimizing and profile first. Compare equivalent targets, protocols, port ranges, settings, and completed coverage. Preserve authorization, deadlines, scan states, and resource limits.
- Benchmark on macOS ARM and verify Windows and Linux builds. Record latency percentiles, throughput, CPU time, peak RSS, coverage, and available allocation and I/O evidence in [the benchmark report](docs/BENCHMARKS.md).
- Test changed behavior and relevant failure paths. Exercise parsing, timeouts, state transitions, cancellation, and report compatibility where affected. Run the required checks and any applicable cross-target, package, and loopback checks.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo build --workspace --release --locked
cargo audit
```

Review the diff, report verification and any limitations, and commit and push small, verified milestones.
