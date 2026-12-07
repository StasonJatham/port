# Agent instructions for port

Read the [port usage skill](.agents/skills/port/SKILL.md) before changing public behavior. The order of priorities is discovery speed, resource usage, and feature depth. Correct port states and scan coverage are required for every performance comparison.

- Keep the scanner in Rust with one shared library and one `port` executable. Keep terminal formatting and HTTP out of the scan engine. Reuse code and prefer stable, maintained Rust libraries when they solve the problem. Keep custom implementations where measurements justify them. Review licensing, dependency features, and advisory status before adding a library.
- Keep code free of comments, including doc comments.
- Use one full build and the same scanner on macOS, Windows, and Linux. Embed runtime assets in the executable. Benchmark on macOS ARM and verify compilation for the Windows and Linux targets.
- Keep work and memory bounded. Treat local socket exhaustion as a scan error. Preserve uncertainty when TCP times out or UDP is silent. Cancel and release resources from every entry point.
- Keep interactive banners and progress on stderr. Preserve parseable JSON on stdout and use a shared, versioned result model for files and the HTTP API. Cap terminal update frequency and restore terminal state on exit.
- Support Nmap flag semantics where documented. Record supported behavior in the port usage skill. Use upstream code as a reference and keep local checkouts in the ignored `.references/` directory. Review licensing before integrating Nmap data, scripts, or subprocess output.
- Keep `port` scans standalone. The Rust executable performs CLI and API scans and writes its own results. Use Nmap as the upstream source of rule data. Run RustScan's own Nmap follow-up in service benchmarks.
- Use externally supplied Nmap-format fingerprints as the native service-identification source for CLI scans and the HTTP API. Load shared rules for TCP version scans and approved DNS version scans. Keep fingerprint maintenance upstream and refresh the cache with `port -update`. Never substitute independently authored fingerprints or scripts. Use saved Nmap reports for NSE results.
- Keep passive fingerprints outside the repository. Share one cache with first-use fetch, seven-day refresh, and an immediate `port -update`. Validate each replacement and retain the last valid rules on a failed refresh.
- Keep fingerprint matching and HTTP inventory bounded. Use the reviewed upstream `GetRequest` and `DNSVersionBindReq` payloads on their supported ports. Collect web metadata from bounded responses on the pinned endpoint. Keep the inventory TLS context isolated from authenticated downloads. Keep the HTTP API loopback-only and constrained to explicitly allowed targets. Validate all target addresses before a scan and hold them fixed for the job.
- Keep [the OpenAPI contract](docs/openapi.yaml) in sync with HTTP behavior. Resolve equivalent submissions to one job ID before starting work, including during cancellation.
- Use loopback and isolated fixtures for routine testing and performance work. Keep private test targets outside public commits, docs, fixtures, and CI. Run only on assets you are authorized to test.
- Preserve public Rust, CLI, and HTTP contracts. Keep authorization, coverage, deadlines, and validation in place when optimizing.
- Capture a release baseline before optimizing. Profile first and compare equivalent workloads after each candidate. Keep changes supported by reproducible measurements in the [benchmark report](docs/BENCHMARKS.md). Record coverage, latency percentiles, throughput, CPU time, peak RSS, and available allocation and I/O evidence.
- Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, `cargo build --workspace --release`, and `cargo audit`.
- Commit and push small, verified milestones frequently.
