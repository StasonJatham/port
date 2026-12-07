# Agent instructions for port

Read [the project plan](docs/PLAN.md) before changing behavior. The order of priorities is discovery speed, resource usage, and feature depth. Correct port states and scan coverage are required for every performance comparison.

- Keep the scanner in Rust with one shared library and one `port` executable. Keep terminal formatting and HTTP out of the scan engine. Implement the next milestone before adding a new dependency or interface.
- Keep code free of comments, including doc comments.
- Use one full build and the same scanner on macOS, Windows, and Linux. Embed runtime assets in the executable. Benchmark on macOS ARM and verify compilation for the Windows and Linux targets.
- Keep work and memory bounded. Treat local socket exhaustion as a scan error. Preserve uncertainty when TCP times out or UDP is silent. Cancel and release resources from every entry point.
- Keep interactive banners and progress on stderr. Preserve parseable JSON on stdout and use a shared, versioned result model for files and the HTTP API. Cap terminal update frequency and restore terminal state on exit.
- Support Nmap flag semantics where documented. Record deliberate differences in the compatibility table. Use upstream code as a reference and keep local checkouts in the ignored `.references/` directory. Review licensing before integrating Nmap data, scripts, or subprocess output.
- Use independently authored, named, read-only inventory checks with per-check deadlines. Keep the HTTP API loopback-only and constrained to explicitly allowed targets. Validate all target addresses before a scan and hold them fixed for the job.
- Keep [the OpenAPI contract](docs/openapi.yaml) in sync with HTTP behavior. Resolve equivalent submissions to one job ID before starting work, including during cancellation.
- Use loopback and isolated fixtures for routine testing and performance work. Keep live test targets outside public commits, docs, fixtures, and CI. Run only on assets you are authorized to test.
- Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` once the Rust crate exists. For performance changes, record fixture coverage, wall time, CPU time, and peak RSS.
