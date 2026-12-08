# Contributing

## Project layout

```text
.
├── .agents/skills/port/   CLI and REST usage reference
├── .cargo/               Native dependency build settings
├── .github/workflows/    Change checks and tagged releases
├── assets/               Shared logo and terminal banner
├── docs/                 OpenAPI contract, benchmark reports, and figures
├── examples/web-ui/      Standalone Axum example with its own lockfile
├── scripts/              Release verification
├── src/                  Rust library and port executable
└── tests/                CLI and REST integration tests
```

`src/main.rs` handles CLI arguments and output. `src/api.rs` handles the loopback HTTP server. Both use the scan engine in `src/scan.rs` and the report types in `src/report.rs`. Service inventory and upstream catalog handling live in `src/service/` and `src/service_rules/`. The standalone web example proxies the API and has no role in the scanner build. [OpenAPI contract](openapi.yaml) · [CLI and REST reference](../.agents/skills/port/SKILL.md)

The root Cargo manifest builds the Rust library and the `port` binary. The root installers are public entry points used by the README and release checks. Keep generated output in Cargo's `target/` directories and local benchmark work in `benchmarks/`. Keep upstream reference checkouts under `.references/`.

## Local checks

Use stable Rust from rustup, a system C toolchain, and Python 3 for the release smoke test. Install the Rustfmt and Clippy components. Run these commands from the repository root.

```sh
rustup component add rustfmt clippy
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo build --workspace --release --locked
python3 scripts/release_smoke.py target/release/port
cargo test --manifest-path examples/web-ui/Cargo.toml --locked
```

Use `target/release/port.exe` for the smoke test on Windows. The smoke test uses temporary loopback fixtures, checks TCP service matching and UDP discovery, and compares CLI and REST findings. Run `cargo package --locked` from a clean checkout to verify the source package. GitHub releases publish binaries. [Cargo package reference](https://doc.rust-lang.org/cargo/commands/cargo-package.html)

## Dependencies and releases

Keep both lockfiles committed. For a dependency update, review the upstream release notes and the lockfile diff, then run the checks above and `cargo audit` for both lockfiles. The CI workflow checks pull requests and pushes to `main` and scans Git history with redaction. Its action revisions and downloaded audit tools are pinned.

A matching `v*` tag starts the separate release workflow. It builds the platform matrix, smoke-tests runnable targets, writes SHA-256 files, publishes the assets, and verifies the public installers. Update the version in the root manifest and lockfile before tagging. [CI workflow](../.github/workflows/ci.yml) · [Release workflow](../.github/workflows/release.yml)

Record performance results with fixture scope and coverage in the benchmark documentation. Keep private targets and captured responses out of commits. [Benchmarks](BENCHMARKS.md) · [Performance audit](PERFORMANCE.md)
