# port project plan

Build a Rust CLI that quickly answers two questions for an authorized host. Which ports are open, and what is listening? Optimize full-range TCP discovery first, keep UDP evidence explicit, and make deeper identification opt-in. The release targets macOS on Apple silicon, Windows x86 and x86-64, and Linux x86, x86-64, ARMv7, and ARM64 with TCP and UDP discovery, service hints, text and JSON, a live Ratatui view, and a small loopback HTTP API.

## Source review

The references are shallow Git checkouts under `.references/`. The links pin the files reviewed. Implement `port` independently.

### Nmap

The scan engine tracks timing at both group and host scope, while the connect path maps socket outcomes to port states. Service detection has its own lifecycle and matcher. NSE adds rule selection, script loading, and a runtime contract for host and port rules. Carry forward evidence-based states and the separation between discovery and identification. [Scan engine](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/scan_engine.cc#L322), [connect scan](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/scan_engine_connect.cc#L236), [service detection](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/service_scan.cc#L362), [NSE rules](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/nse_main.lua#L614)

### Naabu

The runner can stream discoveries while separate workers enrich them. Its connect verification distinguishes local resource failures from remote refusals. Use separate discovery and enrichment budgets, and make local resource errors visible in the report. [Discovery and enrichment handoff](https://github.com/projectdiscovery/naabu/blob/0c92bf095e9a6cd886966b9d646f790d9834f52f/pkg/runner/runner.go#L351), [connect verification](https://github.com/projectdiscovery/naabu/blob/0c92bf095e9a6cd886966b9d646f790d9834f52f/pkg/scan/connect.go#L14)

### RustScan

RustScan iterates endpoints lazily, limits in-flight socket futures, and bounds work per poll so timeouts and completed sockets can be serviced. It also derives scan capacity from the descriptor limit. Start with standard async socket APIs, bounded concurrency, and measurements under realistic latency and filtering. [Socket scheduler](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/scanner/mod.rs#L218), [descriptor budget](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/main.rs#L321)

### Masscan

Masscan separates raw packet transmission from response processing and uses its own TCP/IP stack. Compare that discovery-only design separately from TCP connect scans. Keep `port`'s socket discovery independent of service identification and rendering. [Worker orchestration](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/src/main.c#L1161), [license](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/LICENSE)

## Architecture

Use one Cargo crate with a library for validating requests, running a scan, and producing typed findings. `src/main.rs` owns argument parsing and cancellation. `src/scan.rs` owns discovery and state classification, `src/service.rs` owns identification, and `src/report.rs` owns the report contract. Add `src/tui.rs` and `src/api.rs` at their milestones. Use Mio for TCP discovery, Tokio for orchestration and the remaining socket I/O, Serde for JSON, Ratatui with Crossterm for the interactive UI, and Axum for HTTP.

Validate one explicit hostname or IP per request. A hostname can resolve to several addresses. Validate and pin the selected addresses before probing and attach the responding address to each result. Reuse typed scan options and port validation across both entry points. Run connect-based discovery unprivileged with per-operation deadlines and a bounded socket budget that leaves capacity for the process to function. Track completed and unattempted ports so errors and cancellation preserve coverage information.

Emit confirmed discoveries as they arrive. Enrich them with a separate bounded budget. If enrichment is busy, discovery can finish and remaining work can drain from the discovered endpoint records. Use a single report sorted by address, transport, and port for reproducibility. Record the observed port state and its reason, plus optional service name, product, version, confidence, and evidence. A label inferred from the port number is a hint. Bound target-supplied response fields and escape terminal control characters.

## Compatibility

| Flag or capability | Planned behavior |
| --- | --- |
| `-p`, `-p-`, `--exclude-ports` | Numeric ports, common service names, ranges, and `T:` / `U:` selectors. `-p-` covers 1–65,535. Service-name globs remain outside the supported subset. |
| `-sT`, `-sU` | TCP connect and UDP. TCP is the default when no scan type is given. Use both flags to scan both transports. |
| `-n`, `-6`, `-Pn`, `--open` | Skip reverse DNS, select IPv6, accept explicit targets without host discovery, and show confirmed open ports only, respectively. |
| `-sV` | Opt into read-only TCP identification and protocol-aware DNS and NTP probes on UDP ports 53 and 123. Service and version labels come from observed responses where available. |
| `-sC`, `--script <name>` | Select built-in read-only checks. `default` and `safe` select the default set. |
| `-O`, `--traceroute`, `-A` | Report OS hints from observed service data, run a bounded numeric route trace using the system utility, or run both alongside version and default checks. |
| `--tcp-timeout`, `--udp-timeout`, `--max-retries`, `--max-rate` | Set per-attempt discovery deadlines, retry timed-out probes, and pace TCP and UDP discovery with one shared rate limit. Coverage still counts each endpoint once. |
| `-oN <file>`, `-oJ <file>`, `--json` | Write native text or JSON report files, or JSON to stdout. `-oJ` is specific to `port`. |

Use an independently authored common-port list as the default. Keep the list documented and repeatable. Keep output to native text and JSON. [Nmap port syntax](https://nmap.org/book/man-port-specification.html), [version detection](https://nmap.org/book/man-version-detection.html), [script semantics](https://nmap.org/book/man-nse.html), [OS detection](https://nmap.org/book/man-os-detection.html), [`-A` behavior](https://nmap.org/book/man-misc-options.html)

### Nmap fingerprint data

Nmap service fingerprints (`nmap-service-probes`) and network-stack OS fingerprints (`nmap-os-db`) are separate datasets with separate matching behavior. Nmap's license explicitly addresses reading or including its data and purpose-built execution and parsing. Review permissions for the exact revision and proposed use before integrating either dataset or an Nmap adapter. If service rule use is approved, establish a documented supported subset against independently authored fixtures and validate individual probes against the read-only inventory scope. Record unsupported directives, rule versions, and match differences before claiming compatibility. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html), [service probe format](https://nmap.org/book/vscan-fileformat.html)

### Service match rules

The CLI accepts separately maintained, independently licensed match files. Rules apply to complete passive TCP greeting lines. A hard match provides observed service metadata and a soft match is a hint when built-in detection has no result. The API accepts the built-in checks through its existing flag tokens.

```text
match example m|^Example/([0-9.]+)| p/Example/ v/$1/
softmatch example m|^Example|
```

The file uses Rust byte regexes with optional `i` and `s` flags. The optional `p` and `v` fields expand numbered captures into product and version fields. This is a match-only subset. The input file cannot supply network payloads or run code.

Keep the source file outside the repository and refresh the cache explicitly with `port update <service-matches-file>`. A failed update preserves the previous copy. CLI TCP service detection reads the cached rules from the user's cache directory. Use `PORT_CACHE_DIR` to relocate the cache and `--service-matches <file>` to override it for one scan. Built-in checks are maintained with the application.

## Delivery milestones

### 1. TCP discovery and plain output

- [x] Implement port selection, target validation, the TCP connect engine, scan-wide cancellation, and a text report. Confirm an accepted connection as open, a refusal as closed, and a timeout as inconclusive. Report local exhaustion and missed work explicitly.
- [ ] Verify on loopback with known listeners and closed ports. Use an isolated filtered fixture for timeout behavior and exercise cancellation with in-flight work. Measure headless full-range TCP before adding service probes.

### 2. UDP and the JSON contract

- [x] Classify a matching, nonempty UDP reply as open and a reliable port-unreachable signal as closed. Report silence and empty replies as `open|filtered` and distinguish local errors. Document the results that each operating system can observe reliably.
- [x] Define JSON schema version 1 with targets, elapsed time, coverage, terminal job status, and sorted findings. Include stable protocol and state strings. Use one report writer for stdout and JSON files. Write files atomically so a write failure preserves any existing report.
- [ ] Verify a replying UDP socket, a silent listener, an unbound port, combined TCP/UDP scans, and parsing of redirected JSON. Confirm that cancellation preserves partial results and explicitly reports incomplete coverage. [Nmap UDP state reference](https://nmap.org/book/scan-methods-udp-scan.html)

### 3. Service details and checks

- [x] Implement `-sV` and a small registry of local, read-only inventory checks for `-sC` and named selection. Run checks against discovered endpoints under separate time and response size limits. Use observed bytes to support a version claim and leave unrecognized versions empty.
- [ ] Test with local HTTP, SSH greeting, and TLS fixtures, including malformed and very slow responses. Confirm that enabling enrichment preserves discovery coverage and that cancellations close all connections.

### 4. Ratatui live view

- [x] Use the [monochrome startup mark](../assets/port-banner.txt) on stderr for interactive scans. Show a responsive Ratatui dashboard with scan coverage, elapsed time, discovery rate, and recent findings with service details. Use color for state and progress, following `NO_COLOR` and terminal capabilities.
- [x] Use plain text when stderr is redirected or `--plain` is set. Use the plain `port` wordmark on terminals too narrow for the banner. Keep JSON mode free of terminal decoration and restore the terminal on success, error, and Ctrl-C. Verify on a pseudo-terminal and through a pipe. [Ratatui render loop](https://ratatui.rs/concepts/rendering/)

### 5. Local HTTP API

- [x] Implement the [OpenAPI contract](openapi.yaml). `POST /v1/scans` takes one `target` and an array of CLI flag tokens. Parse tokens with the shared CLI scan-option parser and validate the API's supported subset. Pass typed options directly to the scanner. Keep `port serve` on loopback with an explicit target allowlist, pinned addresses, bounded request size, and cross-origin rejection.
- [x] `GET /v1/scans/{id}` returns the shared JSON report with status, coverage, and current findings. `DELETE /v1/scans/{id}` requests cancellation and preserves the report for polling.
- [x] Normalize the target, pinned address set, and effective scan options after applying defaults. Equivalent requests include reordered flags and equivalent port selections. Check for an existing job and reserve a new job atomically before starting work. Return `202` for a new job and `200` with the same ID for an equivalent active or retained job. Keep one scan active through cancellation and cleanup, and return `409` for a different scan while busy. Retain up to 32 terminal reports for 60 seconds in memory with a shared budget of 262,144 findings, evicting the oldest first. A single larger report can use the entire cache. An expired or evicted job releases its request identity.
- [ ] Test simultaneous equivalent submissions against a fixture with a counted scan start. Require one invocation and one ID, including during cancellation. Verify a different request gets `409`, polling shows partial findings before completion, a retry of a retained result returns its ID, an expired request can start again, and the final report matches CLI JSON.

### 6. Performance release gate

- [ ] Benchmark on macOS ARM and verify compilation for the Windows and Linux targets. Cover a full TCP range of 65,535 ports with known open listeners, mostly closed ports, and a filtered case. Record UDP separately because silence and rate-limited errors affect its completion time.
- [ ] Compare discovery to RustScan, Naabu, Nmap, and Masscan on the same fixtures, recording each tool's version, scan method, timeout, and coverage. Report time to first open port, time to all known open ports, total time, CPU time, and peak RSS. Measure service enrichment and interactive rendering separately.
- [ ] Require zero missed known listeners and zero falsely confirmed open ports in the reference fixtures before comparing timings. Treat Masscan as the single-target TCP discovery speed reference. Publish performance claims only for measured results with comparable coverage and clearly stated test conditions.

The [benchmark report](BENCHMARKS.md) records the macOS loopback and routed comparisons. A live Masscan run requires packet-capture access. Native Windows and Linux runtime tests remain open.
