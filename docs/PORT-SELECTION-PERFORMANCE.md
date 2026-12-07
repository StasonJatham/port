# Named port selection performance

Port resolves bracketed named ranges with binary searches on the port-sorted upstream service catalog. Each range visits only its matching registrations. The port union grows to the largest selected port. Protocol qualifiers, numeric selectors, service names, wildcards, and the scan report format retain their existing semantics.

## Results

Measured on macOS ARM64 with Rust 1.96 and locked release binaries. The baseline was `3d560b8`. The fixture used 128 single-port named ranges from the [pinned Nmap service table](https://github.com/nmap/nmap/blob/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35/nmap-services), plus three loopback TCP listeners. Both builds completed all 131 endpoints and returned the same three open ports in every timed run.

| Workload | Median wall before → after | p95 wall before → after | p99 wall before → after |
| --- | ---: | ---: | ---: |
| Warm REST resubmission, 30 pairs | 10.98 → 8.40 ms | 30.53 → 16.65 ms | 33.79 → 19.48 ms |
| CLI named ranges, 15 pairs | 112.75 → 102.34 ms | 3,244 → 19,962 ms | 3,244 → 19,962 ms |

Warm REST submissions reused the same job ID for each build. Median latency improved by 23.4%, or 1.31× at the same request concurrency. The CLI median process CPU time fell from 18.86 to 16.19 ms, and median peak RSS was 5.11 MiB for both. CLI wall-time tails had substantial host contention. The CPU profile for full-range TCP discovery was dominated by kernel connection setup. The timing runs recorded zero median block input and output operations. The allocation trace attempt failed on the benchmark host.

## Reproduce

Build the baseline and candidate with `cargo build --locked --workspace --release`. Put the pinned `nmap-services` in an isolated `PORT_CACHE_DIR`. Bind TCP listeners on `127.0.0.1` at ports 22007, 22019, and 27234.

```sh
ranges=$(
  awk '{split($2, p, "/"); if (p[2] == "tcp" && p[1]+0 >= 22020 && p[1]+0 <= 38383 && p[1]+0 != 27234) print p[1]}' "$PORT_CACHE_DIR/nmap-services" |
    sort -nu | head -128 | awk '{printf ",[%s]", $1}'
)
/usr/bin/time -lp "$binary" --json -sT --open -p "22007,22019,27234$ranges" 127.0.0.1
```

For REST, start each binary with `serve --bind 127.0.0.1:0`. Set `base` to the server's reported URL and submit a scan with the same selection.

```sh
jq -n --arg ports "22007,22019,27234$ranges" \
  '{target:"127.0.0.1",flags:["-sT","--open","-p",$ports]}' |
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "$base/v1/scans"
```

Poll `GET /v1/scans/{id}` until the first job completes. Run three warmup pairs and 30 measured pairs of equivalent submissions, alternating which build runs first. Verify HTTP 200, reuse of the original job ID, and identical reports apart from elapsed time.
