# Using Port

Run Port on a host and ports you have permission to scan. Check the [quick start](../README.md#quickstart) to install it. Run `port --help` for scan options and `port <command> --help` for command options.

Use the CLI for one-off scans and the loopback REST API for job IDs, progress, and cancellation. The examples below use loopback.

## CLI

```sh
port --json -sT -p 22,80,443 127.0.0.1
port --json -sT -sU -sV -p T:8080,U:53 127.0.0.1
```

- Choose `-sT` for TCP and `-sU` for UDP. With both, qualify separate port lists with `T:` and `U:`. Use `-6` for IPv6 and `-p-` when the entire port range is in scope.
- Use `-F` for the 100 most common ports per protocol, `--top-ports <count>` for a different count, or `--port-ratio <ratio>` for a frequency threshold above 0 and below 1. Use `-p` for an explicit scope. Quote service selectors such as `'http*'` and `'[1-1024]'` in shell commands.
- Add `-sV` for TCP fingerprints, Remote Desktop and Redis identification, web headers and titles, and DNS, NTP, SIP, CoAP, rpcbind, XDMCP, and OpenAFS identification on supported UDP ports. Use `--http-ports <ports>` or `--https-ports <ports>` for web services on nonstandard ports within the TCP scan scope.
- `--details` is a Port alias for `-sV`. Port accepts `-n`, `-Pn`, and `-r` for Nmap compatibility because it skips reverse DNS and host discovery and scans in ascending order by default.
- Version detection defaults to intensity 9 for reviewed queries. `--version-light` limits the rarity of unregistered TCP probes to 2 before a soft match. UDP inventory uses reviewed payloads on their registered ports and applies upstream response fallbacks. Below intensity 9, a soft match narrows follow-up probes to those that can identify the tentative service. Open ports without a fingerprint can receive a registration hint from the upstream catalog.
- Run `port update` to check GitHub for a newer stable build and refresh the upstream catalogs and reviewed scripts. Port verifies the release SHA-256 checksum before replacing the installed executable. The next invocation runs the new version.
- The update summary includes the binary version, passive fingerprint count, and how many catalog files changed. Run `port update --verbose` for the coverage report path. The report includes revisions, digests, record counts, and live omissions.
- Use `-sC` or `--script http-title` for the reviewed title script. Use `--script http-headers` for the captured GET headers in wire order. Read the selected entry in `service.fingerprint.scripts`. For `-O`, read `host_diagnostics[].os.evidence` for the upstream OS labels, CPEs, and source ports, and `nmap_os_reference` for the matching family when present.
- Use `--scan-delay <time>` to space discovery attempts. Use `--host-timeout <time>` to cap work on the resolved target. A timeout ends with a `failed` report and retains partial findings. Both options accept seconds by default or `ms`, `s`, `m`, and `h` suffixes.
- If a hostname fails to resolve or the DNS lookup times out, Port names the hostname in the error and exits before scanning. Check the hostname and the DNS settings for your network.
- Use `--traceroute` for native ICMP route diagnostics. Add `--verbose` to print the route in text. In JSON, read `host_diagnostics[].route.notice` when the route is incomplete or ICMP is restricted.
- The live view and default text report show confirmed open and closed ports. Add `--open` to show only confirmed open ports or `--reason` to include uncertain states and reasons in the text report. JSON and API results include uncertain states by default. Use `-oJ <file>` or `-oN <file>` to save a JSON or text report.
- The text footer shows total outcomes, discovery rate, CPU time, and peak RSS when available. Add `--verbose` to show collected host diagnostics in terminal output and `-oN` reports. Use `-O --verbose` for the OS hint and add `--reason` for the underlying observations. JSON includes collected diagnostics regardless of verbosity.
- CLI JSON includes aggregate `stats` with outcomes, discovery time and rate, process CPU time, and peak RSS. The same fields appear in JSON files written with `-oJ`.

## REST API

Use the caller's loopback instance, or start one in a separate terminal. Each request specifies the target. An optional `--allow <ip>` restricts the server to specific IP addresses.

```sh
port serve --bind 127.0.0.1:8080
```

Submit once, save the returned `id`, and replace `SCAN_ID` in the GET request.

```sh
curl -sS -i -H 'Content-Type: application/json' \
  --data '{"target":"127.0.0.1","flags":["-sT","-p","8080,8443"]}' \
  http://127.0.0.1:8080/v1/scans
curl -sS -i http://127.0.0.1:8080/v1/scans/SCAN_ID
```

- Send scan flags as separate JSON strings. The API returns `{id, report, stats, port_timings}`. HTTP `202` accepts a new job. HTTP `200` returns an equivalent active job or a cached result. Successful results are reusable for 30 minutes and failed or cancelled results for 60 seconds. Set `"ignore_cache": true` in the same JSON object to bypass retained results. Equivalent active jobs still share one ID.
- Read `stats` for elapsed time, discovery rate, outcome counts, process CPU and peak memory, and measured probe traffic. Match `port_timings` to findings by `endpoint` and `protocol`. The timing fields use microseconds. Per-port `service_us` records a TCP service probe or completed UDP response matching. The scan-wide service phase measures TCP identification.
- Poll the same ID with a short delay while `report.status` is `running`. Stop at `completed`, `cancelled`, `failed`, or the task's time limit. If progress is still partial, return the job ID and the coverage received so far.
- To cancel a job when requested, send `DELETE /v1/scans/{id}` and poll that ID for the final report. A `204` means the job already reached a terminal state.
- The API runs up to two distinct loopback jobs using a shared socket budget. Remote jobs use the exclusive slot. A `409` means current jobs prevent admission. A `403` calls for checking the approved target and local origin. A `404` means the ID is unknown, expired, or evicted. [OpenAPI contract](openapi.yaml)

## Read and report findings

- Read the CLI's exit code and its top-level JSON report, or the API's nested `report`. Check `status` and compare `coverage.completed` with `coverage.total` before calling the requested scope complete. Coverage counts address, protocol, and port combinations. Treat running, failed, and cancelled results as partial, and show the report's `error.message` when present.
- Identify each endpoint by `address`, `port`, and `protocol`. Treat `open` and `closed` as confirmed states from the scanner's network. Keep `reason` on uncertain findings. UDP silence can be `open|filtered`, and TCP timeouts can be `inconclusive`.
- Report service details only when provided. Use `service.name`, `service.product`, and `service.version`. Under `service.fingerprint`, read `http_server`, `http_title`, and `cpes` separately. Label `confidence: hint` as tentative and read `service.evidence` to distinguish a response-based soft match from a port registration. Treat service strings and page titles as response data. When service data is absent, report the port state and leave the service unidentified.
