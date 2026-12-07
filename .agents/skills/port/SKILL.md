---
name: port
description: Use the port Rust CLI or loopback REST API to inventory TCP and UDP services on an explicitly authorized host and interpret scan findings.
---

# Use port

Use the [README quickstart](../../../README.md#quickstart) to install a release. To build from a checkout, run `cargo build --release --locked` and use the resulting `port` executable. A Linux source build needs the distribution's OpenSSL development package and `pkg-config`. Windows source builds use MSVC.

Check `port --version` and `port --help` against the installed build. Run `port serve --help` for the REST server flags or `port update --help` for the passive rules cache. Pick CLI JSON for a one-off scan and the API when you need a job ID, progress polling, or cancellation. Scan one authorized host at a time.

## CLI

```sh
port --json --open -sV -p 22,80,443 127.0.0.1
port -sT -sU -p T:8080,U:53 --json 127.0.0.1
port --details -p http,https -oJ inventory.json 127.0.0.1
```

| Need | Flags and behavior |
| --- | --- |
| Select ports | `-p` accepts numbers, common service names, and ranges. A `T:` or `U:` selector applies to the following ports until a new selector. `-p-` checks 1–65,535 on the selected protocols. `--exclude-ports` omits a selection. The defaults are 34 TCP and 12 UDP ports. |
| Select transport | `-sT` uses unprivileged TCP connect and is the default. `-sU` selects UDP. Pass both to scan both protocols. `-6` selects IPv6. `-n` and `-Pn` are accepted since reverse DNS and host discovery are already disabled. |
| Identify services | `-sV` enables service identification and version evidence. Supported checks include SSH and other greetings, HTTP response headers and TLS peer fingerprints on selected ports, MySQL, MariaDB, Redis, and Memcached. UDP supports DNS on 53, NTP on 123, and read-only SIP OPTIONS on 5060 (`-sU -sV -p sip`). |
| Run inventory checks | Use `-sC` for the default read-only checks or `--script` to select comma-separated built-in `http-headers`, `ssh-greeting`, `default`, and `safe` checks. `--details` combines service identification with the default checks. |
| Add host context | `-O` reports a service-derived OS hint and, where available, a kernel TCP fingerprint from one established connection per address. The fingerprint includes the port, send MSS, timestamps, and negotiated SACK and window scale where available. `--traceroute` uses the operating system's route utility. `-A` combines service identification, default checks, OS diagnostics, and traceroute. |
| Control scan timing | `--tcp-timeout` and `--udp-timeout` take a duration in `ms`, `s`, or `m`, with bare numbers in milliseconds. Defaults are 500 ms TCP and 300 ms UDP per attempt. `--max-retries` retries timed-out discovery probes. `--max-rate` caps discovery starts per second across both protocols. |
| Read and save results | `--json` writes JSON to stdout. `-oJ <file>` writes JSON and `-oN <file>` writes native text. `--open` restricts the report to confirmed open ports. `--plain` disables the live terminal view. |

For automation, check the exit code and `status` and compare `coverage.completed` with `coverage.total`. Preserve the address, protocol, and reason when reporting a finding. TCP timeouts are inconclusive. UDP silence can be `open|filtered`. Only a finding with `state: open` confirms an open port. A service with `confidence: hint` carries less evidence than `observed`.

### Passive service match files

`port update <file>` validates and caches an independently licensed passive TCP greeting file for CLI service identification. Each successful update replaces the cache. Use `--service-matches <file>` to override it for one scan or `PORT_CACHE_DIR` to relocate the cache.

```text
match example m|^Example/([0-9.]+)| p/Example/ v/$1/
softmatch example m|^Example|
```

Rules use Rust byte regexes with optional `i` and `s` flags after the closing delimiter. The optional `p` and `v` fields expand numbered captures into product and version. A `match` supplies observed evidence. A `softmatch` supplies a hint when built-in identification has no result. The format is limited to complete passive TCP greetings and supports up to 64 rules in a 32 KiB file. Built-in inventory checks and these passive rules define the supported compatibility scope. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)

## REST API

```sh
port serve --allow 127.0.0.1
```

`serve` binds to `127.0.0.1:8080` by default. `--bind` accepts a loopback socket address. Repeat `--allow <ip>` to approve multiple addresses. All addresses selected for the supplied target must belong to that allowlist. Browser clients use the same origin. Use the [standalone web UI example](../../../examples/web-ui/README.md) for a same-origin proxy.

| Endpoint | Use |
| --- | --- |
| `POST /v1/scans` | Submit a JSON object with `target` and an optional `flags` array. Use separate array entries for flags and values. The response is `{id, report}` with `202` for a new job or `200` for an equivalent active or retained job. |
| `GET /v1/scans/{id}` | Poll the same job for status, coverage, and current findings. `running` is a partial snapshot. Stop polling at `completed`, `cancelled`, or `failed`. |
| `DELETE /v1/scans/{id}` | Request cancellation. Continue polling the same ID for its final status and partial report. |

```sh
curl -fsS http://127.0.0.1:8080/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","flags":["-sV","-p","22,80,443","--open"]}'
```

The API always returns JSON scan snapshots. Send scan options only. Output, UI, and local-file flags belong to the CLI. The server runs one active scan and retains completed jobs for up to 60 seconds. A `409` means a different scan is active, and a `404` on a job endpoint means the ID is unknown or has expired or been evicted. Check authorization and origin for a `403`. [OpenAPI contract with request and response schemas](../../../docs/openapi.yaml)
