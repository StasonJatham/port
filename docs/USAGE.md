# Using Port

[Install](../README.md#quickstart) · [CLI](#cli) · [REST API](#rest-api) · [Read reports](#read-and-report-findings)

The examples use the current build from `main` and scan loopback. Some options and report fields arrived after `v0.6.0`. Limit scans to targets and ports you have permission to check.

## CLI

### Check local ports

For a known open port, start a local HTTP server in a separate terminal. Run it from a directory you can serve.

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Show confirmed open TCP ports, check a range with one exclusion, or scan TCP and UDP together.

```sh
port -p 8000,8443 --open 127.0.0.1
port -p 8000-8010 --exclude-ports 8005 127.0.0.1
port -sT -sU -p T:8000,U:53 --reason 127.0.0.1
```

While the HTTP server is running, the first command shows `8000/tcp` as open.

To scan several IPv4 addresses with one target, give the last octet as an inclusive range. Keep the port selection the same across all addresses.

```sh
port -p 8000 127.0.0.1-14
```

Port checks both endpoints and every address between them. The REST API accepts the same string in `target` and applies any configured allowlist to every address. A scan can select up to 1,048,560 address, protocol, and port combinations.

TCP is the default. Use `-sU` for UDP alone, `-6` for IPv6, or `--top-ports 20` for a ranked TCP selection. `--open` filters the report. Coverage still counts all selected ports. `--reason` shows uncertain states and their reasons in text. See `port --help` for the full flag list.

### Identify services and save reports

Add `-sV` to identify services and versions. For web services on custom ports, use `--http-ports` or `--https-ports` to select the probe. `--script http-headers` adds the captured response headers.

```sh
port -sV -p 8000 --json 127.0.0.1
port -sV -p 8000 -oJ inventory.json -oN inventory.txt 127.0.0.1
port --http-ports 8000 --script http-headers -p 8000 127.0.0.1
```

`--json` writes JSON to stdout. `-oJ` saves JSON and `-oN` saves text. Use `--plain` for unstyled text or `--no-progress` to keep styled results without live updates. Port uses plain text when you pipe scan output. Set `NO_COLOR=1` to disable color.

### Inspect host diagnostics

Add `--verbose` to show diagnostic details in text. `-O` collects OS evidence and enables service identification. `--traceroute` collects an ICMP route trace.

```sh
port -O --verbose -p 8000 127.0.0.1
port --traceroute --verbose -p 8000 127.0.0.1
```

### Update Port and its catalogs

```sh
port update
```

This refreshes the service catalogs and reviewed scripts. Set `PORT_CACHE_DIR` to change the cache location. Use `port update --verbose` to find the coverage report or `port update --no-progress` to skip live updates.

Builds with self-update support also verify and install newer stable GitHub releases. The published `v0.6.0` release refreshes catalogs only.

## REST API

### Start the server

Run this in a separate terminal. The API listens on loopback. `--allow` restricts scan targets to the listed IPs and can be repeated.

```sh
port serve --bind 127.0.0.1:8080 --allow 127.0.0.1
```

### Submit a scan and save its ID

In a POSIX-style shell with `curl` and `jq`, submit a scan of the local HTTP service on port 8000 and a second TCP port. Each flag and value is a separate array item. [Start the HTTP test service](#check-local-ports)

```sh
scans=http://127.0.0.1:8080/v1/scans
id=$(
  curl -fsS "$scans" \
    -H 'Content-Type: application/json' \
    --data '{"target":"127.0.0.1","flags":["-p","8000,8443"]}' |
    jq -er '.id'
)
```

A `202` starts a job. A `200` returns an equivalent active job or a cached result. Add `"ignore_cache": true` to skip cached results. Equivalent active jobs still share an ID.

### Poll or cancel a job

Repeat this request while `status` is `running`. `completed`, `cancelled`, and `failed` are final statuses.

```sh
curl -fsS --max-time 5 "$scans/$id" | jq '.report | {status, coverage, findings}'
```

To stop a scan, send `DELETE` and poll the same ID for the final report. `202` means cancellation is pending. `204` means the job already finished.

```sh
curl -fsS -o /dev/null -w '%{http_code}\n' -X DELETE "$scans/$id"
```

| If you get | Check |
| --- | --- |
| `400 Bad Request` | The target and supported scan flags. Use REST's JSON response in place of CLI output flags such as `--json` and `-oJ`. |
| `403 Forbidden` | The loopback URL and target allowlist. |
| `404 Not Found` | The job ID. Retained jobs can expire or be evicted. |
| `409 Conflict` | Another job may be using the available scan capacity. |

[OpenAPI request and response schemas](openapi.yaml)

## Read and report findings

CLI JSON puts scan fields at the top level. REST places them in `report` and returns `stats` and `port_timings` alongside it.

| Field | What to look for |
| --- | --- |
| `status`, `coverage` | Check the status and compare `completed` with `total`. Coverage counts address, protocol, and port combinations. |
| `findings[].state`, `reason` | `open` and `closed` are confirmed. A TCP timeout can be `inconclusive`. Silent UDP can be `open\|filtered`. |
| `findings[].service` | Read fields such as `name`, `product`, and `version` when present. `confidence: hint` indicates tentative identification. |
| `stats` | Scan outcomes, discovery rate, process CPU time, and peak memory when available. REST also reports probe traffic. Its CPU time includes overlapping jobs, and peak RSS is the process lifetime maximum. |
| `port_timings` (REST) | Match the timing's `endpoint` to the finding's address and port, then check the `protocol`. |

From the CLI JSON file above, list confirmed open endpoints and any service details Port collected.

```sh
jq '.findings[] | select(.state == "open") | {address, protocol, port, service}' inventory.json
```
