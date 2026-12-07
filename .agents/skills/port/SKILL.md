---
name: port
description: Use the port Rust CLI or loopback REST API to inventory TCP and UDP services on an explicitly authorized host and interpret scan findings.
---

# Use port

Use the [README quickstart](../../../README.md#quickstart) to install a release. To build from a checkout, run `cargo build --release --locked` and use the resulting `port` executable. A Linux source build needs the distribution's OpenSSL development package and `pkg-config`. Windows source builds use MSVC.

Check the installed command before selecting flags.

```sh
port --version
port --help
port serve --help
port update --help
```

Use CLI JSON for a one-off scan and the API for progress polling or cancellation. Test on loopback or an explicitly authorized host.

## CLI

```sh
port --json --open -sV -p 22,80,443 127.0.0.1
port -sT -sU -p T:8080,U:53 --json 127.0.0.1
port --details -p http,https -oJ inventory.json 127.0.0.1
```

| Need | Flags and behavior |
| --- | --- |
| Select ports | `-p` accepts numbers, ranges, and common service names. Quote wildcards such as `-p 'http*'` to match built-in names with `*` or `?`. Use `-p '[-1024]'` for named ports through 1,024. A `T:` or `U:` selector applies until the next selector. `-p-` checks all 65,535 ports on the selected protocols. `--exclude-ports` uses the same selection syntax. The defaults are 34 TCP and 12 UDP ports. |
| Select transport | `-sT` uses unprivileged TCP connect and is the default. `-sU` selects UDP. Pass both to scan both protocols. `-6` selects IPv6. `-n` and `-Pn` are accepted since reverse DNS and host discovery are already disabled. |
| Identify services | `-sV` enables service identification and version evidence. TCP checks include common passive greetings, HTTP headers and TLS peer fingerprints, SMB, MySQL, MariaDB, PostgreSQL, AMQP, Redis, and Memcached. UDP checks cover DNS on 53, NTP on 123, QUIC on 443, SIP on 5060, and CoAP on 5683. `--allports` overrides service exclusions in the loaded rule file. |
| Run inventory checks | Use `-sC` for the default read-only checks. `--script` accepts comma-separated `banner`, `http-title`, `http-server-header`, `ssl-cert`, `http-headers`, `ssh-greeting`, `default`, and `safe` selectors. `--details` combines service identification with the default checks. |
| Add host context | `-O` reports a service-derived OS hint and, where available, a kernel TCP fingerprint from one established connection per address. The fingerprint includes the port, send MSS, timestamps, and negotiated SACK and window scale where available. `--traceroute` uses the operating system's route utility. `-A` combines service identification, default checks, OS diagnostics, and traceroute. |
| Control scan timing | `--tcp-timeout` and `--udp-timeout` take a duration in `ms`, `s`, or `m`, with bare numbers in milliseconds. Defaults are 500 ms TCP and 300 ms UDP per attempt. `--max-retries` retries timed-out discovery probes. `--max-rate` caps discovery starts per second across both protocols. |
| Read and save results | `--json` writes JSON to stdout. `-oJ <file>` writes JSON and `-oN <file>` writes native text. `--open` restricts the report to confirmed open ports. `--plain` disables the live terminal view. |

For automation, check the exit code and `status` and compare `coverage.completed` with `coverage.total`. Preserve the address, protocol, and reason when reporting a finding. TCP timeouts are inconclusive. UDP silence can be `open|filtered`. Only a finding with `state: open` confirms an open port. A service with `confidence: hint` carries less evidence than `observed`.

Rsync, VNC, and CoAP report protocol versions. QUIC lists advertised versions in `service.evidence`. Implicit TLS POP3 and IMAP greetings are read after the native TLS handshake verifies the peer.

SMB reports the selected dialect and signing mode on TCP/445. The PostgreSQL check on TCP/5432 identifies the wire protocol from its startup response. On TCP/5672, the AMQP check reports broker product and version when the initial `Connection.Start` advertises them. These checks stop before authentication. [SMB negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/77f696b8-9aa0-4ed1-abb2-c097c0ccb05a) · [PostgreSQL wire format](https://www.postgresql.org/docs/16/protocol-message-formats.html) · [AMQP 0-9-1 specification](https://www.rabbitmq.com/resources/specs/amqp0-9-1.pdf)

### Built-in inventory checks

- `banner` records unsolicited TCP bytes as an escaped string. It uses the existing 150 ms, 512-byte limit on generic TCP ports and can report the initial MySQL packet during service identification. [Nmap banner reference](https://nmap.org/nsedoc/scripts/banner.html)
- `http-server-header` and `http-headers` read the `Server` header on recognized HTTP and HTTPS ports. `http-title` uses one `GET /` on the pinned endpoint and returns the title alongside the server evidence. The body reader supports identity-encoded UTF-8 or US-ASCII HTML with content-length, close-delimited, or chunked framing, and reads up to 16 KiB of body data. [Nmap server header reference](https://nmap.org/nsedoc/scripts/http-server-header.html) · [Nmap HTTP title reference](https://nmap.org/nsedoc/scripts/http-title.html)
- `ssl-cert` reports the peer certificate SHA-256 digest, native TLS verification status, subject, issuer, UTC validity dates, and bounded DNS and IP subject alternative names on recognized TLS ports. On an unverified connection, collection stops at certificate metadata. [Nmap certificate reference](https://nmap.org/nsedoc/scripts/ssl-cert.html)

The default set used by `-sC`, `--script default`, and `--script safe` includes HTTP headers and titles, SSH greetings, and TLS certificates. Select `banner` explicitly. JSON places the optional results in `service.fingerprint.banner`, `service.fingerprint.http_title`, and `service.fingerprint.tls_certificate`.

### Passive service match files

`port update <file>` validates and caches an independently licensed passive TCP greeting file for CLI service identification. Each successful update replaces the cache. Use `--service-matches <file>` to override it for one scan or `PORT_CACHE_DIR` to relocate the cache.

```text
Exclude T:9100
Probe TCP NULL q||
totalwaitms 500
tcpwrappedms 100
match example m|^Example/([0-9_]+)| p/Example/ v/$SUBST(1,"_",".")/ i/passive greeting/ cpe:/a:example:example:$SUBST(1,"_",".")/
softmatch example m|^Example|
```

The optional `Probe TCP NULL q||` header declares a passive rule set. Rules use Rust byte regexes with optional `i` and `s` flags. Supported PCRE byte escapes include `\0`, `\e`, `\h`, `\H`, and nonempty `\Q…\E` quoting in ordinary mode. Generic TCP captures stop at 512 bytes, EOF, or the passive wait deadline. The default wait is 150 ms. `totalwaitms` can raise it to one second. The matcher also sees the initial bounded MySQL packet on ports 3306 and 3307. [Nmap service probe format](https://nmap.org/book/vscan-fileformat.html) · [PCRE2 pattern reference](https://www.pcre.org/current/doc/html/pcre2pattern.html)

A file can contain up to 4,096 passive rules in 1 MiB. Larger sets use a compiled index with a size limit per batch. A `match` supplies observed evidence. A `softmatch` supplies a hint when built-in identification has no result. Within each kind, rules keep file order.

`tcpwrappedms` in the TCP NULL section adds a `tcpwrapped` hint when the peer closes promptly without sending greeting bytes. The close must fall within both the configured threshold and the passive capture window. The threshold is capped at one second. The port remains open in the report. [Nmap directive](https://nmap.org/book/vscan-fileformat.html#vscan-tcpwrappedms)

An initial `Exclude` uses `-p` syntax with optional TCP and UDP qualifiers. The scanner still discovers those ports and skips their service probes and matches. Supply `--allports` with `-sV` to include them in service identification. [Nmap version detection options](https://nmap.org/book/man-version-detection.html)

Use `$1`, `$P(1)`, `$SUBST(1,"from","to")`, or `$I(1,">")` in metadata templates. The `p` and `v` fields set product and version. The `i`, `h`, `o`, and `d` fields set additional info, hostname, service OS, and device type in `service.fingerprint`. Repeat `cpe:` fields to report multiple CPE URIs. The service OS belongs to that service result. Host diagnostics report their own OS hint. [Nmap Public Source License](https://nmap.org/npsl/npsl-annotated.html)

## Import a saved Nmap report

When exact Nmap fingerprint, version, or NSE results are needed, run the installed Nmap and have it save an XML report. Use `port import-nmap scan.xml` for text or `port import-nmap --json scan.xml` for JSON. Pass `-` to read the saved report from stdin. The importer performs no scan.

The JSON envelope has `source: "nmap"` and a `report` tree. Elements use `name`, `attributes`, and ordered `content` containing child elements and text. This preserves Nmap service metadata, structured NSE output, and host diagnostics. The input is limited to 16 MiB. [Nmap XML format](https://nmap.org/book/output-formats-xml-output.html)

## REST API

```sh
port serve --allow 127.0.0.1
```

`serve` binds to `127.0.0.1:8080` by default. `--bind` accepts a loopback socket address. Repeat `--allow <ip>` to approve multiple addresses. All addresses selected for the supplied target must belong to that allowlist. Browser clients use the same origin. Use the [standalone web UI example](../../../examples/web-ui/README.md) for a same-origin proxy.

Start `port serve --allow 127.0.0.1 --service-matches passive.rules` to load local rules and service exclusions. The server validates the file at startup. Restart it to load an updated copy.

| Endpoint | Use |
| --- | --- |
| `POST /v1/scans` | Submit a JSON object with `target` and an optional `flags` array. Use separate array entries for flags and values. The response is `{id, report}` with `202` for a new job or `200` for an equivalent active or retained job. |
| `GET /v1/scans/{id}` | Poll the same job for status, coverage, and current findings. `running` is a partial snapshot. Stop polling at `completed`, `cancelled`, or `failed`. |
| `DELETE /v1/scans/{id}` | Request cancellation. Continue polling the same ID for its final status and partial report. |

```sh
curl -fsS http://127.0.0.1:8080/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"target":"127.0.0.1","flags":["-sV","-p","22,80,443","--open"]}'
curl -fsS 'http://127.0.0.1:8080/v1/scans/SCAN_ID'
```

Replace `SCAN_ID` with the returned `id`. Read progress and partial findings from `report.coverage` and `report.findings`. Send scan flags only. Configure local files at server startup. The server runs one active scan and retains terminal jobs for up to 60 seconds. A `409` means a different scan is active. A `404` on a job endpoint means the ID is unknown or has expired or been evicted. Check authorization and origin for a `403`. [OpenAPI request and response schemas](../../../docs/openapi.yaml)
