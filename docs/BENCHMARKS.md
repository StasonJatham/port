# Benchmark methods and results

The [performance audit](PERFORMANCE.md) records the release baseline, optimization trials, and reproduction steps for saved OS matching.

## Inventory and cache lifecycle verification

CLI and REST runs returned the same two upstream NSE results on a local HTTP fixture, including duplicate headers in response order. Two distinct loopback jobs ran concurrently within the shared socket budget. Cancelling one job left the other running, and equivalent requests reused the same job ID.

A separate process held a shared lease while a catalog refresh published a new generation. The old generation remained readable and was reclaimed on the next successful refresh after the lease was released. A simulated download failure preserved the current generation. The published scripts matched their pinned digests, and the update imported all 4,071 passive TCP fingerprints.

The macOS release suite passed 74 tests. Release-profile compile checks covered Windows x86-64 GNU, Linux x86-64 GNU, and Linux ARM64 GNU.

## v0.6.0 verification

At upstream revision `049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35`, Port imported all 4,071 passive TCP fingerprint records. The 13 additional records use upstream TLS-qualified or dotted service names and vendor-only hardware CPEs. The four cached source files matched the pinned upstream files byte for byte. Simulated download failure preserved the active snapshot. Loopback verification loaded the reviewed script from new and legacy cache layouts and rejected a missing or modified script in a new generation.

The saved OS matcher identified the published Linux and Windows subjects. All six Proxmox subjects from the earlier reference run still returned `unknown` and now show competing ranked families. New CLI and loopback API fixtures agreed on the scored result. The combined TCP and UDP service replay, job cache reuse, and cancellation passed. The new UDP `service_us` field measures completed response matching within discovery. [Published Linux subject](https://www.os3.nl/_media/2013-2014/courses/rp1/p46_report.pdf#page=15) · [Published Windows subject](https://github.com/nmap/nmap/issues/2370)

The macOS release suite passed 71 tests. Release-profile compile checks covered Windows x86-64 GNU, Linux x86-64 GNU, and Linux ARM64 GNU.

### v0.6.0 full-range discovery

Three rotating rounds on Apple M4 scanned all 65,535 TCP ports against 14 loopback listeners. Only exact open sets qualify for a speed comparison. The p95 is the slowest of the three runs.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS | Exact open set |
| --- | ---: | ---: | ---: | ---: | ---: |
| `port` v0.6.0 | 0.936 s | 0.948 s | 0.881 s | 3.4 MiB | 3/3 |
| `port` `245779b` baseline | 1.016 s | 1.126 s | 0.900 s | 3.4 MiB | 3/3 |
| Nmap 7.993 | 1.062 s | 1.358 s | 0.956 s | 13.3 MiB | 3/3 |
| RustScan 2.4.1 | 0.950 s | 1.039 s | 0.897 s | 4.7 MiB | 3/3 |
| Naabu 2.8.0 | 4.300 s | 4.427 s | 5.071 s | 348.1 MiB | 2/3 |

### v0.6.0 detailed inventory

Two rotating rounds on Apple M4 scanned a fixed set of 128 TCP ports. All builds found the same three open endpoints, the OpenSSH version and CPE, and HTTP and HTTPS Server headers and titles. RustScan invoked Nmap with the same version and script settings as the direct Nmap run. A separate full-range detailed trial did not produce a complete RustScan/Nmap comparison, so the detailed timings use the fixed fixture. The p95 is the slower of the two runs.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` v0.6.0 | 1.801 s | 1.809 s | 0.177 s | 64.78 MiB |
| `port` `245779b` baseline | 1.779 s | 1.790 s | 0.160 s | 63.86 MiB |
| Nmap 7.993 | 14.037 s | 14.275 s | 0.173 s | 176.74 MiB |
| RustScan 2.4.1 with Nmap follow-up | 11.725 s | 11.781 s | 0.171 s | 179.20 MiB |

## Revision-pinned Nmap catalog rollout

`port update` fetched all three catalog files at [Nmap revision `049fc8a`](https://github.com/nmap/nmap/tree/049fc8a3ff9c36a6830f2edcc17f87bee7e9ae35). Independent counts and SHA-256 checks verified 27,461 services, 188 probe definitions, 12,172 match and soft-match records, and 6,108 OS references. The live projection contained 19 TCP sections, including the passive section, and seven UDP sections. The update printed the path to the saved report with source-line reasons for omissions. A forced refresh through an unavailable proxy preserved the previous revision and report.

Live execution is limited to reviewed inventory probes and the reviewed `http-title` script. Vulnerability-triggering probes and backdoor interactions are excluded. The complete files are retained in the cache. `coverage.json` records the upstream source line and reason for each live omission.

The CLI and API agreed on open ports, Ubuntu OpenSSH metadata, and BIND versions and CPEs over both TCP and UDP on the isolated fixtures. Nmap used the same pinned upstream data for the nonstandard SSH port and agreed on the service, product, version, and its reported CPEs. Port retained the additional Ubuntu OS CPE in the upstream match. API job reuse and cancellation passed. Windows Dev and two running Debian guests produced matching CLI and API results. A regression test switched the catalog pointer mid-scan and verified that all catalog readers stayed on the pinned revision. The same source passed release-profile compile checks for Windows x86-64 GNU, Linux x86-64 GNU, and Linux ARM64 GNU. A separate offline check identified published IPv4 subjects, kept ambiguous and IPv6 evidence unknown, and rejected input containing two scan headers. [Published Linux subject](https://www.os3.nl/_media/2013-2014/courses/rp1/p46_report.pdf#page=15) · [Published Windows subject](https://github.com/nmap/nmap/issues/2370)

The installed build from `e32c70b` repeated the catalog checks. An isolated cache simulated six and eight days of age. Six days reused the cache, eight days triggered refresh, and simulated download failures preserved the last valid snapshot. On nonstandard UDP port 26198, the same DNS fixture reply and pinned probe data yielded `domain`, `ISC BIND`, `9.18.11`, and both the BIND and Linux kernel CPEs in Port and Nmap. Port's CLI and API also agreed on the IPv6 loopback fixture. The Ubuntu test used an OpenSSH banner fixture. Live Ubuntu guest verification remains open.

### OS verification on Proxmox

Guest-agent OS information and `/etc/os-release` established ground truth for all 14 running, owned guests. The installed OS family was Linux for 13 guests and Windows for one. Port's CLI and REST API scanned the same 27 TCP ports from macOS and agreed on the open ports, service results, and OS evidence for all 14. Live `-O` reported the correct family from service evidence for eight guests and returned `unknown` for six. It did not identify exact OS releases.

A root Nmap 7.95 reference run from the hypervisor saved six usable IPv4 subjects. On three, the highest-scoring OS matches named Linux only. On the other three, the highest-scoring matches included both Linux and RouterOS. All six had a best score of 97%. The other eight lacked the confirmed open and closed TCP ports required for this reference run. Port returned `unknown` for all six subjects because competing families fell within its confidence margin. It identified the separate published Linux and Windows subjects. Saved IPv6 subjects require a different model and return `unknown`. A reference label identifies a network stack and can cover multiple OS releases. [Nmap OS detection](https://nmap.org/book/man-os-detection.html)

### Discovery after OS and UDP changes

Three rotating rounds on Apple M4 scanned all 65,535 TCP ports against 14 loopback listeners. `port`, the preceding build, Nmap, and RustScan returned the full open set in every round. Naabu did so in two rounds. The p95 is the slowest of the three runs.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS | Exact open set |
| --- | ---: | ---: | ---: | ---: | ---: |
| `port` `9798ed1` | 0.852 s | 0.901 s | 0.764 s | 3.4 MiB | 3/3 |
| `port` `88eec82` baseline | 0.814 s | 0.907 s | 0.787 s | 3.3 MiB | 3/3 |
| Nmap 7.993 | 1.284 s | 1.316 s | 1.109 s | 13.3 MiB | 3/3 |
| RustScan 2.4.1 | 0.885 s | 0.894 s | 0.824 s | 4.6 MiB | 3/3 |
| Naabu 2.8.0 | 4.353 s | 4.404 s | 5.195 s | 340.7 MiB | 2/3 |

### Service inventory after OS and UDP changes

Three rotating rounds on Apple M4 scanned 65,525 TCP ports with unrelated listeners excluded. The four tools returned the fixture's exact open port set, OpenSSH product and version with a CPE, and HTTP and HTTPS Server headers and titles. Native Port used its reviewed upstream rules and bounded title script. RustScan launched Nmap 7.993 on the discovered ports. Both Nmap paths used `--version-light`, `http-server-header`, and `http-title`. The Port builds used cache projections native to each build from the same upstream revision. CPU includes child processes. Peak RSS is the largest process peak within a run.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` `9798ed1` | 2.460 s | 2.463 s | 0.942 s | 65.19 MiB |
| `port` `88eec82` baseline | 2.396 s | 2.417 s | 0.876 s | 64.20 MiB |
| Nmap 7.993 | 14.208 s | 14.345 s | 1.167 s | 185.97 MiB |
| RustScan 2.4.1 with Nmap follow-up | 12.428 s | 12.580 s | 1.027 s | 179.50 MiB |

These timings apply to the shared fixture findings. OS detection and broader NSE coverage were outside this benchmark.

### Full-range discovery

Three rotating rounds on Apple M4 covered 65,535 TCP ports on loopback. The reference set contained four dedicated and ten existing listeners. Version detection was disabled, and only exact open-set runs count toward the comparison.

| Build | Median wall | p95 wall | Median CPU | Median peak RSS | Exact open set |
| --- | ---: | ---: | ---: | ---: | ---: |
| `port` `b185b51` | 0.930 s | 0.950 s | 0.819 s | 3.3 MiB | 3/3 |
| `port` `2e727b9` | 1.039 s | 1.151 s | 0.905 s | 3.3 MiB | 3/3 |
| Nmap 7.993 | 0.974 s | 1.133 s | 0.896 s | 13.3 MiB | 3/3 |
| RustScan 2.4.1 | 0.847 s | 0.895 s | 0.841 s | 4.7 MiB | 3/3 |

With three samples, p95 is the slowest run. Naabu returned the exact open set in two rounds and was excluded from the timing table.

### Detailed TCP inventory

Two rotating rounds after warmup covered 65,525 loopback ports. Ten unrelated listeners were excluded. All runs found the same three fixture services and matched the checked SSH product, version, and CPE, plus HTTP and HTTPS Server headers and titles. Native Port ran `-sV --script http-title`. Nmap 7.993 used version light and its two HTTP inventory scripts. RustScan 2.4.1 invoked the same Nmap configuration on its discovered ports. Nmap used the pinned upstream catalogs from the candidate cache.

| Build | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` `b185b51` | 2.455 s | 2.457 s | 0.887 s | 65.16 MiB |
| `port` `2e727b9` | 2.506 s | 2.513 s | 0.911 s | 63.75 MiB |
| Nmap 7.993 | 14.244 s | 14.247 s | 1.190 s | 185.34 MiB |
| RustScan with Nmap follow-up | 12.496 s | 12.523 s | 1.032 s | 179.24 MiB |

The candidate recorded 739 median context switches and zero filesystem input or output blocks. With two samples, p95 is the slowest run. The comparison covers the verified inventory fields on these three fixtures.

## TCP fixture

The fixture opens and drains four owned TCP listeners on `127.0.0.1` at ports 18080, 18443, 31080, and 60221. An independent, sequential TCP connect pass checks all 65,535 ports before and after the benchmark. A run is comparable only if that reference set remains stable. Each tool's results are checked against the exact set, including existing listeners on the development machine.

The timed runs use TCP connect only, with service identification and scripts disabled. The harness rotates the tool order, reports median wall time, process CPU time, and peak RSS, and includes startup and result formatting in wall time. It validates `port`'s completed count and Nmap's reported range. Naabu and RustScan specify the full range on the command line and report open endpoints.

Nmap uses `-T4` and skips host discovery, DNS, and retries. Naabu uses connect mode, one attempt, a 500 ms timeout, and a configured rate of 25,000 ports/s. RustScan uses one attempt, a 500 ms timeout, and a batch of 512, matching `port`'s socket budget on this host. These are single-host local measurements. A routed or filtered network can produce very different times.

## Portable Mio TCP discovery

### Upstream service catalog and active probes

Five interleaved pairs on Apple M4 scanned all 65,535 TCP ports on loopback. Both builds completed every check and matched the independent reference before and after the benchmark. Version detection was disabled.

| Build | Median wall | Slowest wall | Median CPU | Median peak RSS | Ports/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Previous (`76b8458`) | 0.800 s | 0.808 s | 0.744 s | 3.30 MiB | 81,878 |
| Upstream service inventory | 0.802 s | 0.927 s | 0.787 s | 3.33 MiB | 81,684 |

Median context switches were 1,050 and 1,495, respectively. Neither set recorded filesystem input or output blocks. A separate three-port version scan with the upstream cache identified Memcached `1.6.18` on a nonstandard port, PostgreSQL without a version, and a silent endpoint with a catalog hint. The CLI and HTTP API each completed in about 4.57 seconds.

### v0.5.0 verification

Nine rotating rounds on Apple M4 scanned all 65,535 TCP ports with a 512-socket budget and a 500 ms deadline. All runs matched the independent loopback open set. Both `port` builds reported complete coverage, with service identification and scripts disabled.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` v0.5.0 | 0.734 s | 0.837 s | 0.705 s | 3.27 MiB |
| `port` v0.4.0 release | 0.766 s | 0.879 s | 0.747 s | 3.38 MiB |
| RustScan 2.4.1 | 0.823 s | 0.891 s | 0.783 s | 4.73 MiB |

![Wall time, CPU time, and peak RSS for the v0.5.0 loopback benchmark.](figures/benchmark-loopback-v0.5.0.png)

### v0.4.0 verification

Nine rotating rounds on Apple M4 scanned all 65,535 TCP ports with a 512-socket budget and a 500 ms deadline. All runs matched the independent loopback open set, and both `port` builds reported complete coverage. Service identification and route diagnostics were disabled.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` v0.4.0 | 0.740 s | 0.829 s | 0.720 s | 3.27 MiB |
| `port` at `24c4ada` | 0.756 s | 0.783 s | 0.717 s | 3.25 MiB |
| RustScan 2.4.1 | 0.804 s | 0.855 s | 0.781 s | 4.73 MiB |

A baseline discovery-worker profile attributed 326 of 516 samples to `connect` and another 126 to socket creation. The new version leaves the portable Mio discovery engine in place.

### Service name and pacing build

Nine rotating rounds on Apple M4 scanned all 65,535 TCP ports with a 512-socket budget and a 500 ms deadline. The scans ran with version detection and pacing disabled. All 27 runs matched the independent loopback open set. Both `port` builds reported complete coverage.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` with cached names and pacing | 0.732 s | 0.917 s | 0.697 s | 3.25 MiB |
| `port` v0.3.0 release | 0.735 s | 0.794 s | 0.722 s | 3.28 MiB |
| RustScan 2.4.1 | 0.805 s | 0.857 s | 0.777 s | 4.75 MiB |

The median was close to v0.3.0. The p95 is the slowest of nine samples, and the new build had the slowest run in the set.

### v0.3.0 verification

Nine rotating rounds on Apple M4 scanned all 65,535 TCP ports with a 512-socket budget, a 500 ms timeout, and one attempt per port. All 27 runs matched the independent loopback open set, and both `port` builds reported complete coverage.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` v0.3.0 | 0.765 s | 0.930 s | 0.736 s | 3.25 MiB |
| `port` at `66fa144` | 0.754 s | 1.098 s | 0.737 s | 3.23 MiB |
| RustScan 2.4.1 | 0.811 s | 0.917 s | 0.798 s | 4.73 MiB |

### Web and DNS inventory build

Five rotating rounds on Apple M4 scanned all 65,535 TCP ports with a 512-socket budget, a 500 ms timeout, and one attempt per port. All runs matched the independent loopback open set. Both `port` builds reported complete coverage. Discovery ran with service identification disabled.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` with web and DNS inventory | 0.753 s | 0.991 s | 0.746 s | 3.23 MiB |
| `port` v0.2.0 release | 0.750 s | 0.761 s | 0.714 s | 3.23 MiB |
| RustScan 2.4.1 | 0.836 s | 0.893 s | 0.809 s | 4.73 MiB |

The new build scanned about 87,100 ports/s at the median, close to the release's 87,400 ports/s. The p95 is the slowest of five samples.

### v0.2.0 verification

Five rotating full-range rounds on Apple M4 compared the release build, the preceding `be6c81f` build and RustScan 2.4.1. All 15 scans matched the independent loopback open set. Both `port` builds completed every one of the 65,535 probes per run.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` v0.2.0 | 0.749 s | 0.793 s | 0.706 s | 3.11 MiB |
| `port` at `be6c81f` | 0.818 s | 0.842 s | 0.758 s | 3.11 MiB |
| RustScan | 0.821 s | 0.853 s | 0.785 s | 4.73 MiB |

Fifteen additional pairs on 256 owned open listeners measured batched result publication. Median wall time was about 28 ms in both builds. Median CPU time was 17.2 ms with batching and 17.5 ms before. The slowest run fell from 32.3 ms to 29.3 ms. No open ports were missed.

The REST check scanned 16,388 loopback ports and then polled the completed result 50 times. Each poll returned the same 1.64 MB JSON response. Median poll time was 0.196 ms and server peak RSS was 8.27 MiB, including the scan. Separate release-binary checks covered API cancellation and deduplication, HTTPS headers, cache refresh, and restoration of wide and narrow terminals.

### Extended discovery comparison

The comparison uses the full release at `1c9fc7c` and RustScan 2.4.1 at `b46f982`. An Apple M4 with macOS 27.2.1 ran the tools in rotating order with TCP connect, a 500 ms deadline, and a 512-socket budget. Each full-range run was followed by a two-second pause. Both tools matched the independent loopback reference in every trial. `port` also verified the requested, attempted, and completed counts.

The full 65,535-port workload ran in 21 paired rounds. Percentiles use nearest rank, so p95 is the second-slowest sample and p99 is the slowest.

| Scanner | Median wall | p95 wall | p99 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| `port` | 0.765 s | 0.813 s | 0.865 s | 0.746 s | 2.88 MiB |
| RustScan | 0.849 s | 0.896 s | 0.947 s | 0.831 s | 4.73 MiB |

`port` used about 10% less wall and CPU time at the median and 39% less peak RSS. It used less wall time and memory in all 21 pairs and less CPU time in 20. The full-range median rates were about 85,700 ports/s for `port` and 77,200 ports/s for RustScan. All 42 runs matched the reference open set.

## Four-scanner loopback comparison

The published macOS ARM build of `port` v0.5.0 ran against RustScan 2.4.1 (`b46f982`), Nmap 7.993, and Naabu 2.8.0 (`0c92bf0`). Eight rounds swept all 65,535 TCP ports on Apple M4 with macOS 27.2.1 using the fixture and tool flags below. Each scanner ran twice in each position, with a two-second pause after each scan. Independent reference scans before and after the benchmark agreed on four fixture listeners and eight ambient listeners.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS | Ports/s at median | Exact open set |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `port` v0.5.0 | 0.813 s | 0.901 s | 0.783 s | 3.48 MiB | 80,580 | 8/8 |
| RustScan 2.4.1 | 0.887 s | 1.998 s | 0.864 s | 4.74 MiB | 73,921 | 8/8 |
| Nmap 7.993 | 0.842 s | 0.873 s | 0.822 s | 13.30 MiB | 77,821 | 8/8 |
| Naabu 2.8.0 | 4.308 s | 4.484 s | 5.163 s | 345.28 MiB | 15,213 | 7/8 |

Timing and resource summaries use the 31 runs that matched the reference. Naabu reported two extra ports in its seventh run. An initial attempt stopped before the final reference check after Naabu missed one reference port. The table uses the slowest validated run as p95 for these sample sizes. Process block I/O counters were zero in every run.

![Four-scanner loopback comparison, with a logarithmic peak-memory scale.](figures/benchmark-loopback-four-way.png)

## Native web and DNS version inventory

Five paired runs on Apple M4 scanned 65,527 TCP ports after excluding unrelated loopback listeners. Native `port -sV` used cached upstream fingerprint rules. RustScan 2.4.1 launched Nmap 7.993 with `-sV --version-light` and the `http-server-header` and `http-title` scripts on the discovered ports. Each run matched the reference open set, OpenSSH and HTTPS product versions and CPEs, and both HTTP and HTTPS `Server` headers and titles. CPU includes child processes. Peak RSS is the highest process peak within each run. Both tools produced their own reports.

![Wall time, CPU time, and peak RSS for Port and RustScan with Nmap follow-up.](figures/benchmark-service-inventory.png)

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Native `port -sV` | 2.179 s | 2.266 s | 0.842 s | 54.66 MiB |
| RustScan with Nmap follow-up | 12.367 s | 12.446 s | 0.987 s | 184.91 MiB |

Five fresh pairs with the v0.3.0 binary reproduced the same findings on 65,527 loopback ports. Native `port` took 2.166 s at the median and 2.243 s at p95, with 0.865 s CPU and 54.73 MiB peak RSS. RustScan with Nmap took 12.357 s at the median and 12.422 s at p95, with 1.013 s CPU and 185.09 MiB peak RSS.

Five pairs with the service name and pacing build matched the same verified findings. The native run used 2.253 s median wall time, 2.322 s p95, 0.850 s CPU, and 54.92 MiB peak RSS. RustScan with Nmap used 12.524 s median wall time, 12.549 s p95, 1.028 s CPU, and 185.19 MiB peak RSS.

Five pairs with v0.4.0 matched the same verified findings. Native `port` used 2.174 s median wall time, 2.230 s p95, 0.865 s CPU, and 60.23 MiB peak RSS. RustScan with Nmap used 12.398 s median wall time, 12.431 s p95, 0.986 s CPU, and 185.03 MiB peak RSS. Native peak RSS was 5.31 MiB higher than in the preceding service-name and pacing measurement. The warmed upstream cache imported 4,058 passive fingerprints, up from 3,963.

Five pairs on 65,527 loopback ports added actual NSE execution to the v0.5.0 run with `-sV --script http-title`. The native JSON and Nmap report agreed on the verified open set, product versions, CPEs, headers, and title-script results. Port used 2.305 s median wall time, 2.397 s p95, 0.855 s CPU, and 60.91 MiB peak RSS. RustScan with Nmap used 12.499 s median wall time, 12.563 s p95, 0.991 s CPU, and 185.02 MiB peak RSS. A separate CLI and API check verified the reviewed script's redirect output and the Linux family reference from `nmap-os-db`.

Prefiltering web rules by required literals reduced median peak RSS from 65.78 to 54.66 MiB compared with compiling the full web rule index. In nine paired scans of the HTTPS listener alone, the additional web metadata raised median wall time from 64.4 to 109.1 ms, CPU from 61.3 to 105.6 ms, and peak RSS from 33.48 to 51.33 MiB versus the published `v0.2.0` binary. These runs restarted the CLI with the rules already on disk.

Nine paired UDP DNS scans used a fixture that replied to the DNS version request. The new build reported `open` with the fixture's BIND version and CPE in 11.5 ms median wall time, with 8.6 ms CPU and 6.78 MiB peak RSS. The published `v0.2.0` sent an empty datagram and reported `open|filtered` after 130.6 ms median wall time, using 4.3 ms CPU and 2.92 MiB peak RSS. This comparison measures a confirmed finding versus a probe timeout.

## UDP SIP and CoAP inventory

Nine paired CLI runs on Apple M4 scanned two loopback responders with a 120 ms deadline and the rule cache already on disk. The fixtures replied only to the upstream SIP OPTIONS and CoAP requests. The new build confirmed both ports in every run and returned the fixture's Ekiga version and a CoAP service hint. The previous build sent empty datagrams and reported both ports as `open|filtered`. The REST API returned the same service results.

| UDP scan | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Upstream SIP and CoAP probes | 11.5 ms | 15.9 ms | 8.8 ms | 6.84 MiB |
| Empty datagrams at `66fa144` | 130.6 ms | 134.6 ms | 4.6 ms | 3.02 MiB |

The paired measurements compare confirmed service inventory with timeouts. NTP response matching and rejection of unrelated replies were verified separately in tests.

## Ranked port selection

Nine paired Apple M4 CLI runs scanned the same 12 loopback TCP ports with a warmed on-disk cache. `--top-ports 12 --exclude-ports 22` selected the same 12 endpoints as their numeric list. Both paths reported complete coverage and identical port states. The API reused the same job ID for the two selections.

A separate loopback comparison against Nmap 7.993 with the same service frequencies matched all selected TCP ports for `-F`, `--top-ports 12 --exclude-ports 22`, and `--port-ratio 0.1 -p 1-1024`.

| Port selection | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Explicit `-p` | 3.2 ms | 3.4 ms | 2.0 ms | 3.03 MiB |
| `--top-ports` | 5.4 ms | 6.3 ms | 4.2 ms | 5.22 MiB |

## Cached service names and UDP OpenAFS inventory

Nine paired CLI runs on Apple M4 scanned the same 12 loopback TCP ports using `-p 'http*'` or their explicit numeric list. `nmap-services` was already on disk. A separate comparison with Nmap 7.993 confirmed identical TCP scopes for `git`, `http*`, `[1-24]`, and a ranked HTTP mask with a named exclusion.

| TCP selection | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Explicit `-p` | 3.2 ms | 3.4 ms | 2.1 ms | 3.05 MiB |
| `-p 'http*'` | 5.4 ms | 5.8 ms | 4.1 ms | 5.23 MiB |

Nine paired UDP/7001 scans used a loopback fixture that returned a version reply to the upstream AFS request. CLI and API confirmed `open` and returned OpenAFS 1.8.15 and its CPE. The published v0.3.0 build sent an empty datagram and reported `open|filtered` after the deadline.

| UDP scan | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Upstream OpenAFS probe | 11.0 ms | 14.7 ms | 7.8 ms | 5.86 MiB |
| v0.3.0 empty UDP probe | 130.8 ms | 134.5 ms | 4.7 ms | 3.02 MiB |

## TCP inventory with HTTP and HTTPS headers

The Apple M4 fixture served an OpenSSH greeting, a plain HTTP response, and an HTTPS response with a self-signed certificate. The web fixtures returned known `Server` headers and page titles. Both scanners requested the full TCP range and omitted unrelated loopback listeners found by an independent connect pass. Native `port -sV` used the cached Nmap rules and wrote its own JSON. RustScan 2.4.1 invoked Nmap 7.993 on the ports it found. [RustScan's Nmap launcher](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/scripts/mod.rs#L89-L96)

The completed Nmap runs used `-sV --version-light` with `http-server-header` and `http-title`. The standard-intensity attempt reached the 25-second benchmark host cutoff and omitted the host's port results. Wall time includes process startup and report output. CPU includes child processes. Peak RSS is the largest process peak in each run, measured by macOS. [Nmap version detection](https://nmap.org/book/man-version-detection.html) · [HTTP Server header](https://nmap.org/nsedoc/scripts/http-server-header.html)

Each of the seven pairs checked 65,527 ports. Both tools found the exact open set, the OpenSSH version and CPE, and the correct HTTP and HTTPS `Server` headers. Nmap also returned the page titles and identified the HTTPS fixture's advertised product, version, and CPE. The timings cover each tool's actual output.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Native `port -sV` | 2.128 s | 2.204 s | 0.808 s | 36.83 MiB |
| RustScan with Nmap follow-up | 12.311 s | 12.329 s | 0.986 s | 184.91 MiB |

Five separate full-range TCP discovery pairs exercised the final build and RustScan with the same discovery settings. Every run matched the independent open set. Median wall time was 0.756 s versus 0.843 s, median CPU time was 0.738 s versus 0.813 s, and median peak RSS was 3.11 MiB versus 4.72 MiB. The slowest runs were 0.963 s and 0.934 s respectively.

### Earlier plain HTTP inventory

The Apple M4 fixture included an OpenSSH greeting, an HTTP service with a known `Server` header and page title, and 126 reserved ports without listeners. Both scanners requested the full TCP range and excluded other listeners identified by an independent loopback pass. Discovery used a 500 ms timeout, one attempt, and a 512-socket budget. The fixture's two open ports were verified before and after the benchmark. [RustScan's Nmap launcher](https://github.com/bee-san/RustScan/blob/b46f982b9ba5cee8feb79cfca2208f1809f31fd8/src/scripts/mod.rs#L89-L96)

Native `port -sV` used the cached Nmap rules and wrote its own JSON. RustScan 2.4.1 launched Nmap 7.993 on the discovered ports. Nmap used TCP connect, skipped DNS and host discovery, and ran standard version detection with `http-server-header` and `http-title`. Wall time includes startup and report output. CPU includes child processes. Peak RSS is the largest process peak in each run, measured by macOS. [Nmap version detection](https://nmap.org/book/man-version-detection.html) · [HTTP Server header](https://nmap.org/nsedoc/scripts/http-server-header.html)

Each of the seven pairs scanned 65,527 ports. The HTTP fixture used a port listed under Nmap's `GetRequest` probe. Both tools found the exact open set, the OpenSSH product, version, and CPE, and the expected HTTP `Server` header. Nmap also returned the expected page title. The timing comparison covers each tool's actual output.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Native `port -sV` | 2.183 s | 2.205 s | 0.806 s | 35.78 MiB |
| RustScan with Nmap follow-up | 7.346 s | 7.368 s | 0.987 s | 180.06 MiB |

Seven paired 128-port runs checked the cost of adding native HTTP inventory. The release candidate with refreshed rules returned the header in 1.592 s median, using 0.087 s CPU and 35.47 MiB peak RSS. The preceding build with its passive cache took 1.593 s, used 0.087 s CPU and 35.73 MiB peak RSS, and found the same open ports and OpenSSH fingerprint.

An earlier passive-only run measured 2.243 s for native `port` and 7.414 s for RustScan with Nmap. That fixture used an ephemeral HTTP port and native `port` had no HTTP result. In seven additional full-range discovery pairs, `port` and RustScan both found the exact open set and took 0.765 s and 0.817 s at the median, with 3.11 MiB and 4.73 MiB peak RSS respectively.

### Native HTTPS timing

The HTTPS fixture compared two builds with the same cached rules and self-signed TLS listener. Nine paired runs checked the same header through the complete native CLI. The earlier implementation waited for an unsolicited greeting before starting TLS. The release build tries TLS immediately on upstream `sslports` and falls back to passive fingerprinting if the handshake fails.

| HTTPS-only native scan | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Passive wait before TLS | 1.080 s | 1.096 s | 0.070 s | 33.33 MiB |
| TLS first | 0.082 s | 0.089 s | 0.076 s | 33.44 MiB |

### UDP-only cache overhead

Nine paired CLI runs scanned one loopback UDP responder with `-sU -sV`. Both builds reported the same port state and completed coverage. The updated build skips the TCP fingerprint cache for UDP-only discovery.

| UDP-only CLI scan | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| TCP rule cache loaded | 55.4 ms | 56.5 ms | 53.8 ms | 32.55 MiB |
| TCP rule cache skipped | 3.1 ms | 3.8 ms | 1.9 ms | 2.89 MiB |

### Native passive fingerprint performance

The native runs used a warm cache with 3,964 rules imported from Nmap 7.993. Cache loading now reuses each parsed pattern for validation and index construction. Native service reads run up to 64 at a time within the scanner's socket budget, keeping the per-port wait. Every run matched the fixture's open set, OpenSSH version, and CPE.

| Native workload | Pairs | Median wall before → after | Median CPU before → after | Median peak RSS before → after |
| --- | ---: | ---: | ---: | ---: |
| OpenSSH and HTTP fixture, final matcher | 9 | 1.620 → 1.596 s | 0.116 → 0.090 s | 45.14 → 41.73 MiB |
| Same fixture with 32 additional silent listeners, wider service concurrency | 7 | 3.628 → 1.621 s | 0.117 → 0.115 s | 45.22 → 44.31 MiB |

Both comparisons used `853fea9` as the baseline. The crowded fixture exercised the wider fan-out before the final fingerprint parser change. The mixed fixture used the final build and spent about 1.5 s waiting for discovery and greeting deadlines, so most of the CPU saving did not translate directly into wall time.

The release candidate uses a forward NFA for overlapping fingerprint matches. The index resolves matching rule IDs, then uses the existing capture matcher to extract the fields of the selected rule. Nine paired runs on each 128-port workload compared the new index with `fca72f6`. The unrecognized greetings were 512 bytes each. The runs preserved every finding, including the absence of a match for the unrecognized greetings.

| Native workload | Median wall before → after | Median CPU before → after | Median peak RSS before → after |
| --- | ---: | ---: | ---: |
| 32 OpenSSH greetings | 0.615 → 0.612 s | 0.110 → 0.108 s | 41.98 → 35.58 MiB |
| 32 unrecognized greetings alongside OpenSSH and HTTP | 1.580 → 1.573 s | 0.211 → 0.209 s | 41.73 → 35.41 MiB |

## Routed TCP comparison

These runs measured the route from the same Mac to an anonymous public IPv4 endpoint. Both tools used TCP connect, a 500 ms deadline, and a 512-socket budget. The order alternated across three pairs per workload. The endpoint resolved to the same address at the end of the run.

| TCP ports | Scanner | Median wall | Median CPU | Median peak RSS |
| ---: | --- | ---: | ---: | ---: |
| 4,096 | `port` | 4.052 s | 0.207 s | 2.72 MiB |
| 4,096 | RustScan | 4.055 s | 0.193 s | 4.50 MiB |
| 65,535 | `port` | 64.254 s | 3.790 s | 2.86 MiB |
| 65,535 | RustScan | 64.339 s | 3.536 s | 4.73 MiB |

The 4,096-port findings matched in all three pairs. Full-range findings matched in two of three pairs. A separate full-range diagnostic classified 61 ports as closed and 65,474 as inconclusive after their deadlines expired. Both full-range wall times were close to the roughly 64 seconds required for 128 waves of 500 ms timeouts.

![Port and RustScan resource measurements for the routed TCP comparison.](figures/benchmark-routed.png)

## UDP loopback comparison

Seven rounds compared `port` at `091ecbd`, RustScan 2.4.1, and Naabu 2.8.0 on the same macOS ARM host. Each round rotated the scanner order. A fixture bound 128 UDP ports on loopback. Four returned a datagram regardless of the probe payload and 124 stayed silent. The fixture recorded exactly one datagram per endpoint in every run. All 21 runs reported the exact four-port open set, and `port` recorded 128/128 completed probes each time.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` | 0.620 s | 0.791 s | 0.0163 s | 3.05 MiB |
| RustScan | 0.619 s | 0.626 s | 0.0164 s | 6.84 MiB |
| Naabu | 1.678 s | 1.682 s | 0.0931 s | 60.77 MiB |

All three used a 300 ms deadline and one attempt per port. `port` and RustScan used a 64-probe socket budget, so two waves of silent probes account for about 600 ms. Naabu used UDP connect ports (`u:<port>`), a rate limit of 25,000, and `-warm-up-time 1`. Its median wall time includes that one-second wait. The pinned Naabu version normalizes a zero warm-up to two seconds. [Naabu warm-up validation](https://github.com/projectdiscovery/naabu/blob/0c92bf095e9a6cd886966b9d646f790d9834f52f/pkg/runner/validate.go#L199-L202)

With seven samples, p95 is the slowest run. An earlier seven-pair comparison measured medians of 0.618 s wall, 0.0137 s CPU, and 2.97 MiB peak RSS for `port`, and 0.620 s, 0.0143 s, and 6.84 MiB for RustScan. Nmap's UDP scan required elevated privileges on this host.

### CoAP discovery

Three macOS loopback trials used aiocoap 0.4.17 on UDP/5683, one attempt, and a 300 ms deadline. `port -sU -sV` observed CoAPv1 in all three trials. RustScan and Naabu with `-uP` each found the open port in all three. The prior `port` release and Naabu's standard UDP mode found no confirmed open port. This measures protocol detection on a server that ignores empty datagrams. [CoAP specification](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2) · [aiocoap server documentation](https://aiocoap.readthedocs.io/en/latest/module/aiocoap.protocol.html)

## Reproduce the TCP tests

Start the four loopback listeners and run the standalone executables with their working directories free of scan configuration overrides. The Naabu run used an empty YAML configuration file. Rotate the command order between rounds and compare the reported open ports to the independent reference.

For the full-range paired comparison, warm each executable with `--version`, run 21 pairs, and pause two seconds after each scan. On macOS, prefix each scan command with `/usr/bin/time -l` to record wall time, process CPU time, and peak RSS.

```sh
cargo build --locked --release
target/release/port --json --open -sT -p- 127.0.0.1
nmap -n -Pn -sT -p- --open -T4 --max-retries 0 -oX - 127.0.0.1
naabu -config empty.yaml -host 127.0.0.1 -s c -p 1-65535 -rate 25000 -timeout 500ms -retries 1 -warm-up-time 0 -silent -json -nc -duc
rustscan --no-config --greppable --scripts none -a 127.0.0.1 -r 1-65535 -b 512 -t 500 --tries 1
```

## Masscan source review

Masscan 1.3.9-integration passed its self-test. A one-port run on `lo0` failed when macOS denied access to the packet-capture device. Its offline run sent zero packets, so the charts contain live measurements for the connect scanners only. [Masscan offline mode](https://github.com/robertdavidgraham/masscan/blob/8e6b3b0c07a81e8ea61d557c06134a21a6881614/README.md#L584)

## Performance history

Seven full-range discovery rounds after the service-path optimization compared `port`, the `853fea9` baseline, and RustScan 2.4.1 on Apple M4. All 21 runs matched the independent loopback reference. Both `port` builds completed all 65,535 probes per run. At this sample size, p95 is the slowest run.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` | 0.769 s | 1.111 s | 0.759 s | 3.11 MiB |
| `port` at `853fea9` | 0.808 s | 1.110 s | 0.763 s | 3.09 MiB |
| RustScan | 0.827 s | 1.028 s | 0.817 s | 4.73 MiB |

After the automatic cache refresh change, five full-range loopback rounds compared the smaller TCP polling path, its preceding build, and RustScan 2.4.1 on Apple M4. All 15 runs matched the reference open set. Both `port` builds completed all 65,535 probes per run.

| Scanner | Median wall | p95 wall | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| `port` | 0.763 s | 0.873 s | 0.755 s | 3.09 MiB |
| `port` before the polling change | 0.771 s | 1.157 s | 0.747 s | 3.08 MiB |
| RustScan | 0.808 s | 0.818 s | 0.790 s | 4.73 MiB |

The built-in HTTPS updater increased release size from 3.50 MB to 5.31 MB. Across 21 paired `--version` launches on Apple M4, median wall time went from 2.49 ms to 2.60 ms and peak RSS from 2.00 MiB to 2.05 MiB.

After removal of the legacy detectors, an Apple M4 compared the release with `70c39c2`. The builds imported byte-identical sets of 3,964 Nmap 7.993 rules and produced the same OpenSSH fingerprint on loopback. The executable shrank from 4,189,264 to 3,497,264 bytes.

| Workload | Pairs | Before median | After median | After median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Import the Nmap file | 7 | 169 ms | 118 ms | 44.52 MiB |
| One TCP port with `-sV` and the imported cache | 9 | 106 ms | 81 ms | 43.03 MiB |
| Full-range loopback TCP discovery | 7 | 0.797 s | 0.799 s | 3.02 MiB |

The median paired full-range difference was 21 ms slower, and peak RSS fell from 3.17 MiB to 3.02 MiB. All 14 runs completed 65,535 probes and matched the reference open set.

Five full-range TCP pairs compared `3d560b8` with `bdc9f2a`. Median wall times were 0.760 s and 0.724 s respectively. The new build's median paired difference was 3 ms slower. Both used 3.19 MiB median peak RSS. All ten discovery runs completed 65,535 probes and matched the reference open set.

The indexed passive-rule build was compared with `52f206b` on macOS ARM. A one-port greeting scan with the same 64 synthetic rules had a median wall time of 5.25 ms versus 5.09 ms across seven pairs. Three scans with 4,096 generated rules completed in 117.3 ms median and used 46.33 MiB median peak RSS, including rule loading and validation. All reported the expected product and version.

In five full-range TCP pairs with service identification disabled, median wall times were 0.743 s for the indexed build and 0.744 s for the baseline. The median paired difference was 13 ms slower for the indexed build. Both used 3.19 MiB median peak RSS. All ten runs matched the reference open set and completed 65,535 probes.

The SMB, PostgreSQL, AMQP, and port wildcard build was compared with `e27cb03` on full-range loopback TCP discovery. Service identification was disabled. The new build's median wall time was 0.759 s versus 0.723 s in the first five pairs and 0.726 s versus 0.745 s in the nine-pair rerun. In the rerun its median paired difference was 14 ms slower and peak RSS was 3.20 MiB versus 3.23 MiB. All 28 runs completed the entire range and matched the reference open set.

Five alternating pairs compared the CoAP, rsync, and `tcpwrappedms` build with `4accb52` on full-range loopback TCP discovery. Median wall time was 0.737 s versus 0.748 s, median CPU time was 0.719 s versus 0.727 s, and median peak RSS was 3.23 MiB versus 3.17 MiB. All ten runs completed 65,535 probes and matched the reference open set. Service identification was disabled.

Five alternating pairs compared the mail, QUIC, and service-exclusion build with `1f0ae3b` on full-range loopback TCP discovery. Median wall time was 0.737 s versus 0.758 s, median CPU time was 0.724 s versus 0.705 s, and both used 3.17 MiB median peak RSS. All ten runs completed 65,535 probes and matched the reference open set. Service identification was disabled.

The previous report records startup and short-scan measurements, feature overhead controls, profiling results, and scanner source reviews. [Benchmark archive at `1f0ae3b`](https://github.com/StasonJatham/port/blob/1f0ae3b405907fd645ade032d5dfa0e9a238afce/docs/BENCHMARKS.md)

## Named port selection audit

The named-port selection audit compares coverage and warm REST resubmission latency. [Measurements and reproduction](PORT-SELECTION-PERFORMANCE.md)
