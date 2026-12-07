# port web UI example

This standalone Axum app serves a small browser UI for `port`. Start a scan with a target, a protocol, and an optional port list. The page shows live coverage, timing, throughput, process resources, probe traffic, and confirmed open ports with per-port timings.

From the repository root, start the scanner API in one terminal.

```sh
port serve
```

In a second terminal, start the example.

```sh
cargo run --locked --manifest-path examples/web-ui/Cargo.toml
```

Open [http://127.0.0.1:8081](http://127.0.0.1:8081). You can leave **Ports** blank for the default list, or enter a list or range such as `22,80,8000-8100`. The form opts into service identification and displays confirmed open ports.

The browser sends scan requests to the example server. The server forwards submit, status, and cancel requests to the loopback `port` API, which validates targets and deduplicates jobs. To restrict scans to specific IP addresses, start the API with `--allow <ip>` for each one. Set `PORT_API_ADDR` or `PORT_UI_ADDR` to override either loopback address and port. The UI assets are embedded in the example binary.
