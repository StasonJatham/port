# port web UI example

This standalone Axum app serves a small browser UI for `port`. Start a scan with a target, a protocol, and an optional port list. The page shows scan coverage and open ports as the API reports them.

From the repository root, start the scanner API in one terminal.

```sh
port update --service-probes /path/to/nmap-service-probes
port serve --allow 127.0.0.1
```

In a second terminal, start the example.

```sh
cargo run --locked --manifest-path examples/web-ui/Cargo.toml
```

Open [http://127.0.0.1:8081](http://127.0.0.1:8081). You can leave **Ports** blank for the default list, or enter a list or range such as `22,80,8000-8100`. The form opts into service identification and displays confirmed open ports.

The browser sends scan requests to the example server. The server forwards submit, status, and cancel requests to the loopback `port` API, which enforces the target allowlist and deduplicates jobs. Set `PORT_API_ADDR` or `PORT_UI_ADDR` to override either loopback address and port. The UI assets are embedded in the example binary.
