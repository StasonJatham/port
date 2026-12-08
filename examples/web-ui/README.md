# Port web UI example

The browser UI uses the local Port API to show scan progress, open ports, service details, and host diagnostics.

## Run locally

1. Start Port in one terminal.

   ```sh
   port serve
   ```

2. From the repository root, start the example in a second terminal.

   ```sh
   cargo run --locked --manifest-path examples/web-ui/Cargo.toml
   ```

3. Open the dashboard and try `127.0.0.1` with the TCP protocol and ports `22,80,8000`. [Local dashboard](http://127.0.0.1:8081)

## Read the results

- **Details** shows service evidence and per-port timings for a confirmed open port.
- **Host diagnostics** shows OS evidence and route hops when available.
- **Ignore cached results** requests a fresh scan. Equivalent active requests still share a job.

Leave **Ports** blank to check all 65,535 ports per selected protocol. The UI requests service inventory and host diagnostics.

## Change the listener

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `PORT_API_ADDR` | `127.0.0.1:8080` | Port API address used by the example |
| `PORT_UI_ADDR` | `127.0.0.1:8081` | Browser UI listener |

Both addresses use loopback. To restrict scan targets, pass `--allow <ip>` when starting Port. [API usage](../../docs/USAGE.md#rest-api)
