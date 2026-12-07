# port

<img src="assets/port.png" width="96" height="96" alt="Black-and-white pixel-art network jack">

`port` is a planned Rust port scanner for authorized inventory of a single host. It prioritizes fast TCP and UDP port discovery, low resource usage, and on-demand service identification.

The CLI will offer plain text, JSON, and a live Ratatui view. A small local HTTP API will expose the same scan results. The 16 × 16 pixel icon has a matching [terminal banner](assets/port-banner.txt) for interactive startup.

- [Project plan and source review](docs/PLAN.md)
- [HTTP API OpenAPI contract](docs/openapi.yaml)
- [Agent instructions](AGENTS.md)
