---
name: port
description: Use port to check TCP or UDP ports and identify services on an explicitly authorized host. Apply when running the port CLI, submitting or polling a loopback REST API scan, or interpreting a port JSON report.
---

# Use Port

1. Confirm the authorized host and port scope. Use loopback for examples and tests. Ask for the missing scope if the target or permitted ports are unclear.
2. Run `port --version` and `port --help` to check the installed version and supported flags. See the [quick start](../../../README.md#quickstart) if Port is missing.
3. Follow the [usage guide](../../../docs/USAGE.md) for CLI flags, API jobs, and report fields. Use CLI JSON for a one-off scan. Use the REST API when the caller needs progress, partial findings, a job ID, or cancellation.
4. Check the exit code or job status and compare completed coverage with the requested scope. Report partial coverage and scan errors, preserve uncertain states, and keep service evidence distinct from registration hints. [Reading findings](../../../docs/USAGE.md#read-and-report-findings)
