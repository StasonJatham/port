import argparse
import json
from pathlib import Path
import re
import time

from measure import HOST, listeners, reference, summarize, timed_command, verify

CASES = {"launch": 25, "small": 15, "medium": 12, "full": 9}


def selection(workload, owned):
    if workload == "full":
        return range(1, 65536), "1-65535"
    last = 28 if workload == "small" else 4092
    outside = sorted(port for port in owned if port > last)
    ranges = ",".join([f"1-{last}", *(f"{port}-{port}" for port in outside)])
    return sorted(set(range(1, last + 1)) | owned), ranges


def verify_rustscan(output, expected):
    match = re.fullmatch(rb"127\.0\.0\.1 -> \[([0-9, ]*)\]", output.strip())
    assert match, output
    found = {int(port) for port in match[1].split(b",") if port.strip()}
    assert found == expected, {"missing": sorted(expected - found), "extra": sorted(found - expected)}


def trials(workload, binaries, owned, count):
    if workload == "launch":
        commands = {name: [binary, "--version"] for name, binary in binaries.items()}
    else:
        ports, ranges = selection(workload, owned)
        expected = reference(ports)
        assert owned <= expected
        commands = {
            name: [binary, "--json", "--open", "-sT", "-p", ranges, HOST]
            for name, binary in binaries.items()
        }
        commands["rustscan"] = [
            binaries["rustscan"], "--no-config", "--greppable", "--scripts", "none",
            "-a", HOST, "-r", ranges, "-b", "512", "-t", "500", "--tries", "1",
        ]
    results = {name: [] for name in binaries}
    names = list(binaries)
    for trial in range(count):
        shift = trial % len(names)
        order = names[shift:] + names[:shift]
        if trial // len(names) % 2:
            order.reverse()
        for name in order:
            output, measured = timed_command(commands[name])
            if workload == "launch":
                prefix = b"rustscan " if name == "rustscan" else b"port "
                assert output.startswith(prefix), output
            elif name == "rustscan":
                verify_rustscan(output, expected)
            else:
                report = json.loads(output)
                verify(report, len(ports), expected)
                measured["reported_scan_ms"] = report["elapsed_ms"]
            results[name].append(measured)
            if workload == "full":
                time.sleep(2)
    if workload != "launch":
        assert reference(ports) == expected, "reference listeners changed"
    return {name: {**summarize(rows), "samples": rows} for name, rows in results.items()}


def main():
    parser = argparse.ArgumentParser(description="Compare port and RustScan on owned loopback fixtures.")
    parser.add_argument("--port", type=Path, default=Path("target/release/port"))
    parser.add_argument("--rustscan", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--workload", choices=CASES, action="append")
    parser.add_argument("--samples", type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    binaries = {"port": args.port, "rustscan": args.rustscan}
    if args.baseline:
        binaries["baseline"] = args.baseline
    binaries = {name: str(path.resolve(strict=True)) for name, path in binaries.items()}
    for binary in binaries.values():
        timed_command([binary, "--version"])
    results = {}
    with listeners() as owned:
        for workload in args.workload or CASES:
            count = CASES[workload] if args.samples is None else args.samples
            if not 1 <= count <= 100:
                parser.error("--samples must be between 1 and 100")
            results[workload] = trials(workload, binaries, owned, count)
            for name, row in results[workload].items():
                print(workload, name, json.dumps({k: v for k, v in row.items() if k != "samples"}), flush=True)
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
