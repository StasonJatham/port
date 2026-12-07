import argparse
import copy
import hashlib
import json
import math
import os
import re
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path


def subjects(database, samples, directory):
    texts = [path.read_text() for path in samples]
    references = database.read_text().split("\nFingerprint ")[1:]
    stride = len(references) // 16
    for reference in references[::stride]:
        if len(texts) >= 16:
            break
        fields = []
        for line in reference.splitlines()[1:]:
            group, opening, rest = line.partition("(")
            if opening and rest.endswith(")") and group.isalnum():
                fields.append(f"{group}(" + "%".join(
                    field.split("=")[0] + "=" + literal(field.partition("=")[2])
                    for field in rest[:-1].split("%") if "=" in field
                ) + ")")
        if len(fields) >= 3:
            texts.append("SCAN(E=4)" + "".join(fields))
    assert len(texts) == 16
    paths = []
    for index, text in enumerate(texts):
        path = directory / f"subject-{index}.nmap"
        path.write_text(text)
        paths.append(str(path))
    return paths


def literal(expression):
    def first(value):
        return value.split("|", 1)[0].split("-", 1)[0].lstrip("<>")
    expression = re.sub(r"\[([^]]+)\]", lambda match: first(match[1]), expression)
    return first(expression)


def report(source, count, directory):
    tree = ET.parse(source)
    template = tree.findall(".//host/ports/port")
    assert template, source
    root = ET.Element("nmaprun", {"scanner": "nmap", "args": "local fixture"})
    host = ET.SubElement(root, "host")
    ET.SubElement(host, "address", {"addr": "192.0.2.1", "addrtype": "ipv4"})
    ports = ET.SubElement(host, "ports")
    for idx in range(count):
        entry = copy.deepcopy(template[idx % len(template)])
        entry.set("portid", str(1024 + idx))
        ports.append(entry)
    path = directory / f"report-{count}.xml"
    path.write_bytes(b'<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n' + ET.tostring(root))
    return str(path)


def cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def checked_digest(data, case, count):
    if case.startswith("match"):
        decoded = json.loads(data)
        rows = [decoded] if isinstance(decoded, dict) else decoded
        assert len(rows) == count
        assert all("evidence" in row and "family" in row for row in rows)
    else:
        decoded = json.loads(data)
        assert "args" not in decoded["report"]["attributes"]
        assert len(decoded["report"]["content"][0]["content"][1]["content"]) == count
    return hashlib.sha256(data).hexdigest()


def measure(binary, arguments, env, case, count, expected):
    before = cpu()
    start = time.perf_counter()
    process = subprocess.run(
        ["/usr/bin/time", "-lp", binary, *arguments], env=env, capture_output=True,
        check=True, timeout=30,
    )
    wall = (time.perf_counter() - start) * 1000
    cpu_ms = (cpu() - before) * 1000
    digest = checked_digest(process.stdout, case, count)
    assert expected is None or digest == expected, (case, expected, digest)
    rss = int(re.search(rb"^\s*(\d+)\s+maximum resident set size$", process.stderr, re.M)[1])
    return wall, cpu_ms, rss / 1024**2, digest


def counters(binary, arguments, env, library):
    proc = subprocess.run(
        [binary, *arguments], check=True, capture_output=True, timeout=30,
        env={**env, "DYLD_INSERT_LIBRARIES": str(library.resolve())},
    )
    data = next(line for line in proc.stderr.splitlines() if line.startswith(b"PORT_COUNTERS "))
    return json.loads(data[len(b"PORT_COUNTERS "):])


def percentile(values, level):
    return sorted(values)[math.ceil(len(values) * level) - 1]


def main():
    sizes = {"match": (1, 4, 16), "import": (32, 1024, 8192)}
    case_sizes = {f"{kind}-{count}": (kind, count) for kind, counts in sizes.items() for count in counts}
    parser = argparse.ArgumentParser(description="Measure bounded offline Port workloads on macOS.")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--subject", action="append", type=Path, default=[])
    parser.add_argument("--report", type=Path, default=Path(__file__).with_name("offline_fixture.xml"))
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--case", action="append", choices=case_sizes)
    parser.add_argument("--counters", type=Path)
    parser.add_argument("--fixtures", type=Path)
    options = parser.parse_args()
    binaries = {"baseline": str(options.baseline.resolve())}
    if options.candidate:
        binaries["candidate"] = str(options.candidate.resolve())
    cases = options.case or (list(case_sizes) if options.database else [f"import-{n}" for n in sizes["import"]])
    run_match = any(case.startswith("match-") for case in cases)
    if run_match and options.database is None:
        parser.error("--database is required for match-os cases")
    if not 1 <= options.runs <= 100 or len(options.subject) > 16:
        parser.error("expected 1 to 100 runs and at most 16 reference subjects")
    with tempfile.TemporaryDirectory() as temporary:
        directory = options.fixtures or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        cache = directory / "cache"
        if run_match:
            cache.mkdir(exist_ok=True)
            shutil.copyfile(options.database, cache / "nmap-os-db")
            os_samples = subjects(options.database, options.subject, directory)
        env = {**os.environ, "PORT_CACHE_DIR": str(cache)}
        result = {}
        for case in cases:
            kind, count = case_sizes[case]
            if kind == "match":
                args = ["match-os", *os_samples[:count]]
            else:
                args = ["import-nmap", "--json", report(options.report, count, directory)]
            samples = {label: [] for label in binaries}
            expected = measure(binaries["baseline"], args, env, case, count, None)[-1]
            for label, binary in binaries.items():
                measure(binary, args, env, case, count, expected)
            for run in range(options.runs):
                order = list(binaries) if run % 2 == 0 else list(reversed(binaries))
                for label in order:
                    samples[label].append(measure(binaries[label], args, env, case, count, expected))
            data = {}
            for label, samples_for_binary in samples.items():
                wall, cpu_ms, rss, _ = zip(*samples_for_binary)
                median = statistics.median(wall)
                data[label] = {
                    "runs": options.runs,
                    "units": count,
                    "p50_ms": round(median, 3),
                    "p95_ms": round(percentile(wall, .95), 3),
                    "p99_ms": round(percentile(wall, .99), 3),
                    "median_cpu_ms": round(statistics.median(cpu_ms), 3),
                    "peak_rss_mib": round(max(rss), 3),
                    "units_per_second": round(count / (median / 1000), 2),
                    "sha256": expected,
                }
                if options.counters:
                    data[label]["counters"] = counters(binaries[label], args, env, options.counters)
            result[case] = data
            print(f"{case}: " + ", ".join(f"{key}={value['p50_ms']} ms" for key, value in data.items()),
                  file=sys.stderr, flush=True)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
