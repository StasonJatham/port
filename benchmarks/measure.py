import argparse
from contextlib import ExitStack, contextmanager
import errno
import fcntl
import http.client
import json
import math
import os
from pathlib import Path
import pty
import re
import select
import selectors
import signal
import socket
from statistics import median
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time

HOST = "127.0.0.1"
CASES = ("small", "medium", "full", "full-text", "tty", "api")


@contextmanager
def listeners():
    with ExitStack() as stack:
        events = stack.enter_context(selectors.DefaultSelector())
        ports = set()
        for _ in range(4):
            listener = stack.enter_context(socket.socket())
            listener.bind((HOST, 0))
            listener.listen()
            listener.setblocking(False)
            ports.add(listener.getsockname()[1])
            events.register(listener, selectors.EVENT_READ)

        trigger, receiver = (stack.enter_context(sock) for sock in socket.socketpair())
        events.register(receiver, selectors.EVENT_READ)

        def drain():
            while True:
                for key, _ in events.select():
                    if key.fileobj is receiver:
                        return
                    try:
                        connection, _ = key.fileobj.accept()
                    except BlockingIOError:
                        continue
                    connection.close()

        thread = threading.Thread(target=drain)
        thread.start()
        try:
            yield ports
        finally:
            trigger.sendall(b"x")
            thread.join()


def reference(ports):
    open_ports = set()
    for port in ports:
        with socket.socket() as connection:
            connection.settimeout(0.1)
            if connection.connect_ex((HOST, port)) == 0:
                if connection.getpeername() != connection.getsockname():
                    open_ports.add(port)
    return open_ports


def wait(process):
    def expired(_signal, _frame):
        raise TimeoutError("benchmark subprocess exceeded 30 seconds")

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.alarm(30)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        return usage
    except TimeoutError:
        process.kill()
        process.wait()
        raise
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def resources(usage):
    return {
        "cpu_s": usage.ru_utime + usage.ru_stime,
        "peak_rss_mib": usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024),
        "input_blocks": usage.ru_inblock,
        "output_blocks": usage.ru_oublock,
        "context_switches": usage.ru_nvcsw + usage.ru_nivcsw,
    }


def scan(binary, selection, text):
    output_flags = ["--plain"] if text else ["--json", "--open"]
    return timed_command([binary, *output_flags, "-sT", "-p", selection, HOST])


def timed_command(command):
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        start = time.perf_counter()
        with subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
        ) as process:
            usage = wait(process)
            elapsed = time.perf_counter() - start
        output.seek(0)
        data = output.read()
        if process.returncode:
            errors.seek(0)
            raise RuntimeError(data[-1800:] + errors.read()[-1800:])
    return data, {"wall_s": elapsed, "response_bytes": len(data), **resources(usage)}


def verify(report, size, expected):
    coverage = report["coverage"]
    assert report["status"] == "completed", report.get("error")
    assert set(coverage.values()) == {size}, coverage
    assert {row["port"] for row in report["findings"] if row["state"] == "open"} == expected


def cli_trials(binary, workload, owned, count, pause):
    text = workload == "full-text"
    if workload in ("full", "full-text"):
        ports = range(1, 65536)
        selection = "-"
    else:
        last = 28 if workload == "small" else 4092
        ports = sorted(set(range(1, last + 1)) | owned)
        selection = f"1-{last}," + ",".join(map(str, sorted(owned)))
    expected = reference(ports)
    assert owned <= expected
    rows = []
    for _ in range(count):
        result, measurements = scan(binary, selection, text)
        if text:
            summary = re.search(
                rb"^Completed in \d+ ms\. (\d+)/(\d+) ports completed, (\d+) open\.$",
                result, re.M,
            )
            assert summary, result
            assert tuple(map(int, summary.groups())) == (len(ports), len(ports), len(expected))
            found = re.findall(rb"^127\.0\.0\.1 +([0-9]+)/tcp +open +", result, re.M)
            assert set(map(int, found)) == expected
        else:
            verify(json.loads(result), len(ports), expected)
        rows.append(measurements)
        if pause:
            time.sleep(pause)
    assert reference(ports) == expected, "reference listeners changed"
    return {**summarize(rows), "ports": len(ports), "known_open": len(expected), "samples": rows}


def request(connection, verb, path, body=None):
    connection.request(verb, path, body, {"Content-Type": "application/json"} if body else {})
    response = connection.getresponse()
    return response.status, response.read()


def tty_trials(binary, count):
    rows = []
    for _ in range(count):
        master, slave = pty.openpty()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
            start = time.perf_counter()
            scan = subprocess.Popen(
                [binary, "-sT", "-p", "1-128", HOST],
                stdout=slave, stderr=slave, env=dict(os.environ, TERM="xterm-256color"),
            )
        finally:
            os.close(slave)
        with scan:
            try:
                data = bytearray()
                while True:
                    if not select.select([master], [], [], 3)[0]:
                        raise TimeoutError("terminal output stalled")
                    try:
                        chunk = os.read(master, 8192)
                    except OSError as err:
                        if err.errno != errno.EIO:
                            raise
                        break
                    if not chunk:
                        break
                    data.extend(chunk)
                usage = wait(scan)
                elapsed = time.perf_counter() - start
            finally:
                os.close(master)
                if scan.poll() is None:
                    scan.kill()
            assert scan.returncode == 0 and b"128/128 ports completed" in data and b"port\r\n" in data, data
        rows.append({"wall_s": elapsed, "response_bytes": len(data), **resources(usage)})
    return {**summarize(rows), "ports": 128, "samples": rows}


def allocation_totals(pid):
    allocated = re.compile(rb"^ALLOC .*?\[size=(\d+)\]")
    count = size = 0
    with subprocess.Popen(["malloc_history", str(pid), "-allEvents"], stdout=subprocess.PIPE) as history:
        for line in history.stdout:
            match = allocated.match(line)
            if match:
                count += 1
                size += int(match[1])
        if history.wait() != 0 or count == 0:
            raise RuntimeError("malloc_history did not capture allocation events")
    return count, size


def api_trials(binary, owned, count, allocations):
    last = 16384
    ports = sorted(set(range(1, last + 1)) | owned)
    expected = reference(ports)
    assert owned <= expected
    command = [binary, "serve", "--bind", HOST + ":0", "--allow", HOST]
    env = dict(os.environ, MallocStackLogging="malloc") if allocations else None
    with subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env,
    ) as server:
        try:
            for line in server.stderr:
                match = re.search(r"http://127\.0\.0\.1:(\d+)", line)
                if match:
                    break
            else:
                raise RuntimeError("API did not start")
            connection = http.client.HTTPConnection(HOST, int(match[1]), timeout=10)
            try:
                selection = f"1-{last}," + ",".join(map(str, sorted(owned)))
                payload = json.dumps({"target": HOST, "flags": ["-sT", "-p", selection]})
                status, data = request(connection, "POST", "/v1/scans", payload)
                assert status == 202, (status, data)
                path = "/v1/scans/" + json.loads(data)["id"]
                deadline = time.perf_counter() + 15
                while time.perf_counter() < deadline:
                    status, settled = request(connection, "GET", path)
                    assert status == 200
                    report = json.loads(settled)["report"]
                    if report["status"] != "running":
                        verify(report, len(ports), expected)
                        break
                    time.sleep(0.03)
                else:
                    raise TimeoutError("API scan did not finish")
                if allocations:
                    before_count, before_size = allocation_totals(server.pid)
                rows = []
                for _ in range(count):
                    start = time.perf_counter()
                    status, data = request(connection, "GET", path)
                    elapsed = time.perf_counter() - start
                    assert status == 200 and data == settled
                    rows.append({"wall_s": elapsed, "response_bytes": len(data)})
                if allocations:
                    after_count, after_size = allocation_totals(server.pid)
            finally:
                connection.close()
        finally:
            server.send_signal(signal.SIGINT)
            usage = wait(server)
    assert reference(ports) == expected, "reference listeners changed"
    result = {
        **summarize(rows),
        "ports": len(ports),
        "requests": count,
        "server_total": resources(usage),
        "samples": rows,
    }
    if allocations:
        result["poll_allocations"] = {"count": after_count - before_count, "bytes": after_size - before_size}
    return result


def summarize(rows):
    elapsed = sorted(row["wall_s"] for row in rows)
    result = {
        "p50_s": median(elapsed),
        "p95_s": elapsed[math.ceil(0.95 * len(rows)) - 1],
        "p99_s": elapsed[math.ceil(0.99 * len(rows)) - 1],
        "response_bytes": median(row["response_bytes"] for row in rows),
    }
    for key in ("cpu_s", "peak_rss_mib", "context_switches", "input_blocks", "output_blocks"):
        if key in rows[0]:
            result[key] = median(row[key] for row in rows)
    return result


def main():
    parser = argparse.ArgumentParser(description="Measure port against owned loopback fixtures.")
    parser.add_argument("--binary", type=Path, default=Path("target/release/port"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--workload", choices=CASES, action="append")
    parser.add_argument("--samples", type=int)
    parser.add_argument("--allocations", action="store_true", help="Profile API poll allocations separately on macOS.")
    args = parser.parse_args()
    binary = str(args.binary.resolve(strict=True))
    result = {}
    if args.allocations and (sys.platform != "darwin" or args.workload != ["api"]):
        parser.error("--allocations requires macOS and --workload api")
    counts = {"small": 25, "medium": 12, "full": 7, "full-text": 7, "tty": 15, "api": 30}
    with listeners() as owned:
        for workload in args.workload or CASES:
            count = args.samples or counts[workload]
            if not 1 <= count <= 100:
                parser.error("--samples must be between 1 and 100")
            if workload == "api":
                row = api_trials(binary, owned, count, args.allocations)
            elif workload == "tty":
                row = tty_trials(binary, count)
            else:
                row = cli_trials(binary, workload, owned, count, 2 if workload in ("full", "full-text") else 0)
                row["ports_per_second"] = row["ports"] / row["p50_s"]
            result[workload] = row
            print(workload, json.dumps({key: value for key, value in row.items() if key != "samples"}), flush=True)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
