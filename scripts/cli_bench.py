import argparse
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import termios
import time

CURSOR_QUERY = b"\x1b[6n"


def measure(binary, flags, terminal):
    start = time.perf_counter()
    if terminal:
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        env = {**os.environ, "TERM": "xterm-256color", "LC_ALL": "en_US.UTF-8"}
        env.pop("NO_COLOR", None)
        child = subprocess.Popen([binary, *flags], stdin=slave, stdout=slave, stderr=slave, env=env)
        os.close(slave)
        output = bytearray()
        queries = 0
        try:
            while True:
                if not select.select([master], [], [], 5)[0]:
                    raise TimeoutError("no response from Port in the benchmark PTY")
                try:
                    chunk = os.read(master, 16384)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                output.extend(chunk)
                count = output.count(CURSOR_QUERY)
                for _ in range(queries, count):
                    os.write(master, b"\x1b[1;1R")
                queries = count
        except BaseException:
            child.kill()
            child.wait()
            raise
        finally:
            os.close(master)
        _, status, usage = os.wait4(child.pid, 0)
    else:
        with tempfile.TemporaryFile() as output_file:
            child = subprocess.Popen([binary, *flags], stdout=output_file, stderr=output_file)
            _, status, usage = os.wait4(child.pid, 0)
            output_file.seek(0)
            output = output_file.read()
    child.returncode = os.waitstatus_to_exitcode(status)
    if child.returncode:
        raise RuntimeError(bytes(output)[-2000:].decode(errors="replace"))
    wall = time.perf_counter() - start
    cpu = usage.ru_utime + usage.ru_stime
    rss = usage.ru_maxrss / (1024 * 1024 if sys.platform == "darwin" else 1024)
    return wall, cpu, rss, output


def benchmark(binaries, rounds):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        port = str(silent.getsockname()[1])
        discovery = ["-p", "1-4096", "127.0.0.1"]
        workload = [
            ("JSON", ["--json", *discovery], False, 4096),
            ("Plain text", discovery, False, 4096),
            ("TTY table", discovery, True, 4096),
            ("TTY progress", ["-sU", "--reason", "--udp-timeout", "450ms", "-p", port, "127.0.0.1"], True, 1),
        ]
        for name, flags, terminal, expected in workload:
            results = {binary: [] for binary in binaries}
            for binary in binaries:
                measure(binary, flags, terminal)
            for pair in range(rounds):
                order = binaries if pair % 2 == 0 else list(reversed(binaries))
                for binary in order:
                    wall, cpu, rss, output = measure(binary, flags, terminal)
                    if name == "JSON":
                        assert json.loads(output)["coverage"]["completed"] == expected
                    else:
                        assert f"{expected}/{expected} ports checked".encode() in output
                    results[binary].append((wall, cpu, rss, len(output)))
            for binary, samples in results.items():
                wall, cpu, rss, wrote = map(statistics.median, zip(*samples))
                print(
                    f"{name} · {binary} · wall {wall * 1000:.2f} ms · CPU {cpu * 1000:.2f} ms"
                    f" · peak RSS {rss:.2f} MiB · {expected / wall:.0f} endpoints/s · {wrote:.0f} bytes",
                    flush=True,
                )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare Port presentation on local fixtures")
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--rounds", default=11, type=int)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    binaries = [str(binary.resolve(strict=True)) for binary in (args.baseline, args.candidate)]
    if binaries[0] == binaries[1]:
        parser.error("provide separate baseline and candidate binaries")
    benchmark(binaries, args.rounds)
