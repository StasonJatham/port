import argparse
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import termios
import time

CURSOR_QUERY = b"\x1b[6n"
CSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")


def dimensions(slave, width, height):
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0))


def terminal_attributes(slave):
    attributes = termios.tcgetattr(slave)
    attributes[3] &= ~getattr(termios, "PENDIN", 0)
    return attributes


def terminal_run(binary, flags, *, resize=False, stop=None, reply=True, overrides=None):
    master, slave = pty.openpty()
    dimensions(slave, 80, 24)
    attributes = terminal_attributes(slave)
    env = {**os.environ, "TERM": "xterm-256color", "LC_ALL": "C"}
    env.pop("NO_COLOR", None)
    env.update(overrides or {})
    command = subprocess.Popen(
        [binary, *flags], stdin=slave, stdout=slave, stderr=slave, env=env
    )
    output = bytearray()
    queries = 0
    resized = False
    interrupted = False
    deadline = time.monotonic() + 6
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.05)[0]:
                try:
                    output.extend(os.read(master, 16384))
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                count = output.count(CURSOR_QUERY)
                if reply and count > queries:
                    os.write(master, b"\x1b[1;1R")
                queries = count
                visible = CSI.sub(b"", output)
                if resize and not resized and b"Checking" in visible:
                    dimensions(slave, 31, 5)
                    resized = True
                if stop and queries and b"Checking" in visible and not interrupted:
                    command.send_signal(stop)
                    interrupted = True
            elif command.poll() is not None:
                break
        assert command.poll() is not None, "Port did not exit"
        assert terminal_attributes(slave) == attributes, "terminal attributes changed"
        assert b"\x1b[?1049" not in output and b"\x1b[?1047" not in output
        assert b"\x1b[2J" not in output and b"\x1b[3J" not in output
        assert b"\x1b[?25l" not in output, "Port hid the terminal cursor"
        return command.returncode, bytes(output), queries
    finally:
        if command.poll() is None:
            command.kill()
            command.wait()
        os.close(slave)
        os.close(master)


def verify(binary):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        port = str(silent.getsockname()[1])
        scan = ["-sU", "--reason", "--udp-timeout", "700ms", "-p", port, "127.0.0.1"]

        status, output, queries = terminal_run(binary, scan, resize=True)
        visible = CSI.sub(b"", output)
        assert status == 0 and queries >= 2, output
        assert b"Checking" in visible and b"Completed" in visible, visible
        assert b"open|filtered" in visible and b"Performance" in visible, visible
        assert visible.count(b"Scan for 127.0.0.1") == 1, visible
        assert b"Scan | 127.0.0.1" not in visible, visible

        for interrupt in (signal.SIGINT, signal.SIGTERM):
            status, output, queries = terminal_run(binary, scan, stop=interrupt)
            assert status == 128 + interrupt and queries, output
            assert b"Cancelled" in CSI.sub(b"", output), output

        for options in (["--plain"], ["--no-progress"]):
            status, output, queries = terminal_run(binary, [*scan, *options])
            assert status == 0 and queries == 0 and b"Completed" in output, output
            assert CSI.sub(b"", output).count(b"Scan for 127.0.0.1") == 1, output
            if options == ["--plain"]:
                assert b"\x1b" not in output, output
        status, output, queries = terminal_run(binary, scan, overrides={"TERM": "dumb"})
        assert status == 0 and queries == 0 and b"\x1b" not in output, output

        status, output, queries = terminal_run(binary, scan, reply=False)
        assert status == 0 and queries == 1 and b"Completed" in output, output

        status, output, queries = terminal_run(binary, [*scan, "--json"])
        assert status == 0 and queries == 0 and b"\x1b" not in output
        assert json.loads(output)["coverage"]["completed"] == 1

    short_scan = ["-p", "1", "127.0.0.1"]
    status, output, queries = terminal_run(binary, short_scan)
    assert status == 0 and queries == 0 and b"Completed" in output, output
    assert b"Scan for \x1b[1m127.0.0.1\x1b[0m" in output, output

    status, output, _ = terminal_run(
        binary, [*short_scan, "--no-progress"], overrides={"NO_COLOR": "1"}
    )
    assert status == 0 and b"Completed" in output and b"\x1b" not in output, output

    status, output, queries = terminal_run(binary, [*short_scan, "--unknown", "--plain"])
    assert status == 1 and queries == 0 and b"unknown scan option" in output, output
    assert b"\x1b" not in output, output

    with subprocess.Popen([binary, *short_scan], stdout=subprocess.PIPE) as piped:
        piped.stdout.close()
        assert piped.wait(timeout=5) == 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check Port's terminal lifecycle in a POSIX PTY")
    parser.add_argument("binary", type=Path)
    verify(str(parser.parse_args().binary.resolve(strict=True)))
    print("Port terminal checks passed")
