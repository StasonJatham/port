import argparse
import json
import os
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
import time
from urllib.request import ProxyHandler, Request, build_opener


class Banner(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(b"Port release fixture 1.2.3\r\n")
        except OSError:
            pass


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        _, sock = self.request
        sock.sendto(b"Port release fixture", self.client_address)


def verify(binary):
    host = "127.0.0.1"
    with (
        tempfile.TemporaryDirectory() as cache,
        socketserver.TCPServer((host, 0), Banner) as tcp,
        socketserver.UDPServer((host, 0), Echo) as udp,
    ):
        tcp_port = tcp.server_address[1]
        udp_port = udp.server_address[1]
        Path(cache, "service-matches").write_text(
            "match fixture m|^Port release fixture ([0-9.]+)| v/$1/\n", encoding="utf-8"
        )
        Path(cache, "nmap-services").write_text(
            f"fixture {tcp_port}/tcp 0.1\nfixture {udp_port}/udp 0.1\n", encoding="utf-8"
        )
        for server in (tcp, udp):
            threading.Thread(target=server.serve_forever, daemon=True).start()

        flags = ["--open", "-sT", "-sU", "-sV", "-p", f"T:{tcp_port},U:{udp_port}"]
        env = {**os.environ, "PATH": "", "PORT_CACHE_DIR": cache}
        result = subprocess.check_output(
            [binary, "--json", *flags, host], env=env, timeout=15
        )
        report = json.loads(result)
        assert report["status"] == "completed" and report["coverage"]["completed"] == 2, report
        opened = {
            (finding["protocol"], finding["port"]): finding
            for finding in report["findings"]
            if finding["state"] == "open"
        }
        assert set(opened) == {("tcp", tcp_port), ("udp", udp_port)}, report
        assert opened["tcp", tcp_port]["service"]["version"] == "1.2.3", report

        with subprocess.Popen(
            [binary, "serve", "--bind", f"{host}:0"], env=env, stderr=subprocess.PIPE, text=True
        ) as api:
            try:
                banner = api.stderr.readline().strip()
                prefix = "port API listening on "
                assert banner.startswith(prefix), banner
                base = banner[len(prefix):] + "/v1/scans"
                opener = build_opener(ProxyHandler({}))
                payload = json.dumps({"target": host, "flags": flags}).encode()
                request = Request(base, data=payload, headers={"Content-Type": "application/json"})
                with opener.open(request, timeout=5) as reply:
                    scan_id = json.load(reply)["id"]
                for _ in range(100):
                    with opener.open(f"{base}/{scan_id}", timeout=5) as reply:
                        current = json.load(reply)["report"]
                    if current["status"] != "running":
                        break
                    time.sleep(0.025)
                assert current["status"] == "completed" and current["findings"] == report["findings"], current
            finally:
                api.terminate()
                try:
                    api.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    api.kill()
                    api.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify a Port executable on loopback")
    parser.add_argument("binary", type=Path)
    verify(str(parser.parse_args().binary.resolve(strict=True)))
    print("Release smoke test passed")
