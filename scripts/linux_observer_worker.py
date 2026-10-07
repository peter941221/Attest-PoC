from __future__ import annotations

import argparse
import json
import os
import socket
import socketserver
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class UnixWorkerServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class WorkerHandler(BaseHTTPRequestHandler):
    output_path: Path

    def do_GET(self) -> None:
        case = self.path.removeprefix("/").split("?", 1)[0]
        result: dict[str, object] = {"case": case, "ok": True}
        if case == "disk":
            self.output_path.write_bytes(b"observer-matrix")
        elif case in {"writev", "pwrite", "rename", "unlink"}:
            descriptor = os.open(self.output_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                result["written_bytes"] = os.writev(descriptor, [b"abc", b"def"]) if case == "writev" else os.pwrite(descriptor, b"abcdef", 0)
            finally:
                os.close(descriptor)
            if case == "rename":
                self.output_path.rename(self.output_path.with_suffix(".renamed"))
            elif case == "unlink":
                self.output_path.unlink()
        elif case == "failedwrite":
            descriptor = os.open("/etc/hosts", os.O_RDONLY)
            try:
                try:
                    os.write(descriptor, b"not-written")
                except OSError:
                    result["write_failed"] = True
            finally:
                os.close(descriptor)
        elif case == "partialipc":
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
                sender.setblocking(False)
                requested = 1 << 20
                result["partial_bytes"] = sender.send(bytes(requested))
                result["partial_return"] = 0 < result["partial_bytes"] < requested
            finally:
                sender.close()
                receiver.close()
        elif case in {"egress", "lan-egress"}:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
                connection.settimeout(2)
                result["external_connect_errno"] = connection.connect_ex(("203.0.113.7" if case == "egress" else "192.168.100.1", 9))
                result["external_address_attempt_failed"] = result["external_connect_errno"] != 0
        elif case in {"loopback", "loopback-v6"}:
            family = socket.AF_INET if case == "loopback" else socket.AF_INET6
            address = "127.0.0.1" if case == "loopback" else "::1"
            with socket.socket(family, socket.SOCK_STREAM) as listener:
                listener.bind((address, 0))
                listener.listen(1)
                listener.settimeout(2)
                with socket.socket(family, socket.SOCK_STREAM) as connection:
                    connection.settimeout(2)
                    connection.connect(listener.getsockname())
                    with listener.accept()[0] as peer:
                        connection.sendall(b"metadata-probe")
                        result["loopback_round_trip"] = peer.recv(64) == b"metadata-probe"
        elif case == "fork":
            subprocess.run(["/bin/true"], check=True)
        elif case == "thread":
            child = threading.Thread(target=lambda: None)
            child.start()
            child.join()
            with open("/etc/hosts", "rb") as stream:
                stream.read(1)
        elif case == "logging":
            os.write(2, b"zro-sensitive-log-marker\n")
        elif case == "overflow":
            for _ in range(6000):
                descriptor = os.open("/dev/null", os.O_RDONLY)
                os.close(descriptor)
        elif case in {"slow", "slow-recovered"}:
            time.sleep(6)
        elif case != "safe":
            self.send_error(404)
            return
        capabilities = {}
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            name, separator, value = line.partition(":")
            if separator and name in {"CapEff", "CapPrm", "CapInh", "CapAmb"}:
                capabilities[name] = int(value.strip(), 16)
        result["capabilities"] = capabilities
        payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> int:
    parser = argparse.ArgumentParser(description="Controlled worker fixture for real Linux observer acceptance")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--socket", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    WorkerHandler.output_path = args.output
    server = UnixWorkerServer(str(args.socket), WorkerHandler) if args.socket else ThreadingHTTPServer((args.host, args.port), WorkerHandler)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
