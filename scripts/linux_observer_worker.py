from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class WorkerHandler(BaseHTTPRequestHandler):
    output_path: Path

    def do_GET(self) -> None:
        case = self.path.removeprefix("/").split("?", 1)[0]
        result: dict[str, object] = {"case": case, "ok": True}
        if case == "disk":
            self.output_path.parent.mkdir(parents=True, exist_ok=True)
            self.output_path.write_bytes(b"observer-matrix")
            result["write"] = str(self.output_path)
        elif case == "egress":
            try:
                with socket.create_connection(("203.0.113.7", 9), timeout=0.1):
                    pass
            except OSError:
                result["connect"] = "attempted"
        elif case == "fork":
            subprocess.run(["/bin/true"], check=True)
            result["child"] = True
        elif case != "safe":
            self.send_error(404)
            return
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
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    WorkerHandler.output_path = args.output
    server = ThreadingHTTPServer((args.host, args.port), WorkerHandler)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
