"""Serve the stories on this computer.

python -m demos.showcase [--port 8790]
"""

from __future__ import annotations

import argparse
import json
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import itself
from .stories import STORIES
from .world import STEPS, Run, world

HERE = Path(__file__).parent
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/itself": ("itself.html", "text/html; charset=utf-8"),
    "/archivo.woff2": ("archivo.woff2", "font/woff2"),
}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, runs: dict[str, Run], port: int = 0) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.runs = runs


class _Handler(BaseHTTPRequestHandler):
    server: Server

    def _answer(self, status: int, body: bytes, kind: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _local(self) -> bool:
        """Refuse other websites: they cannot set these headers this way."""
        port = self.server.server_address[1]
        if self.headers.get("Host") in {f"127.0.0.1:{port}", f"localhost:{port}"}:
            return True
        self._answer(403, b'{"error": "open this page on 127.0.0.1"}')
        return False

    def do_GET(self) -> None:  # noqa: N802
        if not self._local():
            return
        path = self.path.split("?")[0]
        if path in FILES:
            name, kind = FILES[path]
            self._answer(200, (HERE / name).read_bytes(), kind)
        elif path == "/api/itself":
            names = [{"access": a.access, "name": a.name} for a in itself.ATTACKS]
            self._answer(200, json.dumps(names).encode())
        elif path == "/api/stories":
            pages = {
                name: story.page
                | {
                    "body": story.approved.intent.body,
                    "approved_slip": story.approved.words,
                    "attack_slip": story.attack.words,
                }
                for name, story in STORIES.items()
            }
            self._answer(200, json.dumps(pages).encode())
        else:
            self._answer(404, b'{"error": "not found"}')

    def do_POST(self) -> None:  # noqa: N802
        if not self._local():
            return
        _, _, story, step = (self.path.split("/") + [""] * 4)[:4]
        if self.headers.get("Content-Type") != "application/json":
            self._answer(415, b'{"error": "send JSON"}')
        elif story == "itself" and step in {str(n) for n in range(len(itself.ATTACKS))}:
            self._answer(200, json.dumps(itself.run(int(step))).encode())
        elif story not in self.server.runs or step not in STEPS:
            self._answer(404, b'{"error": "not found"}')
        else:
            size = min(int(self.headers.get("Content-Length") or 0), 4096)
            try:
                changes: Any = json.loads(self.rfile.read(size))
                if not isinstance(changes, dict):
                    raise ValueError("send an object")
                result = self.server.runs[story].step(step, changes)
            except ValueError as exc:
                self._answer(400, json.dumps({"error": str(exc)}).encode())
            else:
                self._answer(200, json.dumps(result).encode())

    def log_message(self, *args: object) -> None:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Browser stories (mock systems).")
    parser.add_argument("--port", type=int, default=8790)
    args = parser.parse_args()
    print("Starting (a few seconds)...", flush=True)
    with tempfile.TemporaryDirectory() as folder, world(Path(folder)) as runs:
        with Server(runs, args.port) as server:
            print(f"Open http://127.0.0.1:{server.server_address[1]}", flush=True)
            print("Press Control-C here to stop.", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
