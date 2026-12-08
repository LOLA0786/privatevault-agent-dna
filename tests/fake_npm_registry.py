"""A small npm registry for tests: packuments, version documents and tarballs
over HTTP on 127.0.0.1, enough for npm install and the fingerprint log."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def pack(where: Path, manifest: dict[str, Any], files: dict[str, str]) -> bytes:
    """The tarball npm pack makes of a package with ``files``."""
    folder = where / f"src-{len(list(where.glob('src-*')))}"
    folder.mkdir(parents=True)
    (folder / "package.json").write_text(json.dumps(manifest))
    for name, text in files.items():
        (folder / name).write_text(text)
    out = folder / "out"
    out.mkdir()
    subprocess.run(
        ["npm", "pack", "--silent", "--pack-destination", str(out)],
        cwd=folder,
        check=True,
        capture_output=True,
        timeout=120,
    )
    return next(out.glob("*.tgz")).read_bytes()


def sri(algorithm: str, data: bytes) -> str:
    return f"{algorithm}-{base64.b64encode(hashlib.new(algorithm, data).digest()).decode()}"


class Registry:
    def __init__(self) -> None:
        self.packages: dict[str, dict[str, tuple[bytes, dict[str, Any], str]]] = {}
        self.overrides: dict[tuple[str, str], dict[str, Any]] = {}  # dist fields
        self.requests: list[str] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self.host = f"127.0.0.1:{port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def publish(
        self,
        tarball: bytes,
        manifest: dict[str, Any],
        published: str = "2026-11-01T00:00:00.000Z",
    ) -> None:
        versions = self.packages.setdefault(manifest["name"], {})
        versions[manifest["version"]] = (tarball, manifest, published)

    def tarball_url(self, name: str, version: str) -> str:
        return f"{self.url}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"

    def version_doc(self, name: str, version: str) -> dict[str, Any]:
        data, manifest, _ = self.packages[name][version]
        dist = {
            "tarball": self.tarball_url(name, version),
            "integrity": sri("sha512", data),
            "shasum": hashlib.sha1(data).hexdigest(),  # noqa: S324 - npm's
            **self.overrides.get((name, version), {}),
        }
        return {**manifest, "dist": dist}

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _send(
                self, code: int, body: Any, kind: str = "application/json"
            ) -> None:
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 - http.server's name
                path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
                path = path.lstrip("/")
                registry.requests.append(path)
                if "/-/" in path:
                    name, _, file = path.partition("/-/")
                    for version, (data, _, _) in registry.packages.get(
                        name, {}
                    ).items():
                        if file == f"{name.rsplit('/', 1)[-1]}-{version}.tgz":
                            return self._send(200, data, "application/octet-stream")
                    return self._send(404, {"error": "not found"})
                if path in registry.packages:
                    versions = registry.packages[path]
                    return self._send(
                        200,
                        {
                            "name": path,
                            "dist-tags": {"latest": max(versions)},
                            "versions": {
                                v: registry.version_doc(path, v) for v in versions
                            },
                            "time": {v: when for v, (_, _, when) in versions.items()},
                        },
                    )
                name, _, version = path.rpartition("/")
                if version in registry.packages.get(name, {}):
                    return self._send(200, registry.version_doc(name, version))
                return self._send(404, {"error": "not found"})

        return Handler
