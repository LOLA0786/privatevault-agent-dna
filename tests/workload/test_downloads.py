"""How the cluster proofs fetch what they need: again if the server is busy, and
never a file that is not the pinned one."""

from __future__ import annotations

import hashlib
import http.server
import threading
import urllib.error

import pytest

from proof.workload_gate import k3s

FILE = b"the file"


@pytest.fixture
def server(monkeypatch):
    """Gives the answers in turn: a status, or "cut" for half a file."""
    answers: list[int | str] = []
    asked: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            answer = answers.pop(0)
            self.send_response(200 if answer == "cut" else answer)
            self.send_header("Content-Length", str(len(FILE)))
            self.end_headers()
            self.wfile.write(FILE[:3] if answer == "cut" else FILE)

        def log_message(self, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        waits: list[int] = []
        monkeypatch.setattr(k3s.time, "sleep", waits.append)
        monkeypatch.setattr(k3s, "RELEASE", f"http://127.0.0.1:{httpd.server_port}/")
        monkeypatch.setattr(k3s, "DIGESTS", {"k3s": hashlib.sha256(FILE).hexdigest()})
        yield answers, asked, waits
        httpd.shutdown()


def test_a_busy_server_is_asked_again(server, tmp_path):
    answers, asked, waits = server
    answers += [503, "cut", 429, 200]
    k3s.download(tmp_path, "k3s")
    assert [p.name for p in tmp_path.iterdir()] == ["k3s"]
    assert (tmp_path / "k3s").read_bytes() == FILE
    assert len(asked) == 4 and waits == [5, 15, 45]


def test_it_gives_up_in_the_end(server, tmp_path):
    answers, asked, _ = server
    answers += [503] * 9
    with pytest.raises(urllib.error.HTTPError, match="503"):
        k3s.download(tmp_path, "k3s")
    assert len(asked) == 5 and not (tmp_path / "k3s").exists()


def test_a_missing_file_is_not_asked_for_again(server, tmp_path):
    answers, asked, waits = server
    answers += [404, 200]
    with pytest.raises(urllib.error.HTTPError, match="404"):
        k3s.download(tmp_path, "k3s")
    assert len(asked) == 1 and waits == []


def test_a_file_that_is_not_the_pinned_one_is_refused(server, tmp_path, monkeypatch):
    server[0].append(200)
    monkeypatch.setattr(k3s, "DIGESTS", {"k3s": "0" * 64})
    with pytest.raises(RuntimeError, match="not the pinned file"):
        k3s.download(tmp_path, "k3s")
