"""An address that answers. A governed Pod that reaches it has an open network.

python -m agent_dna.workload.canary 8080
"""

from __future__ import annotations

import signal
import socketserver
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager


class _Close(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        pass


class _Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextmanager
def canary_listener(host: str, port: int) -> Iterator[None]:
    """Accepts and closes. Pods must be able to reach it when nothing stops them,
    and never can when something does."""
    with _Listener((host, port), _Close) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()


def main() -> None:
    # Blocked before there are threads, so that this one is sure to get it.
    stop = {signal.SIGTERM, signal.SIGINT}
    signal.pthread_sigmask(signal.SIG_BLOCK, stop)
    with canary_listener("0.0.0.0", int(sys.argv[1])):  # noqa: S104 - to be found
        signal.sigwait(stop)


if __name__ == "__main__":
    main()
