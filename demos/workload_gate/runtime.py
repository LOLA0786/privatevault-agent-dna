"""A trusted, private pipe per process. There is no guest-visible control port."""

from __future__ import annotations

import base64
import json
import select
import subprocess
import sys
import time
from pathlib import Path
from threading import Lock

import wasmtime

from .protocol import DeniedError, now_ms, require


def preflight(raw: bytes) -> None:
    """Only pre-pinned modules reach the compiler. Never load native serialized code."""
    require(
        0 < len(raw) <= 262144 and raw.startswith(b"\0asm\x01\0\0\0"), "invalid_module"
    )
    config = wasmtime.Config()
    config.wasm_threads = False
    config.wasm_multi_memory = False
    config.wasm_memory64 = False
    config.parallel_compilation = False
    try:
        mod = wasmtime.Module(wasmtime.Engine(config), raw)
    except wasmtime.WasmtimeError as e:
        raise DeniedError("invalid_module") from e
    require(not mod.imports, "imports_forbidden")
    fn = next((v.type for v in mod.exports if v.name == "run"), None)
    expected = [wasmtime.ValType.i32()]
    require(
        isinstance(fn, wasmtime.FuncType)
        and fn.params == expected
        and fn.results == expected,
        "invalid_abi",
    )


class Process:
    def __init__(self, expires: int, mono: int):
        self.expires = expires
        self.mono = mono
        self.busy = Lock()
        self.proc: subprocess.Popen[bytes] | None = None

    def left(self) -> float:
        return min(
            (self.expires - now_ms()) / 1000, (self.mono - time.monotonic_ns()) / 1e9
        )

    def start(self, raw: bytes, device: str) -> None:
        require(self.left() > 0, "expired")
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-I",
                str(Path(__file__).with_name("worker.py").resolve()),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
            env={"LANG": "C"},
            cwd="/",
        )
        self._send(
            {
                "expires": self.expires,
                "mono": self.mono,
                "module": base64.b64encode(raw).decode(),
                "device": device,
            }
        )

    def _send(self, msg: dict[str, object]) -> None:
        p = self.proc
        if p is None or p.stdin is None or p.poll() is not None:
            raise DeniedError("worker_unavailable")
        p.stdin.write(json.dumps(msg).encode() + b"\n")
        p.stdin.flush()

    def receive(self) -> bytes:
        p = self.proc
        if p is None or p.stdout is None:
            raise DeniedError("no_worker")
        readable, _, _ = select.select([p.stdout], [], [], max(0, self.left()))
        if not readable or self.left() <= 0:
            raise DeniedError("lease_elapsed")
        line = p.stdout.readline(100)
        require(line and line != b"refused\n", "runtime_refused")
        return line

    def invoke(self, x: int, expires: int, mono: int, weight: int | None = None) -> int:
        require(now_ms() < expires and time.monotonic_ns() < mono, "action_expired")
        self._send({"value": x, "weight": weight, "expires": expires, "mono": mono})
        return int(self.receive())

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None and self.left() > 0

    def kill(self) -> None:
        p = self.proc
        if p is None:
            return
        if p.poll() is None:
            p.kill()
        p.wait(timeout=2)
        # Close the streams after termination so a blocked reader wakes up.
        for stream in (p.stdin, p.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
