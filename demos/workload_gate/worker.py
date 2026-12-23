"""Private worker, executed as an isolated Python subprocess, stdin and stdout only.

No environment, mounts, signing authority, WASI, or host functions are passed to Wasm.
An OS timer kills the process even if the supervisor is blocked or gone.
"""

from __future__ import annotations

import base64
import ctypes
import errno
import importlib
import json
import signal
import socket
import sys
import time
from collections.abc import Callable
from typing import Any

import wasmtime as wasm


def restrict_sockets() -> None:
    """Extra Linux guard on a fresh, single-threaded worker with private pipes."""
    lib = ctypes.CDLL("libseccomp.so.2")
    ptr = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ptr
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ptr, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ptr]
    lib.seccomp_release.argtypes = [ptr]
    lib.seccomp_release.restype = None
    allow = 0x7FFF0000
    deny = 0x00050000 | errno.EACCES
    ctx = lib.seccomp_init(allow)
    if not ctx:
        raise RuntimeError("seccomp init")
    try:
        for name in (b"socket", b"socketpair", b"connect", b"io_uring_setup"):
            number = lib.seccomp_syscall_resolve_name(name)
            if number == -1 or lib.seccomp_rule_add(ctx, deny, number, 0):
                raise RuntimeError("seccomp rule")
        if lib.seccomp_load(ctx):
            raise RuntimeError("seccomp load")
    finally:
        lib.seccomp_release(ctx)
    # Make no connection. A worker that can even open this socket cannot start.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM):
            raise RuntimeError("socket filter inactive")
    except PermissionError:
        pass


def remaining(s: dict[str, Any]) -> float:
    return min(
        s["expires"] / 1000 - time.time(), (s["mono"] - time.monotonic_ns()) / 1e9
    )


def arm(s: dict[str, Any]) -> None:
    left = remaining(s)
    if not 0 < left <= 300:
        raise TimeoutError
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, left)


def score_backend(device: str) -> Callable[[int, int], int]:
    if device == "cpu":
        return lambda v, w: v * w
    if device != "cuda":
        raise ValueError("device")
    # Operator-installed, optional. A CUDA request must never fall back to CPU.
    torch = importlib.import_module("torch")
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA not available")
    torch.cuda.init()

    def on_gpu(v: int, w: int) -> int:
        x = torch.tensor([v], dtype=torch.int64, device="cuda:0")
        return int((x * w).item())

    return on_gpu


def load(raw: bytes) -> tuple[wasm.Store, wasm.Func]:
    if not raw.startswith(b"\0asm\x01\0\0\0") or len(raw) > 262144:
        raise ValueError("binary module required")
    config = wasm.Config()
    config.consume_fuel = True
    config.wasm_threads = False
    config.wasm_memory64 = False
    config.wasm_multi_memory = False
    config.parallel_compilation = False
    engine = wasm.Engine(config)
    mod = wasm.Module(engine, raw)
    if mod.imports:
        raise PermissionError("no imports")
    store = wasm.Store(engine)
    store.set_limits(
        memory_size=8 * 1024 * 1024,
        table_elements=1024,
        instances=1,
        memories=1,
        tables=1,
    )
    store.set_fuel(1_000_000)
    obj = wasm.Instance(store, mod, []).exports(store)["run"]
    if (
        not isinstance(obj, wasm.Func)
        or obj.type(store).params != [wasm.ValType.i32()]
        or obj.type(store).results != [wasm.ValType.i32()]
    ):
        raise ValueError("expected run(i32) -> i32")
    return store, obj


def worker() -> None:
    settings = json.loads(sys.stdin.buffer.readline(400000))
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    arm(settings)
    if sys.platform == "linux":
        restrict_sockets()
    raw = base64.b64decode(settings["module"], validate=True)
    store, fn = load(raw)
    score = score_backend(settings["device"])
    print("ready", flush=True)
    for line in sys.stdin.buffer:
        req = json.loads(line)
        # A short invocation can tighten the worker's original deadline.
        until = {k: min(settings[k], req[k]) for k in ("expires", "mono")}
        arm(until)
        store.set_fuel(10_000_000_000)
        result = int(fn(store, req["value"]))
        # Trusted fixed one-feature inference. The guest never sees the coefficient.
        if req["weight"] is not None:
            result = score(result, req["weight"])
        if remaining(until) <= 0:
            raise TimeoutError
        arm(settings)
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    try:
        worker()
    except Exception:
        print("refused", flush=True)
        sys.exit(1)
