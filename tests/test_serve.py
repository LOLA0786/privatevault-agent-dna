"""`pv serve` starts with one set of settings, or not at all."""

from __future__ import annotations

import argparse
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_dna.quickstart import QuickstartError, serve
from agent_dna.quickstart.secure_profile import provision
from tests.receiver._pki import Pki


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    provision(tmp_path / "server", org="acme.example", agents=["a"], grants=[])
    return tmp_path / "server"


def test_the_settings_of_the_folder_are_used(folder: Path):
    where, settings = serve.chosen_settings(folder, {"PATH": "/bin"})
    assert where == folder
    assert settings["PV_SECURE_PROFILE"] == "1"
    assert settings["PV_API_KEYS_FILE"] == str(folder / "keys.json")


def test_two_values_for_one_setting_stop_it_without_showing_them(folder: Path):
    environ = {"PV_RECEIPT_SIGNING_KEY": "f" * 64, "PV_DB_PATH": "/elsewhere"}
    with pytest.raises(QuickstartError) as refused:
        serve.chosen_settings(folder, environ)
    said = str(refused.value)
    assert "PV_DB_PATH, PV_RECEIPT_SIGNING_KEY" in said
    secret = serve.read_settings(folder)["PV_RECEIPT_SIGNING_KEY"]
    assert "f" * 64 not in said and secret not in said


def test_a_setting_left_from_before_does_not_hide_what_pv_init_wrote(
    monkeypatch, folder: Path
):
    monkeypatch.setattr(serve, "DEFAULT_FOLDER", folder)
    for left in ({}, {"PV_ENFORCE_URL": "http://old"}, {"PV_API_KEY": "old"}):
        where, settings = serve.chosen_settings(None, left)
        assert where == folder and settings["PV_SECURE_PROFILE"] == "1"


def test_the_way_without_keys_does_not_mix_with_the_strict_one(folder: Path):
    with pytest.raises(QuickstartError, match="agree on PV_ALLOW_NO_AUTH"):
        serve.chosen_settings(folder, {"PV_ALLOW_NO_AUTH": "1"})
    assert serve.chosen_settings(folder, {"PV_ALLOW_NO_AUTH": "0"})[0] == folder


def test_the_environment_alone_needs_keys(monkeypatch, folder: Path):
    keys = {"PV_API_KEYS_FILE": "keys.json"}
    monkeypatch.setattr(serve, "DEFAULT_FOLDER", folder)
    assert serve.chosen_settings(None, keys, environment_only=True) == (None, {})
    monkeypatch.setattr(serve, "DEFAULT_FOLDER", folder / "none")
    assert serve.chosen_settings(None, keys) == (None, {})
    for lacking in ({}, {"PV_API_KEY": "old"}, {"PV_API_KEYS_FILE": ""}):
        with pytest.raises(QuickstartError, match="no API keys. pv init writes them"):
            serve.chosen_settings(None, lacking)


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620])
def test_secrets_that_others_can_open_stop_it(folder: Path, mode: int):
    (folder / serve.SETTINGS_FILE).chmod(mode)
    with pytest.raises(QuickstartError, match="chmod 600"):
        serve.read_settings(folder)


@pytest.mark.parametrize(
    "line",
    ["PATH=/evil", "PV_X=$(touch pwned)", "PV_X=1 PV_Y=2", "PV_X", "PV_X='open"],
)
def test_a_line_that_is_not_a_setting_stops_it(folder: Path, line: str):
    with (folder / serve.SETTINGS_FILE).open("a") as file:
        file.write(line + "\n")
    with pytest.raises(QuickstartError, match=r"secure\.env, line \d+"):
        serve.read_settings(folder)


def _address(host: str = "127.0.0.1", port: int = 8000, **more) -> argparse.Namespace:
    usual = {"tls_cert": None, "tls_key": None, "tls_in_front": False}
    return argparse.Namespace(host=host, port=port, **(usual | more))


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "10.0.0.5", "vault.example"])
def test_an_address_that_others_reach_needs_tls(host: str, tmp_path: Path):
    with pytest.raises(QuickstartError, match="unencrypted"):
        serve.check_address(_address(host))
    serve.check_address(_address(host, tls_in_front=True))
    file = tmp_path / "file"
    file.touch()
    serve.check_address(_address(host, tls_cert=file, tls_key=file))


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_this_machine_does_not(host: str):
    serve.check_address(_address(host))


def test_half_of_tls_is_none(tmp_path: Path):
    file = tmp_path / "file"
    file.touch()
    for more in ({"tls_cert": file}, {"tls_key": file}):
        with pytest.raises(QuickstartError, match="go together"):
            serve.check_address(_address(**more))
    with pytest.raises(QuickstartError, match="not a file"):
        serve.check_address(_address(tls_cert=file, tls_key=tmp_path / "none"))


def test_it_serves_tls_and_an_open_line_does_not_hold_it_up(
    folder: Path, tmp_path: Path
):
    pki = Pki(tmp_path / "pki")
    server = pki.leaf("server", server=True)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    running = subprocess.Popen(
        [sys.executable, "-m", "agent_dna.cli", "serve", "--profile", str(folder)]
        + ["--port", str(port), "--tls-cert", str(server.cert)]
        + ["--tls-key", str(server.key)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    context = ssl.create_default_context(cafile=str(pki.ca_cert))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        for _ in range(150):
            assert running.poll() is None
            try:
                line = socket.create_connection(("127.0.0.1", port), 5)
                break
            except OSError:
                time.sleep(0.2)
        with context.wrap_socket(line, server_hostname="localhost") as tls:
            tls.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert tls.recv(1024).startswith(b"HTTP/1.1 200")
            running.terminate()
            running.wait(20)
    finally:
        running.kill()
