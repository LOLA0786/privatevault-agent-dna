"""Pass local FastAPI responses through the console under Node, in both scopes."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.decide_binding import decide_json
from tests.test_platform_ops import auth_client as auth_client

PATHS = (
    "/health",
    "/ready",
    "/v1/runtime",
    "/v1/blocked",
    "/v1/divergent",
    "/v1/verify",
    "/v1/ops/summary",
)
ADAPTER = """
import fs from 'node:fs'
import {loadOverview, chainState, pageCount} from './dashboard/src/overview.js'
const data = JSON.parse(fs.readFileSync(0, 'utf8'))
const {state, snapshot: s} = await loadOverview(async (p) => data[p])
console.log(JSON.stringify({
  state,
  chain: chainState(s.verification),
  blocked: pageCount(s.blocked, 'blocked'),
  divergent: pageCount(s.divergent, 'divergent'),
  count: s.ops?.metrics?.total_decisions,
  runtime: !!s.runtime?.composition
}))
"""


def test_api_to_console(auth_client):
    node = shutil.which("node")
    if not node:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed to check the console against the API")
        pytest.skip("Node.js is not installed")
    client, operator, auditor = auth_client
    response = client.post(
        "/v1/decide",
        headers={"X-API-Key": operator},
        json=decide_json("payments-agent", "crm.read_contact"),
    )
    assert response.status_code == 200
    for scope, token in (("operator", operator), ("audit", auditor)):
        data = {}
        for path in PATHS:
            res = client.get(path, headers={"X-API-Key": token})
            assert res.status_code in {200, 401, 403}, (scope, path, res.status_code)
            data[path] = res.json() if res.status_code == 200 else None
        result = json.loads(
            subprocess.check_output(
                [node, "--input-type=module", "-e", ADAPTER],
                cwd=Path(__file__).resolve().parents[1],
                timeout=15,
                input=json.dumps(data),
                text=True,
            )
        )
        assert result["state"] == "ready"
        assert result["chain"] == "verified"
        assert result["count"] == 1
        assert result["runtime"] == (scope == "operator")
        for key in ("blocked", "divergent"):
            assert result[key] == ("0" if data["/v1/" + key] is not None else "—")
