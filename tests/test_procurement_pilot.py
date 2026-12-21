"""Real secure runtime, SQLite, local RSA IdP responses and synthetic signed approvals."""

import base64
import hashlib
import io
import json
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

from agent_dna.approval_v01 import approval_artifact_digest
from deploy.procurement import oidc, runtime, scim
from deploy.procurement.audit import verify
from deploy.procurement.store import Directory, now
from deploy.procurement.trial import material
from tests.approval_world import ApproverWorld
from tests.decide_binding import decide_json

ORIGIN = "https://desk.example"
ISSUER = "https://issuer.example"
ORG = "trial.example"
SUBS = {
    "maker": "maker",
    "a": "checker",
    "b": "checker",
    "other": "checker",
    "audit": "auditor",
    "admin": "admin",
}
CAP = "crm.read"


class Pilot:
    def __init__(self, path, patch):
        self.patch = patch
        self.idp = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.export = SigningKey.generate()
        self.token = secrets.token_urlsafe(32)
        self.keys = material(path / "runtime")
        patch.setenv("PV_ALLOW_NO_AUTH", "0")
        patch.delenv("PV_DATABASE_URL", raising=False)
        for k, v in self.keys.items():
            patch.setenv(k, v)
        self.checkers = {"a": ApproverWorld(ORG, "a", "key-a")}
        for sub in ("b", "other"):
            self.checkers[sub] = self.checkers["a"].add_approver(sub, "key-" + sub)
        directory = Directory(path / "identity.db", self.config())
        self.uids = {}
        self.groups = {}
        with directory.tx() as db:
            for sub in SUBS:
                result = scim.mutate(
                    db, "Users", None, "POST", dict(userName=sub, active=True)
                )
                self.uids[sub] = json.loads(result.body)["id"]
            for role in set(SUBS.values()):
                members = [
                    {"value": uid}
                    for sub, uid in self.uids.items()
                    if SUBS[sub] == role
                ]
                result = scim.mutate(
                    db, "Groups", None, "POST", dict(displayName=role, members=members)
                )
                self.groups[json.loads(result.body)["id"]] = role
        cfg = self.config()
        cfg["bindings"] = {
            sub: dict(uid=uid, person="a" if sub == "other" else sub, principal=sub)
            for sub, uid in self.uids.items()
        }
        cfg["groups"] = self.groups
        policy = {
            "spec": "pv-approval-policy/0.1",
            "approvers": {sub: {"roles": ["reader"]} for sub in self.checkers},
            "rules": [{"capability": CAP, "min_approvals": 2, "roles": ["reader"]}],
        }
        self.setup(path, cfg, policy)
        patch.setattr(oidc, "remote", self.remote)
        self.action = decide_json(
            "operator",
            CAP,
            org=ORG,
            arguments={"amount": 5000, "currency": "INR"},
            request_id="synthetic-01",
            execution_id="unit-1",
        )

    def setup(self, path, cfg, policy):
        self.db = path / "identity.db"
        self.patch.setenv("PV_PEOPLE_DB", str(self.db))
        files = {
            "PV_PEOPLE_CONFIG": cfg,
            "PV_OPERATIONS_FILE": {
                "spec": "pv-operations/0.1",
                "operations": [
                    {
                        "operation_id": "read",
                        "capability": CAP,
                        "transport": "https",
                        "destination": "example.test",
                        "operation": "GET /v1/resource",
                        "parameters_schema": {
                            "type": "object",
                            "required": ["amount", "currency"],
                        },
                    }
                ],
            },
            "PV_SCIM_TOKEN_FILE": self.token,
            "PV_PEOPLE_AUDIT_FILE": self.keys["PV_AUDITOR_KEY"],
            "PV_OIDC_SECRET_FILE": secrets.token_urlsafe(32),
            "PV_PEOPLE_SEED_FILE": bytes(self.export).hex(),
            "PV_APPROVER_TRUST_BUNDLE": self.checkers["a"].bundle,
            "PV_APPROVAL_POLICY_FILE": policy,
            "PV_POLICY_FILE": {
                "version": "1.0",
                "policies": [
                    {
                        "id": "review",
                        "capability": CAP,
                        "outcome": "require_approval",
                        "reason": "review pilot",
                    }
                ],
            },
        }
        for label, data in files.items():
            f = path / (label + ".json")
            f.write_text(data if isinstance(data, str) else json.dumps(data))
            f.chmod(0o600)
            self.patch.setenv(label, str(f))

    def config(self):
        return dict(
            origin=ORIGIN,
            issuer=ISSUER,
            authorize=ISSUER + "/auth",
            token=ISSUER + "/token",
            jwks=ISSUER + "/keys",
            organisation=ORG,
            client_id="pilot",
            groups={},
            bindings={},
            thresholds={"crm.read/INR": 5000},
        )

    def remote(self, url, form=None):
        if url == ISSUER + "/keys":
            key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.idp.public_key()))
            return {"keys": [dict(key, kid="test")]}
        assert url == ISSUER + "/token" and form["code"] == "example"
        challenge = hashlib.sha256(form["code_verifier"].encode()).digest()
        assert (
            base64.urlsafe_b64encode(challenge).decode().rstrip("=")
            == self.params["code_challenge"][0]
        )
        return {
            "id_token": jwt.encode(
                self.claims, self.idp, algorithm="RS256", headers={"kid": "test"}
            )
        }

    def login(self, sub, step=False, want=303, **extra):
        if not step:
            self.c.cookies.clear()
        response = self.c.get("/people/login", params={"step": step})
        self.params = parse_qs(urlsplit(response.headers["location"]).query)
        assert self.params["code_challenge_method"] == ["S256"]
        if step:
            assert self.params["max_age"] == ["0"]
        self.claims = dict(
            sub=sub,
            iss=ISSUER,
            nonce=self.params["nonce"][0],
            aud="pilot",
            auth_time=now(),
            iat=now(),
            exp=now() + 180,
        )
        self.claims.update(extra)
        self.cb = dict(state=self.params["state"][0], code="example")
        result = self.c.get("/people/callback", params=self.cb)
        assert result.status_code == want, result.text
        if want == 303:
            home = self.c.get("/people/")
            assert home.status_code == 200
            self.csrf = re.search('name="csrf" value="([^"]+)"', home.text)[1]
            return home.text

    def post(self, op, want=303, **data):
        form = {"op": op, "csrf": self.csrf, **data}
        result = self.c.post("/people/action", headers={"Origin": ORIGIN}, data=form)
        assert result.status_code == want, result.content[:250]
        return result

    def provision(self, verb, path, data=None, status=200):
        res = self.c.request(
            verb,
            "/scim/v2/" + path,
            headers={"Authorization": "Bearer " + self.token},
            json=data,
        )
        assert res.status_code == status, res.text
        return res.json() if status != 204 else None

    def issue(self, sub):
        block = self.checkers[sub].approve(
            self.action["execution_action"], request_id="synthetic-01"
        )
        self.login("maker")
        self.post("submit", block=json.dumps(block))
        return block

    def approve(self, sub):
        block = self.issue(sub)
        page = self.login(sub)
        key = approval_artifact_digest(block["artifact"])
        assert key in page and "5000" in page
        self.post("accept", key=key)
        return block

    def decide(self, *blocks):
        doc = dict(self.action)
        if blocks:
            doc["approval"] = {"approvals": list(blocks)}
        return self.c.post(
            "/v1/decide", headers={"X-API-Key": self.keys["PV_OPERATOR_KEY"]}, json=doc
        )


@pytest.fixture
def desk(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    p = Pilot(tmp_path, monkeypatch)
    with TestClient(runtime.app, base_url=ORIGIN, follow_redirects=False) as client:
        p.c = client
        yield p


def test_portal_to_decision_and_signed_audit(desk):
    p = desk
    assert p.c.get("/ready").status_code == 200
    plain = p.decide()
    assert plain.status_code == 202, plain.text
    a, b = p.approve("a"), p.approve("b")
    result = p.decide(a, b)
    assert result.status_code == 200, result.text
    assert result.json()["record"]["triggered_by"] == "approval"
    assert p.decide(a, b).status_code == 202
    p.login("audit")
    p.post("accept", 403, key=approval_artifact_digest(a["artifact"]))
    bundle = p.post("export", 200).content
    assert (
        verify(
            io.BytesIO(bundle),
            bytes(p.export.verify_key).hex(),
            p.keys["PV_TRUSTED_PUBLIC_KEYS"],
        )
        > 5
    )
    with pytest.raises(BadSignatureError):
        verify(
            io.BytesIO(bundle),
            bytes(SigningKey.generate().verify_key).hex(),
            p.keys["PV_TRUSTED_PUBLIC_KEYS"],
        )


def test_one_person_cannot_fill_two_seats(desk):
    a, o = desk.approve("a"), desk.approve("other")
    refused = desk.decide(a, o)
    assert refused.status_code == 202 and "Human approval" in refused.text
    assert desk.decide(a, desk.approve("b")).status_code == 200


def test_deactivation_blocks_already_pending_and_revokes_session(desk):
    p = desk
    a, b = p.approve("a"), p.approve("b")
    path = "Users/" + p.uids["b"]
    p.provision(
        "PATCH", path, {"Operations": [{"op": "Replace", "value": {"active": False}}]}
    )
    assert p.c.get("/people/").status_code == 401
    p.post("accept", 401, key=approval_artifact_digest(b["artifact"]))
    assert p.decide(a, b).status_code == 202
    p.login("b", want=401)
    p.provision("PUT", path, {"userName": "b", "active": True})
    assert p.decide(a, b).status_code == 202


def test_group_push_and_directory(desk):
    p = desk
    assert p.c.get("/scim/v2/Users").status_code == 401
    assert p.provision("GET", 'Users?filter=userName eq "a"')["totalResults"] == 1
    p.login("a")
    gid = next(k for k, v in p.groups.items() if v == "checker")
    uid = p.uids["a"]
    p.provision(
        "PATCH",
        "Groups/" + gid,
        {"Operations": [{"op": "remove", "path": f'members[value eq "{uid}"]'}]},
    )
    assert p.c.get("/people/").status_code == 401
    p.login("a", want=401)
    p.provision(
        "PATCH",
        "Groups/" + gid,
        {"Operations": [{"op": "add", "path": "members", "value": [{"value": uid}]}]},
    )
    p.login("a")
    user = p.provision("POST", "Users", {"userName": "sam", "active": True}, 201)
    p.provision("DELETE", "Users/" + user["id"], status=204)
    p.provision("GET", "Users/" + user["id"], status=404)


def test_okta_group_rename_keeps_roles(desk):
    p = desk
    gid = next(k for k, v in p.groups.items() if v == "checker")
    p.login("a")
    rename = {"op": "replace", "value": {"id": gid, "displayName": "Checkers"}}
    renamed = p.provision("PATCH", "Groups/" + gid, {"Operations": [rename]})
    assert renamed["displayName"] == "Checkers"
    assert p.c.get("/people/").status_code == 200
    rename["value"]["id"] = "another-group"
    p.provision("PATCH", "Groups/" + gid, {"Operations": [rename]}, 400)


def test_state_role_csrf_and_reauthentication(desk):
    p = desk
    a = p.issue("a")
    key = approval_artifact_digest(a["artifact"])
    p.login("a", auth_time=now() - 130)
    p.post("accept", 403, key=key)
    p.post("export", 403)
    p.login("a", step=True)
    p.post("accept", 403, csrf="invalid", key=key)
    p.post("accept", key=key)
    assert p.c.get("/people/callback", params=p.cb).status_code == 400
    p.post("logout")
    assert p.c.get("/people/").status_code == 303


@pytest.mark.parametrize(
    "extra",
    [
        {"nonce": "different"},
        {"iss": "https://other.example"},
        {"aud": "another"},
        {"auth_time": None},
        {"azp": "other"},
    ],
)
def test_bad_claims_are_refused(desk, extra):
    desk.login("a", want=401, **extra)


def test_sign_in_tolerates_small_clock_skew_only(desk):
    p = desk
    a = p.issue("a")
    p.login("a", auth_time=now() + 5, iat=now() + 5)
    p.post("accept", key=approval_artifact_digest(a["artifact"]))
    p.login("a", want=401, auth_time=now() + 300, iat=now() + 300)


def test_decline_and_admin_revoke(desk):
    p = desk
    a = p.issue("a")
    p.login("a")
    key = approval_artifact_digest(a["artifact"])
    p.post("decline", key=key)
    p.post("accept", 403, key=key)
    b = p.approve("b")
    assert p.decide(a, b).status_code == 202
    p.login("admin")
    p.post("revoke", uid=p.uids["b"])
    p.post("accept", 403, key=key)
    p.post("export", 403)
    assert p.decide(p.approve("a"), b).status_code == 202


def test_group_conflict_and_unmapped_identity(desk):
    p = desk
    p.login("unmapped", want=401)
    gid = next(k for k, v in p.groups.items() if v == "auditor")
    p.provision(
        "PATCH",
        "Groups/" + gid,
        {
            "Operations": [
                {"op": "add", "path": "members", "value": [{"value": p.uids["a"]}]}
            ]
        },
    )
    p.login("a", want=401)
    p.provision(
        "PATCH",
        "Users/" + p.uids["b"],
        {"Operations": [{"op": "replace", "path": "active", "value": "false"}]},
        400,
    )


def test_session_timeout_and_change_after_review(desk, monkeypatch):
    from deploy.procurement import store

    p = desk
    a, b = p.approve("a"), p.approve("b")
    p.action["arguments"]["amount"] = 5001
    p.action["execution_action"]["parameters"]["amount"] = 5001
    assert p.decide(a, b).status_code != 200
    monkeypatch.setattr(store, "now", lambda: now() + 601)
    assert p.c.get("/people/").status_code == 401


def test_unmatched_callback_and_unsigned_request_rejected(desk):
    p = desk
    p.login("maker")
    p.post("submit", 400, block="{}")
    params = p.cb | {"state": "unrelated"}
    assert p.c.get("/people/callback", params=params).status_code == 400
    assert (
        p.c.post("/people/action", data={"op": "logout", "csrf": p.csrf}).status_code
        == 403
    )


def test_observer_records_staging_controls(desk):
    from deploy.procurement.observe import observe

    assert observe(desk.c, 1, "operator", None)
    # The synthetic capability in this fixture is held by policy.
    assert not observe(desk.c, 1, "operator", desk.keys["PV_OPERATOR_KEY"])


def test_identity_recovery_invalidates_all_live_authority(desk, tmp_path):
    import sqlite3

    from agent_dna.authority_v01 import encode_public_key
    from agent_dna.backup import backup_sqlite, restore
    from deploy.procurement.recover import quarantine

    desk.approve("a")
    seed = SigningKey.generate()
    key = tmp_path / "backup.key"
    key.write_bytes(bytes(seed))
    key.chmod(0o600)
    snapshot = tmp_path / "snapshot"
    backup_sqlite(desk.db, snapshot, signing_key=str(key))
    target = tmp_path / "restored.db"
    result = restore(snapshot, sqlite_path=target, public_key=encode_public_key(seed))
    assert result["verified"] and result["origin_verified"]
    quarantine(target)
    with sqlite3.connect(target) as db:
        assert not db.execute(
            "SELECT 1 FROM directory WHERE kind='Users' AND active=1"
        ).fetchone()
        for table in ("members", "sessions", "flows", "reviews"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] > 0
    assert desk.c.get("/people/").status_code == 200


def test_secure_gate_holds_on_identity_store_outage(desk, tmp_path, monkeypatch):
    p = desk
    a, b = p.approve("a"), p.approve("b")
    engine = runtime.server.state["engine"]
    core = getattr(engine, "engine", engine)
    monkeypatch.setattr(
        core.approvals.store, "path", tmp_path / "missing" / "people.db"
    )
    result = p.decide(a, b)
    assert (
        result.status_code == 202 and "Unable to confirm human approval" in result.text
    )


def test_signed_identity_export_includes_approval_and_revocation(desk):
    from zipfile import ZipFile

    p = desk
    block = p.approve("a")
    p.provision(
        "PATCH",
        "Users/" + p.uids["a"],
        {"Operations": [{"op": "replace", "path": "active", "value": False}]},
    )
    p.login("audit")
    result = p.post("export", 200)
    with ZipFile(io.BytesIO(result.content)) as z:
        events = [json.loads(line) for line in z.read("identity.jsonl").splitlines()]
    entry = next(item for item in events if item["event"] == "approved")
    assert entry["actor"]["sub"] == "a" and entry["actor"]["iss"] == ISSUER
    assert entry["auth_time"] and entry["artifact"] == approval_artifact_digest(
        block["artifact"]
    )
    assert any(e["event"] == "revoked" and e["uid"] == p.uids["a"] for e in events)


def test_confidential_oidc_client_authentication(monkeypatch):
    import httpx2

    transport_client = httpx2.Client

    def receive(req):
        assert req.url.host == "issuer.example"
        assert req.headers["Authorization"].startswith("Basic ")
        assert "client_secret" not in req.content.decode()
        return httpx2.Response(200, json={"received": True})

    def transport(**kwargs):
        return transport_client(transport=httpx2.MockTransport(receive), **kwargs)

    monkeypatch.setattr(oidc.httpx2, "Client", transport)
    assert oidc.remote(
        ISSUER + "/token", {"_basic": ("id", "example"), "code": "local"}
    )["received"]
