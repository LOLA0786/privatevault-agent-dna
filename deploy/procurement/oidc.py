"""One confidential OIDC client per deployment, pinned to operator-approved endpoints."""

import base64
import hashlib
import secrets
from urllib.parse import urlencode

import httpx2
import jwt
from fastapi import Request
from fastapi.responses import RedirectResponse

from .store import SESSION, SKEW, check, digest, event, now

FLOW = "__Host-pvlogin"
COOKIE = "__Host-pvsession"


def remote(url, form=None):
    with httpx2.Client(timeout=8, follow_redirects=False, trust_env=False) as client:
        if form is None:
            res = client.get(url)
        elif "_basic" in form:
            res = client.post(url, auth=form.pop("_basic"), data=form)
        else:
            res = client.post(url, data=form)
        res.raise_for_status()
        return res.json()


def claims(cfg, client_secret, code, flow):
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": cfg["client_id"],
        "client_secret": client_secret,
        "redirect_uri": cfg["origin"] + "/people/callback",
        "code_verifier": flow["verifier"],
    }
    if cfg.get("client_auth") == "client_secret_basic":
        form["_basic"] = (form.pop("client_id"), form.pop("client_secret"))
    token = remote(cfg["token"], form)["id_token"]
    head = jwt.get_unverified_header(token)
    keys = [
        k
        for k in remote(cfg["jwks"])["keys"]
        if k.get("kid") == head["kid"]
        and k.get("kty") == "RSA"
        and k.get("use", "sig") == "sig"
        and k.get("alg", "RS256") == "RS256"
    ]
    check(len(keys) == 1 and head["kid"] and not head.get("crit"))
    result = jwt.decode(
        token,
        jwt.PyJWK.from_dict(keys[0], algorithm="RS256").key,
        algorithms=["RS256"],
        audience=cfg["client_id"],
        issuer=cfg["issuer"],
        leeway=SKEW,
        options={
            "require": ["sub", "iss", "aud", "exp", "iat", "nonce", "auth_time"],
            "strict_aud": True,
        },
    )
    check(
        result["nonce"] == flow["nonce"]
        and result.get("azp", cfg["client_id"]) == cfg["client_id"]
    )
    auth = result["auth_time"]
    check(
        type(auth) is int and -SKEW <= now() - auth < SESSION and auth <= result["iat"]
    )
    if cfg.get("hosted_domain"):
        check(result.get("hd") == cfg["hosted_domain"])
    if flow["prior"]:
        check(auth >= flow["expires"] - 300 - SKEW)
    return result


def attach(app, store, secret):
    cfg = store.config
    if cfg.get("client_auth", "client_secret_post") not in (
        "client_secret_post",
        "client_secret_basic",
    ):
        raise ValueError("Unsupported client authentication")
    if not secret:
        raise ValueError("OIDC client secret required")

    @app.get("/people/login")
    def login(request: Request, step: bool = False):
        nonce, state, browser, verifier = [secrets.token_urlsafe(32) for _ in range(4)]
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        with store.tx() as db:
            prior = (
                store.session(db, request.cookies.get(COOKIE))["uid"] if step else None
            )
            db.execute("DELETE FROM flows WHERE expires<=?", (now(),))
            db.execute("DELETE FROM sessions WHERE created<=?", (now() - SESSION,))
            db.execute(
                "INSERT INTO flows VALUES(?,?,?,?,?)",
                (digest(browser + "." + state), nonce, verifier, now() + 300, prior),
            )
        params = dict(
            client_id=cfg["client_id"],
            response_type="code",
            scope="openid",
            nonce=nonce,
            state=state,
            code_challenge=challenge,
            code_challenge_method="S256",
            redirect_uri=cfg["origin"] + "/people/callback",
            max_age=SESSION,
        )
        if step:
            params.update(max_age=0, prompt="login")
        response = RedirectResponse(cfg["authorize"] + "?" + urlencode(params), 303)
        response.set_cookie(
            FLOW, browser, secure=True, httponly=True, samesite="lax", max_age=300
        )
        return response

    @app.get("/people/callback")
    def callback(request: Request):
        params = request.query_params
        check(
            all(len(params.getlist(k)) == 1 and params[k] for k in ("state", "code")),
            400,
        )
        check(
            "error" not in params and params.get("iss", cfg["issuer"]) == cfg["issuer"]
        )
        handle = digest(request.cookies.get(FLOW, "") + "." + params["state"])
        with store.tx() as db:
            flow = db.execute(
                "SELECT * FROM flows WHERE handle=? AND expires>?", (handle, now())
            ).fetchone()
            check(flow, 400, "Sign in again")
            db.execute("DELETE FROM flows WHERE handle=?", (handle,))
        try:
            result = claims(cfg, secret, params["code"], flow)
            uid = cfg["bindings"][result["sub"]]["uid"]
            session = secrets.token_urlsafe(32)
            with store.tx() as db:
                role = store.role(db, uid)
                old = digest(request.cookies.get(COOKIE, ""))
                if flow["prior"]:
                    check(
                        flow["prior"]
                        == uid
                        == store.session(db, request.cookies.get(COOKIE))["uid"]
                    )
                db.execute("DELETE FROM sessions WHERE handle=?", (old,))
                db.execute(
                    "INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                    (
                        digest(session),
                        uid,
                        result["auth_time"],
                        now(),
                        now(),
                        secrets.token_urlsafe(32),
                    ),
                )
                event(
                    db,
                    "login",
                    actor=store.users[uid],
                    role=role,
                    auth_time=result["auth_time"],
                    step=bool(flow["prior"]),
                )
        except Exception:
            with store.tx() as db:
                event(db, "login_refused")
            check(False, 401, "Identity or membership could not be confirmed")
        response = RedirectResponse("/people/", 303)
        response.delete_cookie(FLOW, secure=True, httponly=True)
        response.set_cookie(
            COOKIE, session, secure=True, httponly=True, samesite="lax", max_age=SESSION
        )
        return response
