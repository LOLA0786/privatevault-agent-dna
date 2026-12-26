"""Minimal server-rendered approval desk. Browser credentials never reach the API."""

import html
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, RedirectResponse

from . import audit, oidc, scim
from .store import check, event, now, revoke

CSS = """body{font:16px/1.55 system-ui;background:#f1f5f7;color:#102d3d;margin:0}
main{max-width:760px;margin:auto;padding:36px 18px}header{border-bottom:1px solid #bccdd4;padding:10px 0}
h1{font-size:30px}article,textarea{background:white;border:1px solid #ccdbe2;border-radius:10px;padding:18px;margin:20px 0}
button,a{color:#005662;font:inherit}button{border-radius:6px;border:1px solid #056879;padding:8px 15px;background:white;cursor:pointer}
button:first-of-type{background:#005662;color:white}pre,code{white-space:pre-wrap;overflow-wrap:anywhere}
article,header{overflow-wrap:anywhere}header,article div{display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
article{border-top:4px solid #008879}strong{font-size:22px}pre{font-size:14px;background:#f1f5f7;padding:14px;border-radius:6px}
code{display:block;font-size:13px;color:#34515e;margin-bottom:16px}
time{color:#805100;font-weight:600}button{margin-top:6px}button:hover{outline:2px solid #139286}hr{border:0;border-top:1px solid #bccdd4}
textarea{box-sizing:border-box;width:100%;margin:8px 0}small{letter-spacing:.08em;color:#346274}"""


def render(store, s, rows):
    def form(inner):
        return f'<form method="post" action="/people/action"><input type="hidden" name="csrf" value="{s["csrf"]}">{inner}</form>'

    role = s["role"]
    title = {
        "auditor": "Audit evidence",
        "checker": "Review approvals",
        "maker": "Request review",
        "admin": "Session administration",
    }[role]
    content = ""
    if role == "maker":
        content = form(
            '<label>Paste one signed approval block<textarea required name="block" rows="10"></textarea></label><button name="op" value="submit">Submit for review</button>'
        )
    if role == "checker":
        content = '<a href="/people/login?step=true">Authenticate again for a high-value action</a>'
        if not rows:
            content += "<article>No pending actions.</article>"
        for r in rows:
            action = json.loads(r["action"])
            details = html.escape(json.dumps(action, indent=2, sort_keys=True))
            maker = html.escape(store.users[r["maker"]]["principal"])
            capability = html.escape(action["action"])
            expiry = (
                f"{datetime.fromtimestamp(r['expires'], UTC):%Y-%m-%d %H:%M:%S UTC}"
            )
            content += f"""<article><div><strong>{capability}</strong><time>Expires {expiry}</time></div>
              Requested by {maker}<pre>{details}</pre><small>SIGNED APPROVAL DIGEST</small>
              <code>{html.escape(r["digest"])}</code>"""
            content += (
                form(
                    f'<input type="hidden" name="key" value="{html.escape(r["digest"])}"><button name="op" value="accept">Approve exact action</button> <button name="op" value="decline">Decline</button>'
                )
                + "</article>"
            )
    if role == "admin":
        content = form(
            '<label>SCIM user ID <input required name="uid"></label> <button name="op" value="revoke">Revoke sessions and reviews</button>'
        )
    if role == "auditor":
        content = form(
            '<p>Download signed identity events and the runtime decision export.</p><button name="op" value="export">Export evidence</button>'
        )
    principal = html.escape(store.users[s["uid"]]["principal"])
    logout = form('<button name="op" value="logout">Sign out</button>')
    return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{title} | PrivateVault</title><style>{CSS}</style><main><header><small>PRIVATEVAULT · APPROVAL DESK / PILOT</small>
    <div>{principal} · {role}</div></header><h1>{title}</h1>{content}<hr>{logout}</main></html>""")


def create(store, bridge, secret, scim_token, signer, audit_key):
    app = FastAPI(
        openapi_url=None, docs_url=None, redoc_url=None, redirect_slashes=False
    )
    oidc.attach(app, store, secret)
    scim.attach(app, store, scim_token)

    @app.exception_handler(sqlite3.OperationalError)
    async def unavailable(request, error):
        return Response("Identity store unavailable", status_code=503)

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
                "X-Content-Type-Options": "nosniff",
            }
        )
        return response

    @app.get("/people/")
    def home(request: Request):
        if not request.cookies.get(oidc.COOKIE):
            return RedirectResponse("/people/login", 303)
        with store.tx() as db:
            s = store.session(db, request.cookies.get(oidc.COOKIE))
            rows = (
                db.execute(
                    "SELECT * FROM reviews WHERE checker=? AND approved IS NULL AND expires>? ORDER BY expires LIMIT 50",
                    (s["uid"], now()),
                ).fetchall()
                if s["role"] == "checker"
                else []
            )
        return render(store, s, rows)

    @app.post("/people/action")
    async def action(request: Request):
        check(request.headers.get("origin") == store.config["origin"])
        check(
            request.headers.get("content-type", "").split(";")[0]
            == "application/x-www-form-urlencoded",
            415,
        )
        raw = await scim.body(request)
        try:
            fields = parse_qs(raw.decode(), max_num_fields=6, strict_parsing=True)
            check(all(len(v) == 1 for v in fields.values()), 400)
            data = {k: v[0] for k, v in fields.items()}
            op = data["op"]
            cookie = request.cookies.get(oidc.COOKIE)
            response = RedirectResponse("/people/", 303)
            s = process_form(store, bridge, data, cookie, op, response)
        except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
            check(False, 400, "Invalid form or signed block")
        if op != "export":
            return response
        return await export_evidence(store, s, cookie, signer, audit_key)

    return app


async def export_evidence(store, s, cookie, signer, audit_key):
    from agent_dna.api import server

    check(server.state["apikeys"].verify_exact_scope(audit_key, "audit"))
    file = await run_in_threadpool(
        server.audit_export_signed, server.require_audit_or_full_key(audit_key)
    )
    try:
        check(
            Path(file.path).stat().st_size < 50_000_000,
            413,
            "Use the operator export for large datasets",
        )
        with store.tx() as db:
            check(store.session(db, cookie)["role"] == "auditor")
        bundle = await run_in_threadpool(
            audit.combine, store, s, Path(file.path).read_bytes(), signer
        )
    finally:
        await file.background()
    return Response(
        bundle,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="privatevault-pilot.zip"'
        },
    )


def process_form(store, bridge, data, cookie, op, response):
    with store.tx() as db:
        s = store.session(db, cookie, data["csrf"])
        if op == "logout":
            db.execute("DELETE FROM sessions WHERE handle=?", (s["handle"],))
            event(db, "logout", uid=s["uid"])
            response.delete_cookie(oidc.COOKIE, secure=True, httponly=True)
        elif op == "submit":
            store.submit(db, s, json.loads(data["block"]), bridge)
        elif op in ("accept", "decline"):
            store.review(db, s, data["key"], op == "accept")
        elif op == "revoke":
            check(s["role"] == "admin" and data["uid"] in store.users)
            revoke(db, data["uid"], "admin")
            event(
                db,
                "admin_revoked",
                actor=store.users[s["uid"]],
                uid=data["uid"],
            )
        else:
            check(op == "export" and s["role"] == "auditor")
        return s
