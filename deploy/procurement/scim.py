"""SCIM 2.0 subset for the pilot. Membership is managed through Groups only."""

import json
import re
import secrets
import sqlite3
import uuid

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse

from .store import check, encode, event, revoke

CORE = "urn:ietf:params:scim:schemas:core:2.0:"
API = "urn:ietf:params:scim:api:messages:2.0:"
MEDIA = "application/scim+json"
ATTR = {"Users": "userName", "Groups": "displayName"}


async def body(request):
    raw = bytearray()
    async for chunk in request.stream():
        check(len(raw) + len(chunk) <= 262144, 413, "Request too large")
        raw.extend(chunk)
    return raw


def ids(db, gid):
    return {r[0] for r in db.execute("SELECT uid FROM members WHERE gid=?", (gid,))}


def read(db, kind, key):
    row = db.execute(
        "SELECT data FROM directory WHERE id=? AND kind=?", (key, kind)
    ).fetchone()
    check(row, 404, "No such resource")
    data = json.loads(row[0])
    if kind == "Groups":
        data["members"] = [{"value": u} for u in sorted(ids(db, key))]
    return data


def cleaned(data):
    check(isinstance(data, dict), 400)
    return {
        k: v
        for k, v in data.items()
        if k
        in (
            "externalId",
            "userName",
            "displayName",
            "name",
            "emails",
            "active",
            "members",
        )
    }


def patch(data, ops, kind):
    check(isinstance(ops, list) and ops, 400)
    for op in ops:
        verb = op["op"].lower()
        path = op.get("path", "")
        value = op.get("value")
        check(verb in ("add", "replace", "remove"), 400)
        if not path and isinstance(value, dict) and verb == "replace":
            value = dict(value)
            # Okta repeats the resource's own id when it renames a group.
            if "id" in value:
                check(value.pop("id") == data.get("id"), 400)
            check(set(cleaned(value)) == set(value), 400)
            data.update(value)
        elif kind == "Groups" and path.startswith("members"):
            match = re.fullmatch(r'members\[value eq "([^"]+)"\]', path)
            check(path == "members" or (match and verb == "remove"), 400)
            current = {x["value"] for x in data["members"]}
            if match:
                current.discard(match.group(1))
            elif verb == "remove" and value is None:
                current.clear()
            else:
                check(isinstance(value, list), 400)
                change = {x["value"] for x in value}
                if verb == "add":
                    current.update(change)
                elif verb == "remove":
                    current -= change
                else:
                    current = change
            data["members"] = [{"value": v} for v in sorted(current)]
        else:
            check(
                path
                in ("displayName", "userName", "active", "name", "emails", "externalId")
                and verb != "remove",
                400,
            )
            data[path] = value
    return data


def mutate(db, kind, key, method, incoming):
    previous = read(db, kind, key) if key else None
    key = key or str(uuid.uuid4())
    before = ids(db, key) if kind == "Groups" else {key}
    if method == "DELETE":
        db.execute("DELETE FROM directory WHERE id=?", (key,))
        for uid in before:
            revoke(db, uid, "deleted")
        event(db, "deleted", kind=kind, id=key)
        return Response(status_code=204)
    data = (
        patch(dict(previous or {}), incoming["Operations"], kind)
        if method == "PATCH"
        else cleaned(incoming)
    )
    name = data[ATTR[kind]]
    check(isinstance(name, str) and 0 < len(name) <= 256 and name.strip() == name, 400)
    check("\0" not in name, 400)
    data.update(id=key, schemas=[CORE + kind[:-1]], meta={"resourceType": kind[:-1]})
    if kind == "Users":
        data.setdefault("active", previous["active"] if previous else False)
        check(type(data["active"]) is bool and "members" not in data, 400)
    else:
        check("active" not in data and "userName" not in data, 400)
    members = data.pop("members", [])
    db.execute(
        """INSERT INTO directory VALUES(?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET name=excluded.name,active=excluded.active,data=excluded.data""",
        (key, kind, name, int(data.get("active", True)), encode(data)),
    )
    if kind == "Groups":
        check(isinstance(members, list), 400)
        after = {x["value"] for x in members}
        for uid in after:
            read(db, "Users", uid)
        db.execute("DELETE FROM members WHERE gid=?", (key,))
        db.executemany("INSERT INTO members VALUES(?,?)", [(key, uid) for uid in after])
        for uid in sorted(before ^ after):
            revoke(db, uid, "membership changed")
            event(db, "membership", uid=uid, group=key, added=uid in after)
    elif previous and (not data["active"] or data != previous):
        revoke(db, key, "user updated")
    event(
        db,
        "provisioned" if not previous else "updated",
        kind=kind,
        id=key,
        active=data.get("active"),
    )
    return JSONResponse(
        read(db, kind, key), status_code=200 if previous else 201, media_type=MEDIA
    )


def listing(db, kind, query):
    start = max(1, int(query.get("startIndex", "1")))
    count = min(100, max(0, int(query.get("count", "100"))))
    where = "kind=?"
    args = [kind]
    if "filter" in query:
        match = re.fullmatch(r'(\w+) eq "([^"]+)"', query["filter"], re.I)
        if not match or match[1].lower() != ATTR[kind].lower():
            raise HTTPException(400, "Unsupported filter")
        where += " AND lower(name)=lower(?)"
        args.append(match[2])
    total = db.execute(
        "SELECT count(*) FROM directory WHERE " + where, args
    ).fetchone()[0]
    rows = db.execute(
        "SELECT id FROM directory WHERE " + where + " ORDER BY id LIMIT ? OFFSET ?",
        [*args, count, start - 1],
    )
    resources = [read(db, kind, r[0]) for r in rows]
    return JSONResponse(
        dict(
            schemas=[API + "ListResponse"],
            totalResults=total,
            startIndex=start,
            itemsPerPage=len(resources),
            Resources=resources,
        ),
        media_type=MEDIA,
    )


def attach(app, store, token):
    if len(token) < 32 or not token.isascii():
        raise ValueError("Use a dedicated random SCIM credential")

    @app.api_route("/scim/v2/{kind}", methods=["GET", "POST"])
    @app.api_route("/scim/v2/{kind}/{key}", methods=["GET", "PUT", "PATCH", "DELETE"])
    async def scim(request: Request, kind: str, key: str | None = None):
        try:
            check(
                secrets.compare_digest(
                    request.headers.get("authorization", "").encode(),
                    ("Bearer " + token).encode(),
                ),
                401,
            )
            check(kind in ATTR, 404)
            # Ignore query strings for resource routing, including any supplied id.
            key = request.path_params.get("key")
            raw = await body(request)
            with store.tx() as db:
                if request.method == "GET":
                    if key:
                        return JSONResponse(read(db, kind, key), media_type=MEDIA)
                    return listing(db, kind, request.query_params)
                return mutate(db, kind, key, request.method, json.loads(raw or b"{}"))
        except HTTPException as error:
            status = error.status_code
        except sqlite3.IntegrityError:
            status = 409
        except sqlite3.OperationalError:
            # The directory service should send this change again.
            status = 503
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
        ):
            status = 400
        return JSONResponse(
            dict(
                schemas=[API + "Error"],
                status=str(status),
                detail="SCIM operation refused",
            ),
            status_code=status,
            media_type=MEDIA,
        )
