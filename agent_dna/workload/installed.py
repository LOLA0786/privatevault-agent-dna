"""Is an installed gate in place? What ``helm test`` runs, from an ungoverned Pod.

    python -m agent_dna.workload.installed settings.json webhook.yaml

The gate's own page says whether the cluster asks it. Whether a canary can be
reached is for a Pod to find out: one that no Pod can reach would make every
network look closed.
"""

from __future__ import annotations

import base64
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

from agent_dna.workload.enforcement import read_webhook


def problems(settings_file: str, webhook_file: str) -> list[str]:
    found = []
    network = json.loads(Path(settings_file).read_text(encoding="utf-8"))["network"]
    for canary in network["canaries"]:
        where = (canary["ip"], canary["port"])
        try:
            socket.create_connection(where, timeout=3).close()
        except OSError as exc:
            found.append(f"canary {where[0]}:{where[1]} cannot be reached: {exc}")
    client = read_webhook(webhook_file)["webhooks"][0]["clientConfig"]
    service = client["service"]
    ca = base64.b64decode(client["caBundle"]).decode()
    page = f"https://{service['name']}.{service['namespace']}.svc:{service['port']}"
    try:
        with urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cadata=ca)),
        ).open(f"{page}/enforcement", timeout=10):
            pass
    except urllib.error.HTTPError as exc:
        gaps = json.loads(exc.read())["gaps"]
        found += [f"{g['reason']} {g['namespace']}: {g['detail']}" for g in gaps]
    except OSError as exc:
        found.append(f"the gate does not answer: {exc}")
    return found


def main() -> int:
    found = problems(*sys.argv[1:3])
    for problem in found:
        print(f"PROBLEM {problem}")
    print("NOT IN PLACE" if found else "IN PLACE")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
