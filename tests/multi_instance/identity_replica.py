"""One approval desk replica for tests: the real launcher, a local IdP.

    PV_TEST_IDP=http://127.0.0.1:PORT uvicorn tests.multi_instance.identity_replica:app

Only ``oidc.remote`` is replaced, because the launcher accepts no plain-HTTP
identity provider. The token it returns goes through the real checks.
"""

import json
import os
import urllib.request

from deploy.procurement import oidc
from deploy.procurement.runtime import app

__all__ = ["app"]


def _remote(url, form=None):
    request = urllib.request.Request(
        os.environ["PV_TEST_IDP"],
        data=json.dumps({"url": url, "form": form}).encode(),
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read())


oidc.remote = _remote
