#!/usr/bin/env python3
"""``pv init`` for a checkout that is not installed.

python tools/init_secure_profile.py --out DIR --org acme.example
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent_dna.quickstart import secure_profile  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(secure_profile.main())
sys.modules[__name__] = secure_profile
