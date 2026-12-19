"""The report check page: a report folder checked in a browser (ADR 0062).

``verify.html`` checks a ``pv mcp report`` folder in the reviewer's browser,
with nothing installed. It is ``browser/page.html`` with three scripts
inlined: ``crypto.js`` (the noble libraries, built by tools/browser_check),
``check.js`` (tools/verify_records.py checks 1-11, the allowlist check and
the report's reading of launches) and ``page.js``. Its
Content-Security-Policy lets it fetch, send and load nothing: no
``connect-src``, no outside scripts, styles, images or fonts, and only the
scripts and style whose SHA-256 it names.

It holds nothing of any report, so a PrivateVault version writes the same
bytes into every report folder. The copy in the repository
(docs/mcp-control/verify.html) is the one to compare a folder's with, or to
keep and drop any report folder on.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
from importlib.resources import files
from pathlib import Path

PAGE = "verify.html"
SCRIPTS = ("crypto.js", "check.js", "page.js")
# what would end or confuse an inline <script> element, in any case
_UNSAFE = ("</script", "<script", "<!--")


def _hash(source: str) -> str:
    return (
        "sha256-" + base64.b64encode(hashlib.sha256(source.encode()).digest()).decode()
    )


def page() -> str:
    """The page, as every report folder gets it."""
    folder = files("agent_dna.mcp_control") / "browser"
    template = (folder / "page.html").read_text(encoding="utf-8")
    scripts = []
    for name in SCRIPTS:
        source = (folder / name).read_text(encoding="utf-8")
        if any(text in source.lower() for text in _UNSAFE):
            raise ValueError(
                f"{name} holds text that would break out of an inline script"
            )
        scripts.append("\n" + source.strip("\n") + "\n")
    if template.lower().count("<style") != 1 or template.count("<style>") != 1:
        raise ValueError("page.html must hold exactly one plain <style> element")
    start = template.index("<style>") + len("<style>")
    style = template[start : template.index("</style>", start)]
    policy = "; ".join(
        [
            "default-src 'none'",
            "script-src " + " ".join(f"'{_hash(s)}'" for s in scripts),
            f"style-src '{_hash(style)}'",
            "img-src data:",
            "base-uri 'none'",
            "form-action 'none'",
        ]
    )
    tags = "\n".join(f"<script>{source}</script>" for source in scripts)
    return template.replace("{{CSP}}", policy).replace("{{SCRIPTS}}", tags)


def write_page(path: Path) -> Path:
    path = Path(path)
    path.write_text(page(), encoding="utf-8", newline="\n")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the report check page.")
    parser.add_argument("--out", required=True, type=Path, help="where to write it")
    args = parser.parse_args(argv)
    written = write_page(args.out)
    digest = hashlib.sha256(written.read_bytes()).hexdigest()
    print(f"{written}  sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
