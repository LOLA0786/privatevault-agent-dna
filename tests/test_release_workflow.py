"""A signed release must come from master, signed by a key master lists.

The release workflow checked a tag's SSH signature against
.github/allowed_signers read from the tagged commit itself, and never
checked that the commit was on master. Anyone who could push could add
their own key on a branch, tag that branch and get a release built,
attested, signed and published (audit finding, infra). These tests run the
workflow's own signature step against real SSH-signed tags.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
STEP = "Tag is signed by a release manager"

needs_ssh_keygen = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None, reason="needs ssh-keygen for SSH-signed tags"
)


def _jobs() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _job() -> dict:
    return _jobs()["build"]


def _signature_script(text: str | None = None) -> str:
    job = yaml.safe_load(text)["jobs"]["build"] if text else _job()
    return next(step for step in job["steps"] if step.get("name") == STEP)["run"]


# A developer's own signing program or default branch must not reach these
# repositories.
CLEAN_GIT = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=os.environ | CLEAN_GIT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def _key(tmp: Path, who: str) -> Path:
    key = tmp / who
    subprocess.run(
        [
            "ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            f"{who}@example.test",
            "-f",
            str(key),
        ],
        check=True,
    )
    return key


def _as(repo: Path, who: str, key: Path) -> None:
    for name, value in (
        ("user.name", who),
        ("user.email", f"{who}@example.test"),
        ("gpg.format", "ssh"),
        ("user.signingkey", f"{key}.pub"),
    ):
        _git(repo, "config", name, value)


def _signers(*entries: tuple[str, Path]) -> str:
    return "".join(
        f"{who}@example.test {Path(f'{key}.pub').read_text().strip()}\n"
        for who, key in entries
    )


@pytest.fixture
def world(tmp_path: Path) -> dict:
    """master lists alice; mallory can push but is not listed."""
    alice, mallory = _key(tmp_path, "alice"), _key(tmp_path, "mallory")
    origin = tmp_path / "origin"
    (origin / ".github").mkdir(parents=True)
    _git(origin, "init", "-q", "-b", "master")
    _as(origin, "alice", alice)
    (origin / ".github" / "allowed_signers").write_text(_signers(("alice", alice)))
    _git(origin, "add", ".")
    _git(origin, "commit", "-qm", "release managers")
    _git(origin, "tag", "-s", "-m", "release", "v1.0.0")
    _git(origin, "checkout", "-qb", "evil")
    _as(origin, "mallory", mallory)
    (origin / ".github" / "allowed_signers").write_text(
        _signers(("alice", alice), ("mallory", mallory))
    )
    _git(origin, "commit", "-qam", "add a release manager")
    _git(origin, "tag", "-s", "-m", "release", "v6.6.6")
    _git(origin, "checkout", "-q", "master")
    _git(
        origin, "tag", "-s", "-m", "release", "v1.0.1"
    )  # mallory's key, a master commit
    _as(origin, "alice", alice)
    _git(origin, "config", "user.email", "bob@example.test")
    _git(origin, "tag", "-s", "-m", "release", "v1.0.2")  # alice's key, tagger bob
    return {"origin": origin, "tmp": tmp_path}


def _release(world: dict, tag: str, script: str) -> subprocess.CompletedProcess[str]:
    runner = world["tmp"] / f"runner-{tag}"
    _git(world["tmp"], "clone", "-q", f"file://{world['origin']}", runner.name)
    _git(runner, "checkout", "-q", tag)
    env = {
        **os.environ,
        **CLEAN_GIT,
        "TAG": tag,
        "RUNNER_TEMP": str(world["tmp"]),
        "GITHUB_STEP_SUMMARY": str(world["tmp"] / "summary"),
    }
    return subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=runner,
        env=env,
        capture_output=True,
        text=True,
    )


@needs_ssh_keygen
def test_a_release_managers_tag_on_master_is_accepted(world):
    assert _release(world, "v1.0.0", _signature_script()).returncode == 0


@needs_ssh_keygen
def test_a_tag_on_a_branch_that_lists_its_own_signer_is_refused(world):
    result = _release(world, "v6.6.6", _signature_script())
    assert result.returncode != 0
    assert "not on master" in result.stdout + result.stderr


@needs_ssh_keygen
def test_a_tag_signed_by_a_key_master_does_not_list_is_refused(world):
    result = _release(world, "v1.0.1", _signature_script())
    assert result.returncode != 0
    assert "not signed by a key" in result.stdout + result.stderr


@needs_ssh_keygen
def test_a_listed_key_cannot_sign_as_someone_else(world):
    result = _release(world, "v1.0.2", _signature_script())
    assert result.returncode != 0
    assert "but the tagger is" in result.stdout + result.stderr


def test_dry_runs_only_run_from_master():
    assert (
        _job()["if"]
        == "github.event_name == 'push' || github.ref == 'refs/heads/master'"
    )


def test_the_checkout_has_the_history_to_check_the_tag_is_on_master():
    checkout = next(
        step
        for step in _job()["steps"]
        if str(step.get("uses", "")).startswith("actions/checkout@")
    )
    assert checkout["with"]["fetch-depth"] == 0


def test_no_step_interpolates_a_value_into_its_script():
    assert not [
        step.get("name")
        for job in _jobs().values()
        for step in job["steps"]
        if "${{" in step.get("run", "")
    ]


def test_signatures_are_verified_against_the_exact_ref_not_a_pattern():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert (
        "--certificate-identity-regexp" not in text
    )  # neither in the steps nor in the documented command
    assert (
        "--certificate-identity 'https://github.com/LOLA0786/privatevault-agent-dna/.github/workflows/release.yml@refs/tags/<tag>'"
        in text
    )


# ---- CI must have passed on the tagged commit --------------------------------

CI_STEP = "CI passed on the tagged commit"
CI = ".github/workflows/ci.yml"
CODEQL = ".github/workflows/codeql.yml"


def _ci_gate(tmp_path: Path, runs: list[tuple[str, str, str]]):
    """The workflow's own step, with ``gh`` answering ``runs``."""
    script = next(s for s in _job()["steps"] if s.get("name") == CI_STEP)["run"]
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    for name, value in (("user.name", "t"), ("user.email", "t@example.test")):
        _git(repo, "config", name, value)
    _git(repo, "commit", "-q", "--allow-empty", "-m", "x")
    _git(repo, "tag", "-a", "-m", "x", "v1.0.0")
    commit = _git(repo, "rev-parse", "HEAD").strip()
    listing = tmp_path / "runs.tsv"
    listing.write_text("".join("\t".join(run) + "\n" for run in runs))
    gh = tmp_path / "bin" / "gh"
    gh.parent.mkdir()
    # Answer only for the commit the annotated tag points at.
    gh.write_text(
        "#!/bin/sh\n"
        f'case "$*" in *head_sha={commit}*branch=master*event=push*)'
        f" cat {listing};; esac\n"
    )
    gh.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{gh.parent}:{os.environ['PATH']}",
        "TAG": "v1.0.0",
        "REPOSITORY": "o/r",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    return subprocess.run(
        ["bash", "-e", "-c", script], cwd=repo, env=env, capture_output=True, text=True
    )


OK = ("completed", "success")


@pytest.mark.parametrize(
    "runs, accepted",
    [
        ([(CI, *OK), (CODEQL, *OK)], True),
        ([], False),
        ([(CODEQL, *OK)], False),
        ([(CI, "completed", "failure")], False),
        ([(CI, "completed", "cancelled")], False),
        ([(CI, "in_progress", "none")], False),
        ([(CI, *OK), (CODEQL, "completed", "failure")], False),
        ([(CI, *OK), (CODEQL, "queued", "none")], False),
    ],
)
def test_ci_must_have_passed_on_the_tagged_commit(tmp_path, runs, accepted):
    result = _ci_gate(tmp_path, runs)
    assert (result.returncode == 0) is accepted, result.stdout + result.stderr


def test_the_release_is_public_only_after_the_downloaded_files_ran():
    build, published = _jobs()["build"], _jobs()["published"]
    names = [step.get("name") for step in build["steps"]]
    assert names.index(CI_STEP) < names.index("Build wheel and sdist")
    draft = next(s for s in build["steps"] if s.get("name", "").startswith("Draft"))
    assert "gh release create" in draft["run"] and "--draft" in draft["run"]
    assert "--draft=false" not in "".join(s.get("run", "") for s in build["steps"])

    assert published["needs"] == "build"
    runs = [step.get("run", "") for step in published["steps"]]
    order = [
        next(i for i, run in enumerate(runs) if text in run)
        for text in (
            "sha256sum --check --strict",
            "--python",
            "--image",
            "--draft=false",
        )
    ]
    assert order == sorted(order) and order[-1] == len(runs) - 1
    assert "uv build" not in "".join(runs) and "docker build" not in "".join(runs)


def test_the_image_digest_and_both_inventories_are_release_files():
    text = "\n".join(step.get("run", "") for step in _job()["steps"])
    assert text.index("dist/image-digest.txt") < text.index("sha256sum *")
    assert "dist/sbom.cdx.json" in text and "dist/sbom-image.spdx.json" in text


# ---- PyPI --------------------------------------------------------------------


def test_pypi_gets_what_ran_and_only_from_a_release_tag():
    job = _jobs()["pypi"]
    assert job["needs"] == "published"
    assert job["if"] == "github.event_name == 'push' && !contains(github.ref_name, '-')"
    take, publish = job["steps"]
    assert "uv build" not in take["run"] and "--signer-workflow" in take["run"]
    assert publish["uses"].startswith("pypa/gh-action-pypi-publish@")
    assert publish["with"] == {"packages-dir": "dist", "skip-existing": True}


def test_pypi_needs_no_secret_and_only_two_jobs_can_say_who_they_are():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert set(re.findall(r"secrets\.(\w+)", text)) == {"GITHUB_TOKEN"}
    jobs = _jobs()
    named = {n for n, job in jobs.items() if "id-token" in job["permissions"]}
    assert named == {"build", "pypi"}
    assert jobs["pypi"]["permissions"] == {
        "contents": "read",
        "attestations": "read",
        "id-token": "write",
    }
    assert jobs["pypi"]["environment"]["name"] == "pypi"
    guide = (ROOT / "docs" / "RELEASE-CHECKLIST.md").read_text(encoding="utf-8")
    owner, repository = "LOLA0786/privatevault-agent-dna".split("/")
    for value in ("privatevault", owner, repository, WORKFLOW.name, "pypi"):
        assert f"| `{value}` |" in guide


@pytest.mark.parametrize("changed", ["", "wheel", "attestation"])
def test_only_the_two_python_files_go_and_only_unchanged(tmp_path: Path, changed: str):
    """The workflow's own step, with a `gh` that hands out a release."""
    release = tmp_path / "published"
    release.mkdir()
    names = ["privatevault-1.2.3-py3-none-any.whl", "privatevault-1.2.3.tar.gz"]
    for name in [*names, "sbom.cdx.json", "image-digest.txt", "other-9.whl"]:
        (release / name).write_text(name)
    sums = subprocess.run(
        ["sha256sum", *sorted(p.name for p in release.iterdir())],
        cwd=release,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    (release / "SHA256SUMS").write_text(sums)
    if changed == "wheel":
        (release / names[0]).write_text("something else")
    gh = tmp_path / "bin" / "gh"
    gh.parent.mkdir()
    gh.write_text(
        "#!/bin/sh\n"
        f'[ "$1" = release ] && exec cp -r {release} release\n'
        f'[ "$1" = attestation ] && exit {int(changed == "attestation")}\n'
        "exit 9\n"
    )
    gh.chmod(0o755)
    env = os.environ | {
        "PATH": f"{gh.parent}:{os.environ['PATH']}",
        "TAG": "v1.2.3",
        "REPOSITORY": "o/r",
    }
    script = _jobs()["pypi"]["steps"][0]["run"]
    done = subprocess.run(
        ["bash", "-e", "-c", script], cwd=tmp_path, env=env, capture_output=True
    )
    assert (done.returncode == 0) is (changed == ""), done.stderr
    if not changed:
        assert sorted(p.name for p in (tmp_path / "dist").iterdir()) == names
