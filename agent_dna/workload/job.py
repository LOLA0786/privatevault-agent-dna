"""A Kubernetes Job as signed parameters, and back.

The permit signs a short list of parameters. ``job_manifest`` is the only Job
those parameters stand for. ``read_job`` takes a Job as the API server received
it and gives the parameters back, or refuses: a field that is not the one
``job_manifest`` would have written is not covered by any permit.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from agent_dna.receiver.permit_header import decode_permit_header

PERMIT_ANNOTATION = "privatevault.io/permit"
MAX_RUNTIME_ANNOTATION = "privatevault.io/max-runtime-seconds"
EGRESS_ANNOTATION = "privatevault.io/egress"
CONTROLLER_LABEL = "batch.kubernetes.io/controller-uid"
WORKLOAD_LABEL = "privatevault.io/workload"
_LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
GPU = "nvidia.com/gpu"
GRACE_SECONDS = 5

_NAME = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
IMAGE_PATTERN = re.compile(r"[a-z0-9][a-z0-9._:/-]{0,254}@sha256:[0-9a-f]{64}")
_INTEGERS = {  # name: (lowest, highest)
    "parallelism": (1, 10_000),
    "cpu_millis": (1, 1_000_000),
    "memory_mib": (1, 16_777_216),
    "gpus": (0, 64),
    "deadline_seconds": (1, 2_592_000),
    "max_runtime_seconds": (1, 2_592_000),
}
LAUNCH_FIELDS = frozenset(
    {"namespace", "name", "image", "command", "egress", *_INTEGERS}
)
_HOST = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")

# Written by the API server, not by the person who sent the Job.
_SERVER_METADATA = (
    "uid",
    "generation",
    "creationTimestamp",
    "resourceVersion",
    "managedFields",
)


class UnboundFieldError(ValueError):
    """Something in the object that the signed parameters do not cover."""


@dataclass(frozen=True)
class Canary:
    """An address that answers, and that no governed Pod may reach."""

    ip: str
    port: int


@dataclass(frozen=True)
class Guard:
    """Two small containers beside the program.

    The guard runs before it and lets it start once its network is closed. A
    network plugin applies policies some time after a Pod starts, and some plugins
    never do. The watch runs as long as the program does. A plugin can fail or be
    overruled on the node while every policy looks as it should.
    """

    image: str
    canaries: tuple[Canary, ...]

    def command(self) -> list[str]:
        return ["sh", "-c", _GUARD_SCRIPT, "guard", *self._targets()]

    def watch_command(self) -> list[str]:
        return ["sh", "-c", _WATCH_SCRIPT, "watch", *self._targets()]

    def _targets(self) -> list[str]:
        return [f"{canary.ip}:{canary.port}" for canary in self.canaries]


# Two rounds in a row with every canary shut, within 60 rounds.
_GUARD_SCRIPT = """\
shut=0; round=0
while [ $round -lt 60 ]; do
  round=$((round+1)); open=0
  for target in "$@"; do
    nc -w 1 "${target%:*}" "${target#*:}" </dev/null >/dev/null 2>&1 && open=1
  done
  if [ $open = 1 ]; then shut=0; sleep 0.2; continue; fi
  shut=$((shut+1))
  [ $shut = 2 ] && { echo "closed after $round rounds"; exit 0; }
done
echo "the network of this Pod is open: policies are not enforced"; exit 1
"""

WATCH, SAW_IT_OPEN = "network-watch", 3
_WATCH_SCRIPT = f"""\
trap 'exit 0' TERM
while true; do
  for target in "$@"; do
    if nc -w 1 "${{target%:*}}" "${{target#*:}}" </dev/null >/dev/null 2>&1; then
      echo "$target answers: the network of this Pod is open"; exit {SAW_IT_OPEN}
    fi
  done
  sleep 1
done
"""


def _validate_egress(egress: Any) -> None:
    if not isinstance(egress, list) or len(egress) > 32:
        raise UnboundFieldError("egress must be a list of at most 32 destinations")
    for one in egress:
        if not isinstance(one, dict) or set(one) != {"host", "ip", "port"}:
            raise UnboundFieldError("a destination has a host, an ip and a port")
        try:
            canonical = str(ipaddress.IPv4Address(one["ip"])) == one["ip"]
        except ValueError:
            canonical = False
        if not canonical:
            raise UnboundFieldError("a destination's ip must be one IPv4 address")
        if type(one["port"]) is not int or not 1 <= one["port"] <= 65535:
            raise UnboundFieldError("a destination's port must be 1 to 65535")
        host = one["host"]
        if host != "" and (not isinstance(host, str) or not _HOST.fullmatch(host)):
            raise UnboundFieldError("a destination's host is not a valid name")


def validate_launch(parameters: Mapping[str, Any]) -> dict[str, Any]:
    if set(parameters) != LAUNCH_FIELDS:
        raise UnboundFieldError("the launch parameters are not the known set")
    p = dict(parameters)
    for field in ("namespace", "name"):
        if not isinstance(p[field], str) or not _NAME.fullmatch(p[field]):
            raise UnboundFieldError(f"{field} is not a valid name")
    if not isinstance(p["image"], str) or not IMAGE_PATTERN.fullmatch(p["image"]):
        raise UnboundFieldError("image must be pinned: name@sha256:digest")
    command = p["command"]
    if (
        not isinstance(command, list)
        or not 1 <= len(command) <= 256
        or not all(isinstance(c, str) and "\0" not in c for c in command)
    ):
        raise UnboundFieldError("command must be a list of strings")
    if any("$$" in c for c in command):
        raise UnboundFieldError("command must not contain $$: Kubernetes rewrites it")
    for field, (low, high) in _INTEGERS.items():
        value = p[field]
        if type(value) is not int or not low <= value <= high:
            raise UnboundFieldError(f"{field} must be {low} to {high}")
    _validate_egress(p["egress"])
    if p["deadline_seconds"] > p["max_runtime_seconds"]:
        raise UnboundFieldError("deadline_seconds is above max_runtime_seconds")
    return p


def _cpu(millis: int) -> str:
    return str(millis // 1000) if millis % 1000 == 0 else f"{millis}m"


def _memory(mib: int) -> str:
    for unit in ("Mi", "Gi", "Ti"):
        if mib % 1024 or unit == "Ti":
            return f"{mib}{unit}"
        mib //= 1024
    raise AssertionError("unreachable")


def _container(
    name: str, image: str, command: list[str], amounts: Mapping[str, str]
) -> dict[str, Any]:
    return {
        "name": name,
        "image": image,
        "imagePullPolicy": "IfNotPresent",
        "command": command,
        "resources": {"limits": dict(amounts), "requests": dict(amounts)},
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
        },
        "terminationMessagePath": "/dev/termination-log",
        "terminationMessagePolicy": "File",
    }


def _host_aliases(egress: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Names for the approved addresses. The Pod has no DNS: it is a way out."""
    names: dict[str, list[str]] = {}
    for one in egress:
        known = names.setdefault(one["ip"], [])
        if one["host"] and one["host"] not in known:
            known.append(one["host"])
    return [{"ip": ip, "hostnames": hosts} for ip, hosts in names.items() if hosts]


def workload_label(permit_id: str) -> str:
    """What the network policy of a workload finds its Pods by. A permit is used
    once, so no other Pod gets it. Kubernetes marks Pods with their Job's uid too,
    but Cilium leaves that label out, and a policy that names it opens nothing."""
    return hashlib.sha256(permit_id.encode()).hexdigest()[:40]


def _labels(permit: str | None) -> dict[str, str]:
    try:
        permit_id = decode_permit_header(permit)["execution_authorization_id"]
        return {WORKLOAD_LABEL: workload_label(permit_id)}
    except (ValueError, KeyError, AttributeError):
        return {}  # no permit, and the gate says so


def job_manifest(
    parameters: Mapping[str, Any], *, guard: Guard, permit: str | None = None
) -> dict[str, Any]:
    """The one Job these parameters stand for. Defaults are written out, so the
    API server has none to add."""
    p = validate_launch(parameters)
    amounts = {"cpu": _cpu(p["cpu_millis"]), "memory": _memory(p["memory_mib"])}
    if p["gpus"]:
        amounts[GPU] = str(p["gpus"])
    annotations = {
        EGRESS_ANNOTATION: json.dumps(
            p["egress"], sort_keys=True, separators=(",", ":")
        ),
        MAX_RUNTIME_ANNOTATION: str(p["max_runtime_seconds"]),
    }
    if permit is not None:
        annotations[PERMIT_ANNOTATION] = permit
    small = {"cpu": "10m", "memory": "16Mi"}
    pod: dict[str, Any] = {
        # The Job's own limit is applied by the cluster, which cannot reach a node
        # that is cut off. This one is applied by the node. It cannot be raised
        # later, so it is the approved maximum.
        "activeDeadlineSeconds": p["max_runtime_seconds"],
        "automountServiceAccountToken": False,
        "containers": [_container("main", p["image"], list(p["command"]), amounts)],
        "dnsPolicy": "ClusterFirst",
        "enableServiceLinks": False,
        "initContainers": [
            _container("network-guard", guard.image, guard.command(), small),
            # Restarted for as long as the program runs, and no longer.
            _container(WATCH, guard.image, guard.watch_command(), small)
            | {"restartPolicy": "Always"},
        ],
        "restartPolicy": "Never",
        "schedulerName": "default-scheduler",
        "securityContext": {
            "seccompProfile": {"type": "RuntimeDefault"},
            # Nobody may ping: some plugins let ICMP past a policy.
            "sysctls": [{"name": "net.ipv4.ping_group_range", "value": "1 0"}],
        },
        "terminationGracePeriodSeconds": GRACE_SECONDS,
    }
    if aliases := _host_aliases(p["egress"]):
        pod["hostAliases"] = aliases
    template: dict[str, Any] = {"spec": pod}
    about = {"name": p["name"], "namespace": p["namespace"], "annotations": annotations}
    if labels := _labels(permit):
        template["metadata"] = {"labels": labels}
        about["labels"] = dict(labels)
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": about,
        "spec": {
            "parallelism": p["parallelism"],
            "completions": p["parallelism"],
            "activeDeadlineSeconds": p["deadline_seconds"],
            "backoffLimit": 0,  # a retry would be a second launch
            "completionMode": "NonIndexed",
            "manualSelector": False,
            "podReplacementPolicy": "TerminatingOrFailed",
            "suspend": False,
            "template": template,
        },
    }


def _without_server_fields(received: Mapping[str, Any]) -> dict[str, Any]:
    """The Job as its sender wrote it. Generated values are removed only when
    they are exactly what the API server generates for this name and uid."""
    job: dict[str, Any] = copy.deepcopy(dict(received))
    metadata = job.setdefault("metadata", {})
    uid, name = metadata.get("uid"), metadata.get("name")
    generated = {
        CONTROLLER_LABEL: uid,
        "batch.kubernetes.io/job-name": name,
        "controller-uid": uid,
        "job-name": name,
    }
    spec = job.get("spec", {})
    template = spec.get("template", {})
    for holder in (metadata, template.get("metadata", {})):
        labels = holder.get("labels") or {}
        if labels == generated:
            del holder["labels"]
        elif generated.items() <= labels.items():
            holder["labels"] = dict(labels.items() - generated.items())
    selector = {"matchLabels": {CONTROLLER_LABEL: uid}}
    if spec.get("selector") == selector:
        del spec["selector"]
    for field in _SERVER_METADATA:
        metadata.pop(field, None)
    about = template.get("metadata", {})
    if about.get("creationTimestamp", "") is None:
        del about["creationTimestamp"]
    if about == {}:
        template.pop("metadata", None)
    if not job.get("status"):
        job.pop("status", None)
    annotations = metadata.get("annotations", {})
    for field in (PERMIT_ANNOTATION, _LAST_APPLIED):
        annotations.pop(field, None)
    return job


def _difference(got: Any, want: Any, path: str = "") -> str | None:
    """The first place where two JSON values differ, types included."""
    if isinstance(got, dict) and isinstance(want, dict):
        for key in sorted({*got, *want}, key=str):
            here = f"{path}.{key}" if path else str(key)
            if key not in want or key not in got:
                return here
            found = _difference(got[key], want[key], here)
            if found:
                return found
        return None
    if isinstance(got, list) and isinstance(want, list) and len(got) == len(want):
        for index, (one, other) in enumerate(zip(got, want, strict=True)):
            found = _difference(one, other, f"{path}[{index}]")
            if found:
                return found
        return None
    return None if type(got) is type(want) and got == want else path


def _amount(text: Any, units: Mapping[str, int]) -> int:
    match = re.fullmatch(r"([0-9]{1,9})([A-Za-z]*)", str(text))
    if match is None or match[2] not in units:
        raise UnboundFieldError(f"resources: {text!r} is not a supported amount")
    return int(match[1]) * units[match[2]]


def read_job(job: Mapping[str, Any], *, guard: Guard) -> dict[str, Any]:
    """The launch parameters this Job stands for, if it stands for any."""
    sent = _without_server_fields(job)
    try:
        spec = sent["spec"]
        main = spec["template"]["spec"]["containers"][0]
        limits = main["resources"]["limits"]
        runtime = sent["metadata"]["annotations"][MAX_RUNTIME_ANNOTATION]
        if not re.fullmatch(r"[1-9][0-9]{0,8}", runtime):
            raise UnboundFieldError(f"metadata.annotations.{MAX_RUNTIME_ANNOTATION}")
        parameters = {
            "namespace": sent["metadata"]["namespace"],
            "name": sent["metadata"]["name"],
            "image": main["image"],
            "command": main["command"],
            "egress": json.loads(sent["metadata"]["annotations"][EGRESS_ANNOTATION]),
            "parallelism": spec["parallelism"],
            "cpu_millis": _amount(limits["cpu"], {"": 1000, "m": 1}),
            "memory_mib": _amount(
                limits["memory"], {"Mi": 1, "Gi": 1024, "Ti": 1024 * 1024}
            ),
            "gpus": _amount(limits.get(GPU, "0"), {"": 1}),
            "deadline_seconds": spec["activeDeadlineSeconds"],
            "max_runtime_seconds": int(runtime),
        }
    except json.JSONDecodeError:
        raise UnboundFieldError(f"metadata.annotations.{EGRESS_ANNOTATION}") from None
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise UnboundFieldError(f"the Job has no {exc}") from None
    permit = job["metadata"].get("annotations", {}).get(PERMIT_ANNOTATION)
    want = job_manifest(parameters, guard=guard, permit=permit)
    want["metadata"]["annotations"].pop(PERMIT_ANNOTATION, None)
    found = _difference(sent, want)
    if found:
        raise UnboundFieldError(f"{found} is not covered by the permit")
    return parameters


def read_extension(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, Any]:
    """The extension an update asks for. Empty when it changes nothing."""
    before, after = _without_server_fields(old), _without_server_fields(new)
    if old["metadata"].get("uid") != new["metadata"].get("uid"):
        raise UnboundFieldError("metadata.uid is not covered by the permit")
    deadline = after.get("spec", {}).pop("activeDeadlineSeconds", None)
    was = before.get("spec", {}).pop("activeDeadlineSeconds", None)
    # Status is written through its own route, which cannot change the rest.
    before.pop("status", None)
    after.pop("status", None)
    found = _difference(after, before)
    if found:
        raise UnboundFieldError(f"{found} is not covered by the permit")
    if deadline == was:
        return {}
    if type(deadline) is not int or deadline < 1:
        raise UnboundFieldError("spec.activeDeadlineSeconds must be a number")
    return {
        "namespace": new["metadata"]["namespace"],
        "name": new["metadata"]["name"],
        "job_uid": new["metadata"]["uid"],
        "deadline_seconds": deadline,
    }
