"""A Kubernetes Job as signed parameters, and back.

The permit signs a short list of parameters. ``job_manifest`` is the only Job
those parameters stand for. ``read_job`` takes a Job as the API server received
it and gives the parameters back, or refuses: a field that is not the one
``job_manifest`` would have written is not covered by any permit.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from typing import Any

PERMIT_ANNOTATION = "privatevault.io/permit"
MAX_RUNTIME_ANNOTATION = "privatevault.io/max-runtime-seconds"
_LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
GPU = "nvidia.com/gpu"
GRACE_SECONDS = 5

_NAME = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]{0,254}@sha256:[0-9a-f]{64}")
_INTEGERS = {  # name: (lowest, highest)
    "parallelism": (1, 10_000),
    "cpu_millis": (1, 1_000_000),
    "memory_mib": (1, 16_777_216),
    "gpus": (0, 64),
    "deadline_seconds": (1, 2_592_000),
    "max_runtime_seconds": (1, 2_592_000),
}
LAUNCH_FIELDS = frozenset({"namespace", "name", "image", "command", *_INTEGERS})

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


def validate_launch(parameters: Mapping[str, Any]) -> dict[str, Any]:
    if set(parameters) != LAUNCH_FIELDS:
        raise UnboundFieldError("the launch parameters are not the known set")
    p = dict(parameters)
    for field in ("namespace", "name"):
        if not isinstance(p[field], str) or not _NAME.fullmatch(p[field]):
            raise UnboundFieldError(f"{field} is not a valid name")
    if not isinstance(p["image"], str) or not _IMAGE.fullmatch(p["image"]):
        raise UnboundFieldError("image must be pinned: name@sha256:digest")
    command = p["command"]
    if (
        not isinstance(command, list)
        or not 1 <= len(command) <= 256
        or not all(isinstance(c, str) and "\0" not in c for c in command)
    ):
        raise UnboundFieldError("command must be a list of strings")
    for field, (low, high) in _INTEGERS.items():
        value = p[field]
        if type(value) is not int or not low <= value <= high:
            raise UnboundFieldError(f"{field} must be {low} to {high}")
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


def job_manifest(
    parameters: Mapping[str, Any], *, permit: str | None = None
) -> dict[str, Any]:
    """The one Job these parameters stand for. Defaults are written out, so the
    API server has none to add."""
    p = validate_launch(parameters)
    amounts = {"cpu": _cpu(p["cpu_millis"]), "memory": _memory(p["memory_mib"])}
    if p["gpus"]:
        amounts[GPU] = str(p["gpus"])
    annotations = {MAX_RUNTIME_ANNOTATION: str(p["max_runtime_seconds"])}
    if permit is not None:
        annotations[PERMIT_ANNOTATION] = permit
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": p["name"],
            "namespace": p["namespace"],
            "annotations": annotations,
        },
        "spec": {
            "parallelism": p["parallelism"],
            "completions": p["parallelism"],
            "activeDeadlineSeconds": p["deadline_seconds"],
            "backoffLimit": 0,  # a retry would be a second launch
            "completionMode": "NonIndexed",
            "manualSelector": False,
            "podReplacementPolicy": "TerminatingOrFailed",
            "suspend": False,
            "template": {
                "spec": {
                    "automountServiceAccountToken": False,
                    "containers": [
                        {
                            "name": "main",
                            "image": p["image"],
                            "imagePullPolicy": "IfNotPresent",
                            "command": list(p["command"]),
                            "resources": {
                                "limits": dict(amounts),
                                "requests": dict(amounts),
                            },
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "terminationMessagePath": "/dev/termination-log",
                            "terminationMessagePolicy": "File",
                        }
                    ],
                    "dnsPolicy": "ClusterFirst",
                    "enableServiceLinks": False,
                    "restartPolicy": "Never",
                    "schedulerName": "default-scheduler",
                    "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
                    "terminationGracePeriodSeconds": GRACE_SECONDS,
                }
            },
        },
    }


def _without_server_fields(received: Mapping[str, Any]) -> dict[str, Any]:
    """The Job as its sender wrote it. Generated values are removed only when
    they are exactly what the API server generates for this name and uid."""
    job: dict[str, Any] = copy.deepcopy(dict(received))
    metadata = job.setdefault("metadata", {})
    uid, name = metadata.get("uid"), metadata.get("name")
    generated = {
        "batch.kubernetes.io/controller-uid": uid,
        "batch.kubernetes.io/job-name": name,
        "controller-uid": uid,
        "job-name": name,
    }
    spec = job.get("spec", {})
    template = spec.get("template", {})
    for holder in (metadata, template.get("metadata", {})):
        if holder.get("labels") == generated:
            del holder["labels"]
    selector = {"matchLabels": {"batch.kubernetes.io/controller-uid": uid}}
    if spec.get("selector") == selector:
        del spec["selector"]
    for field in _SERVER_METADATA:
        metadata.pop(field, None)
    if template.get("metadata") in ({}, {"creationTimestamp": None}):
        del template["metadata"]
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


def read_job(job: Mapping[str, Any]) -> dict[str, Any]:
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
            "parallelism": spec["parallelism"],
            "cpu_millis": _amount(limits["cpu"], {"": 1000, "m": 1}),
            "memory_mib": _amount(
                limits["memory"], {"Mi": 1, "Gi": 1024, "Ti": 1024 * 1024}
            ),
            "gpus": _amount(limits.get(GPU, "0"), {"": 1}),
            "deadline_seconds": spec["activeDeadlineSeconds"],
            "max_runtime_seconds": int(runtime),
        }
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise UnboundFieldError(f"the Job has no {exc}") from None
    found = _difference(sent, job_manifest(parameters))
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
