# Proof: the cluster checks the permit

One real Kubernetes node (k3s 1.33), the real PrivateVault API, and the workload
gate as its own process. The agent is admin of its namespace.

```bash
uv sync --locked --extra dev
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove
```

It needs Linux on x86-64, root and about 250 MB from the k3s release on GitHub,
checked against pinned digests. Use a machine you can throw away: Kubernetes
changes its network settings. It takes about three minutes and exits non-zero if
any answer differs from the expected one. CI runs it on every pull request.

| Step | What happens |
|---|---|
| 1 | The agent calls the cluster directly: a Job, `kubectl`, a Pod, a Deployment, a CronJob. All refused. |
| 2 | No approval, no permit. With one: another command, more copies, host access, another agent, too long, over budget, revoked. All refused. |
| 3 | The approved Job runs. The same permit again, more copies, more time, a shell, a debug container, leaving its Pod behind. All refused. |
| 4 | A new approval extends it past its first limit. The operator revokes the permit, and the process is killed. |
| 5 | The gate is killed. Nothing new starts, work can still be stopped, and the running Job is dead before its permit expires. |
| 6 | An administrator removes the webhook and a Pod with no permit gets in. The reaper stops it. |
| 7 | The evidence verifies offline, and an edited record does not. |

"Killed" is checked on the node, by looking for the process. The workload
ignores a polite stop on purpose.

**Real:** Kubernetes, its processes, the API's decisions, permits and revocation
list, the gate, the receipts. **Stand-ins:** the approver's key is held by the
script, and the workload is a shell loop. Limits are in
[docs/WORKLOAD-GATE.md](../../docs/WORKLOAD-GATE.md#limits).
