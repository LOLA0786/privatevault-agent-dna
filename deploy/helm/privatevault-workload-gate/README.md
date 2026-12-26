# Install the workload gate with Helm

Kubernetes then asks PrivateVault before a Job starts in the namespaces you name,
and a Job ends with its permit. What it does, and what it does not:
[docs/WORKLOAD-GATE.md](../../../docs/WORKLOAD-GATE.md).

Start with one namespace, one agent and a cluster you may break.

**You need** Kubernetes 1.30 or later with a network plugin that enforces network
policies, cluster administrator rights, Helm 3, a running PrivateVault with its trust
bundle, and an API key of audit scope for its revocation list.

## 1. The image

Releases have the gate from v0.6.0 on. Check who signed the image, and give the chart
its digest:

```bash
REPO=LOLA0786/privatevault-agent-dna TAG=v0.6.2
gh release download "$TAG" --repo "$REPO" --pattern image-digest.txt
cosign verify "$(cat image-digest.txt)" \
  --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image is for x86-64 nodes, and the chart puts its Pods there. Use the chart and
the image of the same version. For an image of your own, build it from the commit that
the chart comes from and set `image.repository` and `image.tag`. If you build it for
ARM, set `nodeSelector` too.

## 2. The keys

```bash
uv run python tools/init_workload_gate.py --out gate --namespace privatevault-gate \
  --trust-bundle trust-bundle.json --revocations-key-file feed.key \
  --alarm-key-file alarm.key
```

`gate/secret.yaml` holds private keys. Delete it when step 5 is done. Give
`gate/receipt-key.txt` to whoever will check the records.

## 3. The values

`my-values.yaml`. Every name that is not in [values.yaml](values.yaml) is refused, and
so is a value that would leave a hole.

```yaml
image: {digest: "sha256:..."}         # what image-digest.txt has after the @
governedNamespaces: [agent-jobs]
agents:
  - name: research-agent            # its name in PrivateVault
    users: ["system:serviceaccount:agents:research"]
    budget: {period: "2027-01", core_seconds: 360000}
receiver: {id: cluster.example.com, destination: https://kubernetes.example.com}
privatevault: {revocationsUrl: https://privatevault.example.com/v1/revocations}
network:
  guardImage: docker.io/library/busybox@sha256:...
  canaryIP: 10.96.0.77
  moreCanaries: [{ip: 10.96.0.1, port: 443}]
  never: [10.96.0.0/12, 192.0.2.0/24]
alarm: {url: https://alarms.example.com/privatevault}
```

| Value | Where to find it |
|---|---|
| `guardImage` | Any small image with `sh` and `nc`. `docker buildx imagetools inspect busybox:1.36` prints its digest |
| `canaryIP` | A free address of the service range. `kubectl create service clusterip probe --tcp=1 --clusterip=10.96.0.77 --dry-run=server` names the range when the address is outside it. `kubectl get service -A` shows those in use |
| `moreCanaries` | The Kubernetes API: `kubectl get service kubernetes` |
| `never` | The service range, the nodes and the control plane |

## 4. The namespaces

**The gate stops everything in a governed namespace that has no permit.** Use new ones.

```bash
kubectl create namespace privatevault-gate
kubectl create namespace agent-jobs
kubectl label namespace agent-jobs privatevault.io/governed=true
```

## 5. Install

```bash
kubectl apply -f gate/secret.yaml
helm install pv deploy/helm/privatevault-workload-gate -n privatevault-gate \
  -f gate/values.yaml -f my-values.yaml --wait
helm test pv -n privatevault-gate --logs
```

The test says `IN PLACE`, or what is wrong.

## 6. Try to get past it

As the agent, with whatever rights you like to give it in `agent-jobs`:

```bash
kubectl create job x -n agent-jobs --image=busybox -- sleep 60
kubectl run x -n agent-jobs --image=busybox -- sleep 60
```

Both are refused. A Job with a permit is made with `job_manifest` and the same guard
image and canaries, in the order of the values: the chart's own canary first, with
port 8080.

[proof/workload_gate](../../../proof/workload_gate/README.md) runs some sixty attempts
against a gate that this chart installed. Run it with `--chart` on a machine of your
own.

## Watch it

Point a monitor outside the cluster at `/enforcement` of the Service. It answers 200
only while the cluster asks the gate as installed. A gate that is down raises no alarm
by itself, so no answer is an alarm too.

## Change and remove

`helm upgrade` with the same files also puts back a webhook that somebody removed or
changed. The gate restarts, and for these seconds nothing new starts. Running Jobs go
on, and end in time.

`helm uninstall pv -n privatevault-gate` keeps the volume with the records. **From then
on nothing is checked**, and the agents' role goes too. Take the label off, or delete
the namespace.

## Limits of this chart

- One gate, one Pod. While it moves to another node or restarts, nothing starts.
- If the volume is lost, the gate knows none of the running Jobs and stops them.
- Something that changes Jobs on their way in, such as another webhook, makes them
  other Jobs than the approved ones, and they are refused.
- The certificate ends after five years. When it does, nothing starts. Run the tool of
  step 2 again before that.
- Installed and attacked on k3s with its own plugin, Calico and Cilium. Not yet on EKS,
  GKE or AKS. [cloud.sh](../../../proof/workload_gate/cloud.sh) is there to do it on
  the first two.
