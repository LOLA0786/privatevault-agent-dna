#!/usr/bin/env bash
# Makes a small cluster on GKE or EKS, runs cloud.py on it, and deletes it again.
#
#   proof/workload_gate/cloud.sh gke
#   proof/workload_gate/cloud.sh eks
#   proof/workload_gate/cloud.sh eks delete     when a run was cut off
#
# It uses the account that gcloud or aws is signed in to, and asks before it makes
# anything. ZONE or AWS_REGION say where. KEEP=1 leaves the cluster, and its costs.
# NETWORK=calico makes a GKE cluster with Calico instead of Dataplane V2.
set -euo pipefail
cd "$(dirname "$0")/../.."
cloud=${1:-} todo=${2:-check} name=pv-gate-check
zone=${ZONE:-asia-south1-a} region=${AWS_REGION:-ap-south-1}
work=${PV_CHECK_FOLDER:-$HOME/.pv-gate-check}

stop() { echo "$1" >&2; exit 1; }
need() {
  for tool in "$@"; do
    command -v "$tool" >/dev/null || missing="${missing:-} $tool"
  done
  [ -z "${missing:-}" ] || stop "Install first:$missing"
}

case "$cloud" in
  gke)
    need gcloud kubectl gke-gcloud-auth-plugin helm uv
    project=$(gcloud config get-value project 2>/dev/null)
    [ -n "$project" ] || stop "Choose a project first: gcloud config set project PROJECT"
    where="Google Cloud project $project, $zone"
    at=(--project "$project" --zone "$zone")
    plugin=--enable-dataplane-v2
    [ "${NETWORK:-}" != calico ] || plugin=--enable-network-policy
    options=(--port 10250)   # the control plane of a private cluster reaches 443 and this
    state() {
      local said
      if said=$(gcloud container clusters list --project "$project" \
        --filter "name=$name AND zone:$zone" --format 'value(status)' 2>&1); then
        printf '%s\n' "$said" | grep -E '^[A-Z_]+$' || true
      else
        case "$said" in
          *SERVICE_DISABLED*|*"has not been used"*) ;;   # so there is no cluster
          *) stop "$said" ;;
        esac
      fi
    }
    create() {
      gcloud services enable container.googleapis.com --project "$project"
      gcloud container clusters create "$name" "${at[@]}" --quiet "$plugin" --enable-ip-alias \
        --release-channel regular --num-nodes 2 --machine-type e2-standard-2 --disk-size 30
    }
    connect() { gcloud container clusters get-credentials "$name" "${at[@]}"; }
    delete() { gcloud container clusters delete "$name" "${at[@]}" --quiet; }
    ready=RUNNING
    ;;
  eks)
    need aws eksctl kubectl helm uv
    account=$(aws sts get-caller-identity --query Account --output text) || stop "Sign in to AWS first."
    where="AWS account $account, $region"
    options=(--storage-class pv-check)
    state() {
      local all
      all=$(aws eks list-clusters --region "$region" --query 'clusters[]' --output text)
      case " $(echo "$all" | tr '\t\n' '  ') " in
        *" $name "*) aws eks describe-cluster --name "$name" --region "$region" --query cluster.status --output text ;;
      esac
    }
    create() { sed "s/REGION/$region/" proof/workload_gate/eks.yaml | eksctl create cluster -f - --kubeconfig "$KUBECONFIG"; }
    connect() {
      aws eks update-kubeconfig --name "$name" --region "$region" --kubeconfig "$KUBECONFIG"
      kubectl apply -f - <<'YAML'
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: pv-check}
provisioner: ebs.csi.aws.com
parameters: {type: gp3}
reclaimPolicy: Delete
volumeBindingMode: WaitForFirstConsumer
YAML
    }
    delete() { eksctl delete cluster --name "$name" --region "$region" --disable-nodegroup-eviction --wait; }
    ready=ACTIVE
    ;;
  *) stop "Usage: $0 gke|eks [delete]" ;;
esac

mkdir -p "$work"
export KUBECONFIG="$work/$cloud.kubeconfig"   # yours stays as it is

take_down() {
  local left
  left=$(state) || left=unknown
  [ -n "$left" ] || { echo "No cluster is left."; return; }
  echo "Deleting the cluster. This takes up to 15 minutes. Leave the window open."
  # Its volumes are deleted from inside. After the cluster is gone nobody does it.
  if kubectl get namespace pv-check-gate >/dev/null 2>&1; then
    kubectl delete validatingwebhookconfiguration pv-workload-gate --ignore-not-found || true
    kubectl delete namespace pv-check-{gate,jobs,agents,outside,vault} --ignore-not-found --timeout=200s || true
  fi
  if delete; then
    echo "The cluster is deleted."
  else
    echo "THE CLUSTER MAY STILL BE THERE AND COST MONEY. Run: $0 $cloud delete"
    return 1
  fi
}

now=$(state)
if [ "$todo" = delete ]; then
  [ -n "$now" ] || stop "There is no cluster $name in $where."
  take_down
  exit
fi
[ "$todo" = check ] || stop "Usage: $0 gke|eks [delete]"

if [ -z "$now" ]; then
  echo "This makes a Kubernetes cluster called $name with two machines in"
  echo "  $where"
  echo "You pay for it until it is deleted, which this script does at the end. If the"
  echo "window closes before that: $0 $cloud delete"
  printf 'Type yes to go on: '
  read -r answer
  [ "$answer" = yes ] || stop "Nothing was made."
elif [ "$now" != "$ready" ]; then
  stop "The cluster $name is $now. Wait, or: $0 $cloud delete"
fi

finish() {
  code=$?
  trap - EXIT
  if [ -n "${KEEP:-}" ]; then
    echo "The cluster stays, and costs money. When you are done: $0 $cloud delete"
  else
    take_down || code=1
  fi
  exit "$code"
}
trap finish EXIT
[ -n "$now" ] || create
connect
uv run --locked --extra dev python -m proof.workload_gate.cloud \
  --context "$(kubectl config current-context)" --report "$work/$cloud-report.json" "${options[@]}"
