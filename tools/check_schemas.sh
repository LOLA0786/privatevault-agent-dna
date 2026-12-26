#!/usr/bin/env bash
# Checks manifests against the schemas of Kubernetes, with kubeconform.
#
#   tools/check_schemas.sh FILE...
#
# The schemas come over the network. A download that fails is tried again, and a
# manifest that is wrong is not. KUBECONFORM names a copy that is already here.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ -z "${KUBECONFORM:-}" ]; then
  curl -sSfL --retry 5 --retry-all-errors -o "$work/kubeconform.tar.gz" \
    https://github.com/yannh/kubeconform/releases/download/v0.6.7/kubeconform-linux-amd64.tar.gz
  echo "95f14e87aa28c09d5941f11bd024c1d02fdc0303ccaa23f61cef67bc92619d73  $work/kubeconform.tar.gz" \
    | sha256sum --check --quiet
  tar xzf "$work/kubeconform.tar.gz" -C "$work" kubeconform
  KUBECONFORM=$work/kubeconform
fi
mkdir "$work/schemas"   # what arrived stays for the next try
for try in 1 2 3 4 5; do
  if said=$("$KUBECONFORM" -strict -summary -cache "$work/schemas" \
    -kubernetes-version 1.31.0 "$@" 2>&1); then
    echo "$said"
    exit 0
  fi
  echo "$said"
  # "Errors" with nothing invalid: a schema did not arrive.
  grep -q "Invalid: 0, Errors: [1-9]" <<<"$said" || exit 1
  [ "$try" = 5 ] || { echo "Trying again"; sleep "${WAIT:-$((try * 10))}"; }
done
exit 1
