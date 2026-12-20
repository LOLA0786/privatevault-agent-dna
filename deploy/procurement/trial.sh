#!/usr/bin/env bash
# A throwaway secure-profile trial. No host port, external runtime network or persisted keys.
set -euo pipefail
umask 077
out="$1"
if [[ -e "$out" || -L "$out" ]]; then
  echo "Use a new evidence directory" >&2
  exit 2
fi
start=$SECONDS
scratch=$(mktemp -d)
cleanup() {
  if [[ -s "$scratch/id" ]]; then
    docker rm -fv "$(cat "$scratch/id")" >/dev/null
  fi
  rm -f "$scratch/id"
  rmdir "$scratch"
}
trap cleanup EXIT
image="${PV_TRIAL_IMAGE:-}"
if [[ -z "$image" ]]; then
  image=$(docker build --quiet .)
fi
docker run --pull=never --cidfile "$scratch/id" -i --network none --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --cap-drop ALL --security-opt no-new-privileges \
  --no-healthcheck "$image" python - /data/evidence <deploy/procurement/trial.py
docker cp "$(cat "$scratch/id"):/data/evidence" "$out"
test -s "$out/evidence.json"
printf 'Trial command ran for %d seconds. Inspect %s/evidence.json\n' "$((SECONDS-start))" "$out"
