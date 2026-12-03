#!/usr/bin/env bash
set -euo pipefail

example=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$example/../.." && pwd)
dynamo=amazon/dynamodb-local:2.6.1@sha256:1856c05cc66a0e49dc1099e483ad2851477eeebe2135250ac11a1d1227db54b1
for tool in docker mktemp tar; do
  command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool" >&2; exit 2; }
done
source "$root/examples/docker-preflight.sh"
context=${DOCKER_CONTEXT:-orbstack}
check_docker "$context" || exit 2
docker=(docker --context "$context")
"${docker[@]}" buildx version >/dev/null || { echo "Install Docker Buildx." >&2; exit 2; }

umask 077
work=$(mktemp -d)
run="booking-walk-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
image="$run:demo"
network_created=0
image_built=0
wait_pid=

cleanup() {
  local status=$? failed=0 remaining
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n $wait_pid ]]; then
    kill "$wait_pid" 2>/dev/null || true
    wait "$wait_pid" 2>/dev/null || true
  fi
  if (( network_created )); then
    local name
    for name in "$run-demo" "$run-store"; do
      if ! remaining=$("${docker[@]}" ps -aq --filter "label=booking.walk.demo=$run" --filter "name=^/$name$"); then
        failed=1
      elif [[ -n $remaining ]]; then
        "${docker[@]}" rm -fv "$remaining" >/dev/null || failed=1
      fi
    done
    "${docker[@]}" network rm "$run" >/dev/null || failed=1
    if "${docker[@]}" network inspect "$run" >/dev/null 2>&1; then
      failed=1
    fi
    if ! remaining=$("${docker[@]}" ps -aq --filter "label=booking.walk.demo=$run") || [[ -n $remaining ]]; then
      failed=1
    fi
  fi
  if (( image_built )); then
    "${docker[@]}" image rm "$image" >/dev/null || failed=1
    if "${docker[@]}" image inspect "$image" >/dev/null 2>&1; then
      failed=1
    fi
  fi
  rm -rf -- "$work" || failed=1
  [[ ! -e $work ]] || failed=1
  local demo=PASS cleanup_result=PASS
  (( status == 0 )) || demo=FAIL
  if (( failed )); then
    cleanup_result=FAIL
    (( status != 0 )) || status=1
  fi
  printf '%s: Demo %s · Cleanup %s\n' "$run" "$demo" "$cleanup_result"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

cat "$root/pilot/Dockerfile" "$example/Dockerfile.stage" > "$work/Dockerfile"
tar -cf - -C "$work" Dockerfile -C "$root" pilot dogwood-local test/fastapi-rust examples/booking-bot | \
  "${docker[@]}" build --progress=plain --pull --target booking-demo -t "$image" -f Dockerfile - >&2
image_built=1
"${docker[@]}" pull "$dynamo" >&2
"${docker[@]}" network create --internal "$run" >/dev/null
network_created=1
"${docker[@]}" run -d --name "$run-store" --network "$run" --network-alias store \
  --label "booking.walk.demo=$run" "$dynamo" -jar DynamoDBLocal.jar -inMemory -sharedDb >/dev/null
"${docker[@]}" run -d --init --name "$run-demo" --network "$run" \
  --label "booking.walk.demo=$run" --env "BOOKING_DEMO_FAIL=${BOOKING_DEMO_FAIL:-0}" "$image" >/dev/null
"${docker[@]}" wait "$run-demo" > "$work/status" &
wait_pid=$!
wait "$wait_pid"
wait_pid=
status=$(cat "$work/status")
"${docker[@]}" logs "$run-demo"
exit "$status"
