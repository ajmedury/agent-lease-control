#!/usr/bin/env bash
set -euo pipefail
cd /broker
agent-dogwood-local serve /tmp/dogwood.sock &
engine=$!
if [[ ${MEETING_HUD_DISPOSABLE_FIXTURE:-0} == 1 ]]; then
  PYTHONPATH=/broker python /run/lifecycle/serve_recording.py \
    --counter /tmp/search-count --outcome "${MEETING_HUD_SEARCH_OUTCOME:-success}" &
else
  python serve.py &
fi
broker=$!
trap 'kill "$engine" "$broker" 2>/dev/null || true; wait || true' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
wait -n "$engine" "$broker"
