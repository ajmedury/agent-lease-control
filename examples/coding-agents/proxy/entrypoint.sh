#!/usr/bin/env bash
set -euo pipefail
rm -f /tmp/dogwood.sock /tmp/http.sock
agent-dogwood-local serve /tmp/dogwood.sock &
python /proxy/coding_proxy.py &
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
wait -n
