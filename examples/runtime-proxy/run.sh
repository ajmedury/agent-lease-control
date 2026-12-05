#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export DOCKER_CONTEXT=${DOCKER_CONTEXT:-orbstack}
source examples/docker-preflight.sh
kind_bin=${KIND_BIN:-kind}
calico_timeout=${CALICO_ROLLOUT_TIMEOUT_SECONDS-900}
failed=0
if ! [[ $calico_timeout =~ ^[1-9][0-9]{0,3}$ ]] || (( calico_timeout > 3600 )); then
  echo 'CALICO_ROLLOUT_TIMEOUT_SECONDS must be a whole number from 1 to 3600.' >&2
  failed=1
fi
missing() {
  if ! command -v "$1" >/dev/null; then
    printf 'Missing prerequisite: %s. %s\n' "$1" "$2" >&2
    failed=1
  fi
}
missing docker 'Start OrbStack and enable its Docker CLI tools.'
missing "$kind_bin" 'Install kind, for example with brew install kind.'
missing kubectl 'Install kubectl, for example with brew install kubectl.'
missing openssl 'Install openssl@3 and put its bin directory on PATH.'
missing python 'Activate the Python 3.13 virtual environment from the README.'
if command -v docker >/dev/null; then
  check_docker "$DOCKER_CONTEXT" || failed=1
  docker --context "$DOCKER_CONTEXT" buildx version >/dev/null 2>&1 || { echo "Docker Buildx is unavailable. Install the Buildx plugin and check docker buildx version." >&2; failed=1; }
fi
if command -v openssl >/dev/null; then
  help=$(openssl req -help 2>&1) || true
  [[ $help == *-addext* ]] || { echo "OpenSSL req must support -addext. Put Homebrew openssl@3/bin ahead of macOS OpenSSL on PATH." >&2; failed=1; }
fi
if command -v python >/dev/null; then
  python -c 'import sys; sys.exit(sys.version_info[:2] != (3, 13))' ||
    { echo "Activate a Python 3.13 virtual environment." >&2; failed=1; }
  python -c 'import httpx, cryptography' 2>/dev/null ||
    { echo "Install dependencies in the active environment with python -m pip install -r pilot/gateway/requirements.txt." >&2; failed=1; }
  python - "${PILOT_FIXTURE_PORT:-18443}" <<'PYPORT' || failed=1
import errno
import socket
import sys

try:
    port = int(sys.argv[1])
    if not 1 <= port <= 65535:
        raise ValueError("expected a port from 1 to 65535")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", port))
except (ValueError, OSError) as exc:
    print(f"Gateway port {sys.argv[1]} unavailable: {exc}.", file=sys.stderr)
    if isinstance(exc, OSError) and exc.errno == errno.EADDRINUSE:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            retry_port = probe.getsockname()[1]
        print("Retry from the repository root:", file=sys.stderr)
        sys.exit(f"PILOT_FIXTURE_PORT={retry_port} ./examples/runtime-proxy/run.sh")
    sys.exit("Set PILOT_FIXTURE_PORT to a free port.")
PYPORT
fi
(( failed == 0 )) || exit 2
dir=$(mktemp -d)
cluster="acp-rust-$(basename "$dir" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
export KUBECONFIG="$dir/kubeconfig"
export PILOT_KUBE_CONTEXT="kind-$cluster"
workload_images=()
networking_ready=0

networking_diagnostics() {
  local events
  local kube=(kubectl --context "$PILOT_KUBE_CONTEXT" --request-timeout=4s -n kube-system)
  printf '\nKubernetes networking diagnostics (kube-system)\n' >&2
  "${kube[@]}" get pods --chunk-size=0 -l 'k8s-app in (calico-node,calico-kube-controllers,kube-dns)' \
    -o 'custom-columns=POD:.metadata.name,PHASE:.status.phase,READY:.status.containerStatuses[*].ready,INIT_WAITING:.status.initContainerStatuses[*].state.waiting.reason,WAITING:.status.containerStatuses[*].state.waiting.reason' >&2 ||
    echo 'Could not read networking Pod status.' >&2
  if events=$("${kube[@]}" get events --chunk-size=0 --field-selector involvedObject.kind=Pod \
    --sort-by=.metadata.creationTimestamp --no-headers \
    -o 'custom-columns=TIME:.metadata.creationTimestamp,TYPE:.type,REASON:.reason,POD:.involvedObject.name,MESSAGE:.message'); then
    echo 'Recent Calico and CoreDNS image-pull events:' >&2
    printf '%s\n' "$events" |
      awk '$4 ~ /^(calico-node-|calico-kube-controllers-|coredns-)/ &&
           ($3 ~ /^(Pulling|Pulled)$/ || ($3 ~ /^(Failed|BackOff)$/ && tolower($0) ~ /image/))' |
      tail -n 10 >&2
    echo 'Recent Calico and CoreDNS readiness warnings:' >&2
    printf '%s\n' "$events" |
      awk '$4 ~ /^(calico-node-|calico-kube-controllers-|coredns-)/ && $2 == "Warning"' |
      tail -n 6 >&2
  else
    echo 'Could not read networking events.' >&2
  fi
}

wait_for_networking() {
  local target=$1 timeout=$2 started=$SECONDS status
  printf 'Waiting for %s in kube-system (timeout %ss).\n' "$target" "$timeout"
  if kubectl --context "$PILOT_KUBE_CONTEXT" -n kube-system rollout status "$target" --timeout="${timeout}s"; then
    printf '%s ready after %ss.\n' "$target" "$((SECONDS - started))"
  else
    status=$?
    printf '%s failed after %ss (timeout %ss, exit %s).\n' "$target" "$((SECONDS - started))" "$timeout" "$status" >&2
    return "$status"
  fi
}

cleanup() {
  local status=$? nodes volume cleanup_failed=0
  local node_volumes=()
  if docker inspect "$cluster-control-plane" >/dev/null 2>&1; then
    while IFS= read -r volume; do
      [[ -z $volume ]] || node_volumes+=("$volume")
    done < <(docker inspect --format '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$cluster-control-plane")
    if (( status != 0 && networking_ready == 0 )); then
      networking_diagnostics
    elif (( status != 0 )); then
      # Capture only typed metadata. Pod logs, object bodies, messages and Secrets can carry workload data.
      kubectl --context "$PILOT_KUBE_CONTEXT" --request-timeout=4s -n acp-rust-local get pods \
        -o 'custom-columns=NAME:.metadata.name,UID:.metadata.uid,READY:.status.containerStatuses[*].ready,REASON:.status.containerStatuses[*].state.waiting.reason' >&2 || true
      kubectl --context "$PILOT_KUBE_CONTEXT" --request-timeout=4s -n acp-rust-local get svc,endpoints \
        -o 'custom-columns=KIND:.kind,NAME:.metadata.name,POD:.subsets[*].addresses[*].targetRef.uid' >&2 || true
      kubectl --context "$PILOT_KUBE_CONTEXT" --request-timeout=4s -n acp-rust-local get events \
        --field-selector type=Warning -o 'custom-columns=OBJECT:.involvedObject.name,REASON:.reason' >&2 || true
    fi
  fi
  "$kind_bin" delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" || cleanup_failed=1
  if (( ${#node_volumes[@]} )); then
    for volume in "${node_volumes[@]}"; do
      if docker volume inspect "$volume" >/dev/null 2>&1; then
        printf 'Disposable kind backing volume still present: %s\n' "$volume" >&2
        cleanup_failed=1
      fi
    done
  fi
  if (( ${#workload_images[@]} )); then
    docker image rm "${workload_images[@]}" >/dev/null || cleanup_failed=1
  fi
  rm -rf -- "$dir" || cleanup_failed=1
  if nodes=$(docker ps -aq --filter "label=io.x-k8s.kind.cluster=$cluster") &&
     [[ -z $nodes && ! -e $KUBECONFIG ]]; then
    printf 'Cleanup verified: no kind node for %s and no kubeconfig at %s\n' "$cluster" "$KUBECONFIG"
  else
    printf 'Cleanup verification failed for %s (%s)\n' "$cluster" "$KUBECONFIG" >&2
    cleanup_failed=1
  fi
  if (( status == 0 && cleanup_failed != 0 )); then
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$dir/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 192.168.0.0/16
YAML
"$kind_bin" create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --config "$dir/kind.yaml"
kubectl --context "$PILOT_KUBE_CONTEXT" apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.30.3/manifests/calico.yaml
wait_for_networking daemonset/calico-node "$calico_timeout"
wait_for_networking deployment/coredns 120
networking_ready=1
build_image() {
  local target=$1 image=$2
  shift 2
  if [[ -n ${PILOT_BUILD_CA:-} ]]; then
    set -- "$@" --secret "id=build_ca,src=$PILOT_BUILD_CA"
  fi
  docker build "$@" -f pilot/Dockerfile --target "$target" -t "$image" .
}
  tag=$cluster
  workload_images+=("acp-rust-lifecycle:$tag" "acp-fastapi-gateway:$tag")
build_image lifecycle "acp-rust-lifecycle:$tag"
build_image gateway "acp-fastapi-gateway:$tag"
# Exercise the actual image user, including when the source archive was extracted under umask 077.
docker run --rm --entrypoint python "acp-fastapi-gateway:$tag" -c '
import os
from pathlib import Path
assert os.geteuid() == 1000
for name in ("server.py", "managed_sidecar.py"):
    compile(Path(name).read_bytes(), name, "exec")
'
"$kind_bin" load docker-image --name "$cluster" "acp-rust-lifecycle:$tag" "acp-fastapi-gateway:$tag"
  for image in acp-rust-lifecycle acp-fastapi-gateway; do
    docker exec "$cluster-control-plane" ctr -n k8s.io images tag "docker.io/library/$image:$tag" "docker.io/library/$image:dev"
  done
  # Use the target digest in the node's own content store (not the host config ID).
  load_workload_image() {
    local tag=$1 node="$cluster-control-plane" ref="docker.io/library/${1%:*}" digest
    "$kind_bin" load docker-image --name "$cluster" "$tag" >&2 || return 1
    digest=$(docker exec "$node" ctr -n k8s.io images ls | python -c '
import sys
rows = [line.split() for line in sys.stdin if line.split()[:1] == [sys.argv[1]]]
if len(rows) != 1:
    sys.exit("Missing unique image in the kind content store")
print(rows[0][2])
' "docker.io/library/$tag") || return 1
    [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    ref="$ref@$digest"
    docker exec "$node" ctr -n k8s.io images tag --force "docker.io/library/$tag" "$ref" >&2 || return 1
    docker exec "$node" crictl inspecti "$ref" >/dev/null || return 1
    printf '%s\n' "$ref"
  }

example=examples/runtime-proxy
runtime_tag="alc-runtime:$cluster"
broker_tag="alc-proxy:$cluster"
docker build -f "$example/runtime/Dockerfile.meeting-hud" -t "$runtime_tag" "$example/runtime"
workload_images+=("$runtime_tag")
mkdir "$dir/broker"
cp -R "$example/proxy" dogwood-local "$dir/broker/"
cp deploy/dogwood-kind-broker.sh "$dir/broker/lifecycle-broker"
docker build -f deploy/dogwood-kind.Dockerfile --target node-free-broker -t "$broker_tag" "$dir/broker"
workload_images+=("$broker_tag")
PILOT_HUD_RUNTIME_IMAGE=$(load_workload_image "$runtime_tag")
PILOT_HUD_BROKER_IMAGE=$(load_workload_image "$broker_tag")
export PILOT_HUD_RUNTIME_IMAGE PILOT_HUD_BROKER_IMAGE
python -B test/fastapi-rust/cluster_demo.py
