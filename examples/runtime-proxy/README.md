# Agent Runtime and Guardrail Proxy

Run this example from the repository root on a Mac with OrbStack started, Docker Buildx, kind, kubectl, OpenSSL with `req -addext`, and Python 3.13. Allow time for the initial Rust image builds and for the original worker passport to expire. The gateway uses loopback port 18443. If the port is occupied, the runner prints a retry command with an available port. Paste it from the repository root in the same terminal.

Use Homebrew to install any missing prerequisites. Skip the first command if OrbStack is already installed.

```sh
brew install --cask orbstack
brew install python@3.13 kind kubectl openssl@3
```

Start OrbStack with `open -a OrbStack`. Once its Docker engine is ready, run these commands from the repository root.

```sh
docker --context orbstack info
docker --context orbstack buildx version
export PATH="$(brew --prefix openssl@3)/bin:$PATH"
"$(brew --prefix python@3.13)/bin/python3.13" -m venv .venv
. .venv/bin/activate
python -m pip install -r pilot/gateway/requirements.txt
./examples/runtime-proxy/run.sh
```

Use any installed Python 3.13 interpreter to create `.venv` if it was
installed outside Homebrew. For a Docker or Buildx setup failure, see the
[repository quickstart](../../README.md#run-the-booking-bot-example).

The runner builds the included Runtime worker and Guardrail Proxy alongside the gateway, Rust controller and Dogwood policy engine. It downloads build dependencies, container images and Calico, then creates a uniquely named kind cluster, kubeconfig, local DynamoDB table, signing keys and certificates. It deletes the cluster, kubeconfig and run-specific image tags on exit. Docker may retain build cache.

1. The client reserves a worker through FastAPI. Kubernetes provides the worker identity and Rust reconciles its Pod, grant and mounted passport.
2. The client sends a signed synthetic investigation. Runtime calls Guardrail Proxy over TLS. The proxy validates the passport and grant, evaluates policy and calls the local recording provider. The client checks the returned finding, citations and request identifiers against dispatch records.
3. The runner exercises a permitted search, a denied search and an expired passport's successor. It verifies that the same Pod uses its renewal for one model call after the original expires. It checks that replay after Pod replacement and run revocation yields a denial with zero additional upstream dispatches.

Look for `PASS Dogwood denial` with the broker HTTP 403 and counters for
search POSTs, adapter entries, and model attempts. The runner announces how
long it will wait for the original passport to expire before checking renewal.

The provider and search adapter use fixtures. The example uses real Kubernetes, FastAPI, Rust, Agent Runtime and Guardrail Proxy. Booking Bot remains a separate restart and customer-isolation example.

### Slow cluster networking startup

A fresh kind node downloads Calico images before its network is ready. The
runner gives the `calico-node` DaemonSet **900 seconds (15 minutes)** from
the start of its rollout wait. It then waits up to 120 seconds for CoreDNS.
On a slow connection, give the Calico rollout more time:

```sh
CALICO_ROLLOUT_TIMEOUT_SECONDS=1800 ./examples/runtime-proxy/run.sh
```

The override accepts whole seconds from 1 to 3600. The runner prints the
target, effective timeout and elapsed rollout time. If networking fails,
it prints Calico and CoreDNS Pod readiness, init and regular container
waiting reasons, and recent `kube-system` events before deleting the cluster. Image pulls
have their own section so repeated readiness warnings cannot hide them.
`Pulling` without a later `Pulled` event for the same image suggests the
download was still in progress. `ErrImagePull` or `ImagePullBackOff` calls
for checking registry connectivity from OrbStack. If the images were pulled
and the containers remain unready, check the readiness events for the
networking error. Retry after addressing the reported cause.

Keep the Mac awake during the run. If startup logs show Kubernetes watch
disconnects or a canceled image pull after the Mac sleeps, retry while
preventing idle sleep for the duration of the command:

```sh
caffeinate -i ./examples/runtime-proxy/run.sh
```

### Source revisions

| Component | Revision |
| --- | --- |
| Control plane and integration fixtures | `2220101aa719c1003016f965790b83e15ef2b822` |
| Agent Runtime worker | `d17d818ab0cc37bc0a6387390fbe06d65445ae6f` |
| Guardrail Proxy and recording search adapter | `19065b19c80bd67da5683f7812f9a723e286edf5` |

Both demos passed from a fresh Apple Silicon checkout at `dcdd46e` using Python 3.13.18 and kind 0.31.0. Homebrew may install newer patch or tool versions. Docker reused cached layers during that run.
