# OpenShell spike: Dogwood as supervisor middleware

Throwaway code from the spike of 2026-12-16. It is not part of the control plane, has no tests, and is not built by `pilot/Dockerfile`. Results and limits are in [`docs/openshell-spike-findings.md`](../../docs/openshell-spike-findings.md).

The runs used Agent Runtime worker and Guardrail Proxy mock-broker images (`agent-runtime-agent:local`, `agent-runtime-broker:local`) built from repositories that are not public. Without equivalents for those two images the stages cannot be rerun; the middleware itself builds from this repository.

Everything here was run against OpenShell v0.1.13 (commit `507c41f`) on a single-node kind cluster with Calico. The middleware runs **without caller authentication** and must not be used outside a disposable local cluster.

## Files

| File | Purpose |
| --- | --- |
| `server.py`, `Dockerfile`, `k8s.yaml` | The middleware: a gRPC service that wraps `agent-dogwood-local serve` and answers OpenShell's HTTP request hook |
| `broker.dw` | Example Dogwood policy for agent `acme/a` |
| `make-policy.py` | Attaches the middleware, an agent identity and a Dogwood source to an OpenShell sandbox policy |
| `openshell-values.yaml` | Helm values: sandbox namespace and the middleware registration |
| `openshell-values-relay-local.yaml` | Helm values: agent trace relay to the local sink |
| `openshell-values-langfuse.yaml` | Helm values: agent trace relay to Langfuse Cloud (US), auth header from a Secret |
| `kind.yaml` | kind cluster config with the default CNI disabled |
| `policies/` | Sandbox policies used in the runs: the Runtime policy with `version: 1`, and the stage 3 allow and deny-all pair |
| `recorder.yaml` | Recording provider that logs each call it receives (stage 3) |
| `lease.py` | Stand-in lease controller: creates a sandbox, revokes it one of three ways, counts calls after revocation |
| `idempotency.py` | Calls `CreateSandbox` over gRPC three times with one `request_id` |
| `litellm.yaml`, `litellm-profile.yaml` | LiteLLM with one mock route, and its OpenShell provider profile (stage 4) |
| `otlp-sink.yaml` | Local OTLP receiver that decodes and logs what the trace relay forwards |
| `Dockerfile.otel-worker`, `traced-call.py` | Worker image with the OTLP exporter added, and a workload that makes one traced LiteLLM call |
| `probes/` | Small workloads run inside sandboxes: policy probe, `mean` calls, the fail-closed pair, and the key check |

## Rebuilding the environment

These are the steps the spike followed, not a tested script. Use a dedicated kubeconfig, and pass the kind context to every Helm and kubectl command so nothing here can land on another cluster. The commands below name `kind-openshell-spike` literally; change it if the cluster is named differently.

1. Create the cluster and install Calico 3.30.3:
   `kind create cluster --name openshell-spike --config kind.yaml`
2. Install the Agent Sandbox controller from the `kubernetes-sigs/agent-sandbox` release manifest. OpenShell's Kubernetes setup guide names the supported version; the spike did not record which one it installed.
3. Install the gateway:
   `helm --kube-context kind-openshell-spike install openshell oci://quay.io/ai-openshell/charts/openshell --version 0.1.13 -n openshell --create-namespace -f openshell-values.yaml`
4. Create a Secret named `openshell-client-tls` in `agent-runtime-sandboxes` holding only the gateway's `ca.crt`. Without it the supervisor Pod never starts.
5. Build and load the middleware, then apply it:
   `docker build --build-context dogwood=../../dogwood-local -t dogwood-middleware:spike .`
   `kind load docker-image dogwood-middleware:spike --name openshell-spike`
   `kubectl --context kind-openshell-spike apply -f k8s.yaml`
6. Build the Agent Runtime worker and mock broker images from their own repositories (not public), load them, and install the mock broker with Guardrail Proxy's OpenShell overlay.
7. Port-forward `svc/openshell` and register the gateway with the CLI using the client certificate from the chart's Secret. The port-forward must be restarted after every `helm upgrade`.

## Running the stages

The `openshell` commands name the gateway registration `spike` and workspace `default`, as `lease.py` does. The kube context does not scope the OpenShell CLI, so do not rely on its active gateway.

Stage 2, with the middleware attached for one agent:

```sh
python make-policy.py policies/base.yaml broker.dw acme/a /tmp/policy-a.yaml
openshell sandbox create --gateway spike --workspace default \
  --from agent-runtime-agent:local --policy /tmp/policy-a.yaml \
  --env BROKER_URL=http://runtime-broker.agent-runtime-local.svc.cluster.local:8080 \
  --no-keep --no-tty -- /usr/local/bin/python3.12 -c "$(cat probes/mean.py)" 3=allow 4=deny
```

Each trailing argument is a value count and the outcome to expect. With `broker.dw` capping `mean` at three values, 3 values must be allowed and 4 must be denied by the middleware as `dogwood_deny`. The probe exits non-zero on any mismatch, and with no arguments. For an agent the policy does not cover, pass `3=deny 4=deny`. `probes/twice.py` checks the fail-closed case the same way: stop the middleware within 35 seconds of its first call; exit 1 means the call got through, exit 2 that the run was inconclusive. Both probes were rewritten after the spike to check their own results, and were tested against a fake broker only.

Stage 3, after `kubectl --context kind-openshell-spike apply -f recorder.yaml`:

```sh
python lease.py delete lease-a policies/lease-allow.yaml --context kind-openshell-spike --lease 15
python lease.py policy lease-b policies/lease-allow.yaml --context kind-openshell-spike --deny-policy policies/lease-deny.yaml
python lease.py pod    lease-c policies/lease-allow.yaml --context kind-openshell-spike
```

`--context` is required and is used for every kubectl call, including the Pod delete. The name is a prefix of at most 10 characters: each run adds a random suffix, so no two runs share a sandbox name, and each tags its recorder calls uniquely and deletes its sandbox when it finishes. Pod mode deletes the workload Pod with a UID precondition. The script reads the recorder Pod's clock first and reports the offset it used; a call is counted as after revocation whenever the uncertainty allows it. A run is reported as inconclusive, not as zero, if the workload had stopped calling before revocation or the recorder restarted during the run.

Stage 4. `litellm.yaml` uses `imagePullPolicy: Never`, so load the image into the node first. The image is multi-architecture and `kind load docker-image` fails on it, so export one platform (use `linux/amd64` on an x86 host):

```sh
docker pull ghcr.io/berriai/litellm-gateway:v1.108.16
docker save --platform linux/arm64 ghcr.io/berriai/litellm-gateway:v1.108.16 -o /tmp/litellm.tar
kind load image-archive /tmp/litellm.tar --name openshell-spike
```

Then:

```sh
kubectl --context kind-openshell-spike create namespace litellm
kubectl --context kind-openshell-spike -n litellm create secret generic litellm-master-key --from-literal=key="sk-spike-$(openssl rand -hex 24)"
kubectl --context kind-openshell-spike apply -f litellm.yaml
openshell profile import --gateway spike --workspace default -f litellm-profile.yaml
# then, on the same gateway and workspace, create provider "litellm" of type
# litellm-spike with LITELLM_API_KEY set from that Secret
```

Then point the gateway's agent trace relay at a collector. For the local sink, with the base values first:

```sh
docker build -f Dockerfile.otel-worker -t agent-runtime-agent:otel .
kind load docker-image agent-runtime-agent:otel --name openshell-spike
kubectl --context kind-openshell-spike apply -f otlp-sink.yaml
helm --kube-context kind-openshell-spike upgrade openshell oci://quay.io/ai-openshell/charts/openshell \
  --version 0.1.13 -n openshell -f openshell-values.yaml -f openshell-values-relay-local.yaml
```

The upgrade restarts the gateway, so restart the port-forward. Run `traced-call.py` in a sandbox made from the `Dockerfile.otel-worker` image with the `litellm` provider attached, then read the sink's log. The sink runs on the same image, for its OTLP definitions, and logs resource attributes and span attributes separately: find the span by the trace ID `traced-call.py` prints, and check that `resource_attributes` has exactly one `openshell.sandbox.id` entry, holding the sandbox's real ID and not `spoofed-by-agent`. Attributes are logged as key and value pairs so a repeated key stays visible, and an export the sink cannot decode is refused with a 400. The sink used in the spike logged printable strings only; this decoding version was tested with a direct export, not through the relay. For Langfuse Cloud use `openshell-values-langfuse.yaml` in place of the local file.

For Langfuse Cloud, create the `langfuse-otlp-headers` Secret in the gateway namespace yourself, from an interactive terminal, with one key `headers` holding `authorization=Basic <base64 of public:secret>`. Keep the keys out of shell history, values files and Git.

The replay check, `idempotency.py`, needs OpenShell's gateway client stubs, which the spike image does not contain. Generate them from the pinned revision's `proto/` directory and run the script inside the spike image, which has `grpcio-tools`. With the gateway port-forwarded to 18080 and the CLI's client certificate directory for the `spike` gateway in `$certs`:

```sh
git clone --filter=blob:none https://github.com/ai-openshell/openshell /tmp/openshell
git -C /tmp/openshell checkout 507c41feb1b83f442d6c0691181c4423e0783e71
docker run --rm --user "$(id -u):$(id -g)" \
  -v /tmp/openshell/proto:/proto:ro -v "$PWD/idempotency.py":/work/idempotency.py:ro \
  -v "$certs":/certs:ro --entrypoint sh dogwood-middleware:spike -c \
  'mkdir /tmp/stubs && python -m grpc_tools.protoc -I/proto --python_out=/tmp/stubs --grpc_python_out=/tmp/stubs /proto/*.proto \
   && PYTHONPATH=/tmp/stubs python /work/idempotency.py host.docker.internal:18080 /certs'
```

This command was run on OrbStack only. `--user` runs the client as you, so it can read an owner-only client key without loosening its permissions, and `host.docker.internal` is how a container reaches the host's loopback port-forward on Docker Desktop and OrbStack. On rootful Linux Docker Engine without user-namespace remapping, that name does not exist and the port-forward listens on loopback only, so add `--network host` and use `localhost:18080` as the target; do not bind the port-forward to other interfaces. That variant was not run. No recipe was worked out for other setups, and two separate things break there. User IDs: under rootless Docker or a daemon with `userns-remap`, the process still has the ID given to `--user` inside the container, but that ID maps to a different user on the host, one that may not own the mounted client key. So the key can be unreadable even though `id -u` inside the container shows the number you passed. Networking: rootless Docker runs in its own network namespace, so `--network host` does not reach your loopback, and Docker does not allow `--network host` together with a remapped user namespace.

The stub generation and imports were checked in the spike image; the call to a gateway was last run during the spike itself. The script prints a candidate sandbox name and a request ID before it calls the gateway. Once it prints `created sandbox NAME`, that sandbox is this run's and is left running, so delete it afterwards. If the first create is not confirmed, the script stops and names nothing for deletion: a sandbox under that name is this run's only if its command ends with the printed request ID.

## Known shortcuts

- `allow_insecure_transport: true`: the middleware does not verify its caller.
- `grpcio` and `grpcio-tools` are unpinned in the `Dockerfile`.
- The chat request body is not inspected. The token limit comes from sandbox config, and the argument count is fixed at 1 although the broker counts one argument per message, so a longer conversation is decided as if it had one message.
- Only `POST /tools/mean` and `POST /model/{alias}/converse` are mapped; every other request through the middleware is denied.
- `lease.py` and `idempotency.py` assume the spike's gateway name, namespaces and port.
- `lease.py` has no control workload. It reports that no call reached the recorder after revocation, and checks that the recorder stayed up, but it cannot tell revocation from another failure on the path, such as the middleware stopping at the same moment. A second sandbox left on the allow policy, with its own tag, would close that gap.
- The fixes made after review were not rerun in a cluster, which was already torn down: explicit kube context, per-run recorder tags, clock-offset handling and sandbox cleanup in `lease.py`, the reworked probes, validation moved off the request path in `server.py`, and the commands above. They were syntax-checked, and the middleware's config checks and the key probe's failure path were exercised locally. The kubectl parts of `lease.py` (recorder identity, clock offset, call counting, the Pod watch with a transient second Pod, and the UID-guarded Pod delete) were then run against a separate throwaway kind cluster with the recorder deployed; its OpenShell calls were not, so no stage 3 scenario has been rerun end to end.
