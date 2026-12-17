# OpenShell spike: findings

Status: spike completed on 2026-12-16. Four local stages passed. Nothing here is merged into the control plane, and no decision to adopt OpenShell has been made. Kata isolation was deferred and is untested.

The spike ran against Agent Runtime worker and Guardrail Proxy mock-broker images built from repositories that are not public, so it cannot be reproduced from this repository alone. The code is published as a record of what was run.

The spike asked one question: can a leased worker run entirely on [OpenShell](https://github.com/ai-openshell/openshell), with Dogwood deciding tool calls in the supervisor, and still keep the guarantees this repository's demo proves today?

Short answer: yes for the controller's Pod management, the sandbox, and the enforcement half of Guardrail Proxy. Leases, the semantic tool policy, and every workload API stay ours.

Labels used below:

- **Measured** — observed in the spike cluster on 2026-12-16.
- **Read** — taken from OpenShell's docs or API definitions at commit `507c41f` (v0.1.13), not exercised.
- **Inferred** — a conclusion of mine that the evidence supports but does not prove.

## What OpenShell is today

All **Read**.

- The project moved from `NVIDIA/OpenShell` to `ai-openshell/openshell` under vendor-neutral governance. It is Apache-2.0 and ships a stable release roughly weekly; v0.1.13 was published on 2026-12-16.
- A **gateway** is the control plane. A **compute driver** provisions each sandbox. A **supervisor** sits on the trusted side of the sandbox boundary, checks every connection and HTTP request against policy, and injects credentials. The workload's only network path is through the supervisor.
- The stable policy is YAML evaluated by a built-in Rego engine. Cedar policies exist only in development builds, and their principal is a fixed placeholder, so per-agent Cedar rules are not possible yet.
- The Kubernetes driver requires the `kubernetes-sigs/agent-sandbox` controller and a CNI that enforces NetworkPolicy. Kata is supported only as an operator-installed `RuntimeClass`. OpenShell's own MicroVM driver is single-host.
- The default is one supervisor Pod per sandbox. A shared supervisor pool is marked experimental.
- The agent holds no credential. The supervisor holds per-sandbox tokens bound to one sandbox generation. SPIFFE is used for downstream token exchange.
- Supervisor middleware is a gRPC service the supervisor calls after network policy and before credential injection. Its example labels it a research preview and its docs say the API will change.

## Environment

**Measured.**

| Component | Version |
| --- | --- |
| OpenShell CLI, gateway chart, supervisor, sandbox runtime | 0.1.13 (chart digest `sha256:704e7705…d0a705`) |
| Cluster | kind 0.33.0, Kubernetes 1.37.0, single node on OrbStack (arm64) |
| CNI | Calico 3.30.3 |
| Agent Sandbox controller | latest release manifest on 2026-12-16 (version not recorded) |
| Helm | 4.3.3 (OpenShell documents Helm 3.x; 4.3.3 worked) |
| Runtime worker | Agent Runtime worker image, built from its own repository (not public) |
| Mock broker | Guardrail Proxy in mock mode with its OpenShell overlay, built from its own repository (not public) |
| LiteLLM | `ghcr.io/berriai/litellm-gateway:v1.108.16`, one mock route, no database |

Sandboxes ran in `agent-runtime-sandboxes`, separate from the gateway's namespace. The spike code is in [`spike/openshell-dogwood`](../spike/openshell-dogwood).

## Stage 1: the worker on current OpenShell

**Measured.** The worker returned `{'mean': 4.0}` through the mock broker. `POST /tools/mean` was allowed, `GET /healthz` on the broker was denied with HTTP 403 `policy_denied`, and a request to `example.com` was denied.

Three things broke between v0.1.9, which Agent Runtime pins, and v0.1.13:

1. **Policy file.** v0.1.13 rejects Agent Runtime's OpenShell policy file with `missing field: version`. Adding `version: 1` fixes the file, but Agent Runtime's launcher script validates that the policy has exactly three top-level keys, so the validator must change too. The spike ran the launcher's command directly with a patched copy.
2. **Sandbox namespace.** With sandboxes outside the gateway's namespace, the supervisor Pod waited indefinitely for an `openshell-client-tls` Secret there. Copying only the gateway CA certificate into that namespace fixed it. This may be a setup step the spike missed rather than an upstream gap.
3. **Probe.** Sandbox names are capped at 19 characters, and an unlisted host now fails at connect (`EACCES`) instead of returning a 403, so the name and assertion in Agent Runtime's README probe both need updating.

Filesystem confinement is **not proven**. Writes to `/app`, `/var` and `/home` were blocked, but the worker runs as a non-root user and ordinary permissions could explain that. The log line the Agent Runtime README looks for, `Landlock ruleset built`, no longer appears; v0.1.13 logs `Isolation boundary enforcement confirmed`.

## Stage 2: Dogwood as supervisor middleware

**Measured.** A Python gRPC service of about 200 lines wraps the unchanged `agent-dogwood-local serve` binary and implements the newer HTTP request hook, not the one scheduled for removal in 0.2.0.

| Test | Result |
| --- | --- |
| Worker run as agent `acme/a` | Returned `4.0`; Dogwood allowed the model call and the `mean` call |
| `mean` with 3 values, agent `acme/a` | 200 |
| `mean` with 4 values, agent `acme/a`, policy capped at 3 | 403 `middleware_denied`, reason `dogwood_deny` |
| Same calls as agent `acme/b` | Both 403 |
| Sandbox policy carrying invalid Dogwood text | Rejected at sandbox creation |
| Middleware stopped between two calls from one sandbox | First 200, second 403 `middleware_failed` |

What this establishes:

- **Per-agent rules survive.** OpenShell tells the middleware only the sandbox ID, but each sandbox's policy carries a `config` object for the middleware. The spike put the agent identity and the Dogwood source there, so whoever creates the sandbox pins both.
- **Policy is validated at publish time.** OpenShell calls the middleware's `ValidateConfig` when a policy is set, which reproduces our "reject invalid Dogwood on publish" behaviour.
- **Dogwood decides beyond the URL.** The 4-value call was allowed by OpenShell's own network policy and stopped only by Dogwood's rule on the request body.

Limits:

- The middleware was registered with `allow_insecure_transport`, so it could not tell OpenShell from any other client. Validating OpenShell's EdDSA token over TLS was not done.
- The middleware does not read the chat request body. The worker never sends a max-token value, so the chat rule checked a number from the sandbox config, and the argument count was fixed at 1 where the broker counts one per message. The stage 2 chat result therefore shows that the model alias and agent were checked, not the size of the conversation.
- The mock broker does not log requests, so "denied calls never reached the broker" rests on the supervisor's 403s, not on a count.
- Only `mean` and chat are mapped. Web search is not.

## Stage 3: lease and revocation without passports

**Measured.** A workload called a recording provider twice a second through the middleware while a stand-in controller revoked it. One run per scenario.

The counts compare two clocks: revocation was timed on the machine running the script, and calls were stamped by the provider's Pod. Both ran on one host, but the offset between them was not measured in these runs, so a call within that offset of the revocation could be on the wrong side of the line. `lease.py` now measures the offset and counts conservatively; the runs below predate that.

| Scenario | Calls counted after revocation was issued (provisional) | Notes |
| --- | --- | --- |
| Lease expiry by deleting the sandbox | 0 | The delete command took 2.9 s |
| Revoke by swapping in a deny-all policy | 12 | The policy command took 7.1 s to return; 0 calls counted after it returned. How long calls kept being accepted was not measured |
| Workload Pod deleted under the sandbox | 0 | Sandbox went to `Error`; not restarted under the default restart policy |

Also measured:

- **Idempotent create.** `CreateSandbox` with the same `request_id` returned the same sandbox ID and created one sandbox. The same ID with a different payload returned `FAILED_PRECONDITION`. This matches our replay and conflict rule only for a retry that repeats the request ID. Our lifecycle contract keys replay on the resource key and keeps terminal keys; a retry of the same name with a fresh request ID, and reuse of a name after the sandbox ends, were not tested. The CLI has no flag for the request ID; the spike used the raw gRPC API.
- **Direct bypass.** A process started in the workload Pod outside the sandbox process tree could not reach the provider's Service or Pod, cluster DNS, the Kubernetes API or the internet.

What this establishes:

- OpenShell has no sandbox expiry in its API (**Read**: the expiry fields are reserved). A lease is something we enforce by calling delete.
- Both revocation counts are provisional. They were taken in one run each, across two clocks whose offset was not measured in those runs, so neither is an established property until the offset-aware harness has run end to end. On those terms, delete looked tight (no call counted after it was issued) and policy swap did not (12 calls counted after it was issued, and the command itself took 7.1 s). A polling delay in the sandbox would explain the policy-swap result, but the runs do not prove it. A later check on a different kind cluster on the same host measured the offset between the host and a Pod at about 0.02 s; that suggests the offset was small, without bounding it for the original runs. Today our DynamoDB grant check denies immediately while Kubernetes cleanup follows.
- The passport replay test has no equivalent, because the worker holds nothing to replay.

## Stage 4: LiteLLM and Langfuse

**Measured.**

| Check | Result |
| --- | --- |
| LiteLLM as an OpenShell provider profile | Model call returned through the supervisor |
| What the worker holds | A placeholder (`openshell:resolve:env:…`), not the key |
| A made-up key from the worker | Rejected by LiteLLM |
| Agent trace relay to a local sink | One span arrived with no network rule for the sink in the sandbox policy |
| Sandbox ID on the span | The real ID arrived. The sink logged the export's printable strings (22, under its cap of 60) and the fake ID the worker set was not among them. The export was not decoded, so which attribute level carried the real ID was not observed |
| Relay to Langfuse Cloud | The trace was confirmed visible in the Langfuse project |

Limits:

- The Runtime image has the OpenTelemetry SDK but no OTLP exporter. The spike used a test image that adds `opentelemetry-exporter-otlp-proto-http`.
- The span was hand-made around one LiteLLM call. The Strands agent's own instrumentation was not enabled.
- The relay forwards whatever the agent exports. The spike span carried no prompt or response text, but a real integration must decide where content is stripped before it reaches a hosted trace backend.
- OpenShell copies the collector's auth header into each sandbox's launch credentials, which the Kubernetes driver stores as a Secret in the sandbox namespace.

## What maps across

| Ours | OpenShell | Gap |
| --- | --- | --- |
| Rust controller reconciling Pods, Services, NetworkPolicies | Gateway plus Kubernetes compute driver | State is SQLite or Postgres, not DynamoDB |
| Lease with expiry | Create, stop, delete; token TTL and renewal | No sandbox expiry; we delete at lease end |
| Passport, grant, JWKS | Per-sandbox tokens and credential injection | Passports are unnecessary for egress; brokers that verify them would need SPIFFE |
| Guardrail Proxy enforcement | Supervisor network policy, credential injection, AWS SigV4 signing | Host, method, path and binary, not tool semantics |
| Dogwood rules | Supervisor middleware | Works; the API is a research preview |
| Idempotent `PUT` with replay | `request_id` with 24-hour replay | Keyed on the request ID, not the resource key; gRPC and SDKs, not our REST contract |
| Tenants and roles | Workspaces with OIDC roles | Different auth model |
| Transactional audit rows | OCSF events | Documented as best-effort |

What stays ours regardless: assignments, retained results, scheduled Booking jobs, TenantSession placement, the Meeting HUD APIs, Guardrail Proxy's tool handlers, and a thin public API that turns a lease request into OpenShell calls.

## Not settled

1. **Kata.** Untested. OpenShell's docs do not show its in-guest Landlock and seccomp controls tested under a Kata `RuntimeClass` (**Read**).
2. **Soft revocation.** Whether a policy swap denies immediately is unverified. The one run suggests a delay of several seconds, which would make it too slow on its own for "deny now, keep the Pod", but that needs an offset-aware run to confirm.
3. **Middleware authentication and stability.** Unauthenticated in the spike, and upstream says the contract will change.
4. **Durable state.** Moving off DynamoDB gives up conditional writes with a pinned store identity and audit in the same transaction. Not examined.
5. **Filesystem confinement.** Not proven under v0.1.13.
6. **Statistical weight.** Every measurement is a single run on one node, and the stage 3 counts were taken across two unsynchronised clocks.

## Recommendation

**Inferred.** The evidence supports continuing, not adopting yet. The cheapest next evidence is the Kata stage and an authenticated middleware, because either could change the answer. The durable-state question is the largest design decision and should be settled on paper before any controller code is replaced.
