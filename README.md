# Agent Lease Control (codename Kraken)

**Agent Lease Control manages time-limited access for agents running in Kubernetes.** One deployment can manage multiple agents. Each agent takes an assignment and can use the tools authorized for its run while its lease is active.

Consider a customer who schedules a booking handoff. The customer needs to find it again after a service restart. Another customer should have no access to it. Later, when an agent takes an assignment and calls a provider, the provider request should go through only while that agent has permission. The first two examples in this repository let you see these guarantees separately. A third puts real coding agents under them.

## How the lease manager works

1. **Accept the work.** A client calls the FastAPI gateway. The gateway authenticates the caller. The Rust controller records leases, permission grants, and scheduled work in DynamoDB so the control plane can recover its state after a restart.
2. **Give the worker temporary access.** For a worker run, the controller manages the Kubernetes Pod that executes the assignment. The lease sets the lifetime of access. A grant describes what is allowed. The worker gets a short-lived credential, called a *passport*, tied to its Pod.
3. **Check access when the agent uses a tool.** The worker presents its passport to Guardrail Proxy. The proxy checks the active grant and policy before forwarding the request. A worker can continue with a renewed passport. Replacing the Pod or revoking the run prevents further dispatch with the old passport.

## Run the Booking Bot example

**Start here to see a customer’s work survive a restart.** This example runs the gateway, Rust controller, and DynamoDB Local on an internal Docker network. It uses fixtures for customer sign-ins, the Kubernetes API, and the venue link.

1. Clone the repository and enter it.

   ```sh
   git clone https://github.com/ajmedury/agent-lease-control.git
   cd agent-lease-control
   ```

2. On a Mac with Homebrew, install OrbStack if needed with `brew install --cask orbstack`. Start it with `open -a OrbStack`. Wait for the first command below to succeed, then check Buildx. If the Docker command is missing, enable OrbStack’s CLI tools. If the second command fails, check that the Docker Buildx plugin is installed.

   ```sh
   docker --context orbstack info
   docker --context orbstack buildx version
   ```

3. From the repository root, run the demo. The first run downloads dependencies and compiles Rust.

   ```sh
   ./examples/booking-bot/run.sh
   ```

**What to look for:** Customer A sees exactly one handoff with the same ID before and after the gateway and controller restart. Customer B gets HTTP 404 for that ID. The command exits with status 0 and ends with `Demo PASS · Cleanup PASS`.

To exercise failure cleanup, run `BOOKING_DEMO_FAIL=1 ./examples/booking-bot/run.sh`. This deliberately fails after publishing the handoff. Expect exit status 1 and `Demo FAIL · Cleanup PASS`.

## Run Claude Code and Codex under leases

**Choose this example to give real coding agents a task.** Each agent works in its own leased Pod, answers an Open Code Review pass, and hands you a local branch. A scripted model lets you try it without an account. Follow the [coding agents guide](examples/coding-agents/README.md).

## Run a worker through Guardrail Proxy

**Choose this example to watch an agent execute a signed assignment in Kubernetes.** Follow the setup and run instructions in the [Runtime and Guardrail Proxy guide](examples/runtime-proxy/README.md).

```mermaid
flowchart LR
    C[Client] -->|Signed assignment| G[FastAPI gateway]
    G -->|Deliver assignment| W[Worker Pod]
    R[Rust controller] -.->|Manage Pod and lease| W
    W -->|Tool call with passport| P[Guardrail Proxy]
    P -.->|Check active grant| G
    P -->|Allowed request| F[Recording provider]
```

The guide creates a disposable cluster and uses a local recording provider so you can count which requests actually reach it. Watch for one provider call after the same Pod renews its passport, then zero additional calls when the old passport is replayed after Pod replacement or run revocation.

## Explore the repository

- Follow the customer’s requests in the [Booking Bot client](examples/booking-bot/walk_client.py).
- Inspect the endpoints for [worker lifecycle](docs/lifecycle-openapi.json) and [passports](docs/passport-openapi.json).
- Read the control plane implementation in the [FastAPI gateway](pilot/gateway/) and [Rust controller](pilot/lifecycle/).

[Apache License 2.0](LICENSE)
