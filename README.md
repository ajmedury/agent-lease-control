# Agent Lease Control

A Kubernetes control plane for workers with time-limited access. FastAPI authenticates client requests. A Rust controller reconciles workers and records leases, grants and scheduled work in DynamoDB.

## Run the Booking Bot example

On a Mac with Homebrew, install OrbStack if it is missing with
`brew install --cask orbstack` and start it with `open -a OrbStack`.
Wait for `docker --context orbstack info` to succeed and verify
`docker --context orbstack buildx version`. If the Docker CLI is missing,
enable OrbStack’s CLI tools. If Buildx is missing, install its CLI plugin.
Run the example from the repository root.

```sh
./examples/booking-bot/run.sh
```

The example creates a scheduled handoff and reads it as customer A. It restarts FastAPI and Rust against the same DynamoDB Local store, verifies that A still sees exactly one handoff with the original ID, and checks that customer B receives HTTP 404. The last line ends with `Demo PASS · Cleanup PASS` on success. The first run downloads public dependencies and compiles Rust.

The gateway, controller and store are real. Customer sign-ins, the Kubernetes API and the venue link are local fixtures. The example runs on an internal Docker network. To test cleanup on failure, set `BOOKING_DEMO_FAIL=1` when running the command. It should exit with status 1 and end with `Demo FAIL · Cleanup PASS`.

[Booking client](examples/booking-bot/walk_client.py) · [Lifecycle API](docs/lifecycle-openapi.json) · [Passport API](docs/passport-openapi.json) · [Apache License 2.0](LICENSE)

## Run a worker through Guardrail Proxy

The [Runtime and Guardrail Proxy example](examples/runtime-proxy/README.md) creates a disposable Kubernetes cluster and sends a signed assignment through FastAPI to a leased worker. The worker presents its Pod-bound passport to the TLS proxy, which checks policy and forwards the allowed request to a recording provider. The example checks the provider’s dispatch count after renewal, Pod replacement and revocation.
