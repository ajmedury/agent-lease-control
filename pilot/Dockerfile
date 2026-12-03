# syntax=docker/dockerfile:1
ARG PILOT_GATEWAY_PYTHON=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
FROM rust:1.94.1-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS rust-build
WORKDIR /build
COPY pilot/lifecycle/ .
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export CARGO_HTTP_CAINFO=/run/secrets/build_ca; fi; \
    cargo build --locked --release

FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS dogwood-build
WORKDIR /build
COPY dogwood-local/ .
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export CARGO_HTTP_CAINFO=/run/secrets/build_ca; fi; \
    cargo build --locked --release

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS lifecycle
COPY --from=rust-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=rust-build /build/target/release/acp-pilot-lifecycle /usr/local/bin/
COPY --from=dogwood-build /build/target/release/agent-dogwood-local /usr/local/bin/
USER 1000:1000
ENTRYPOINT ["acp-pilot-lifecycle", "/etc/pilot/lifecycle.json"]

FROM ${PILOT_GATEWAY_PYTHON} AS gateway
WORKDIR /app
COPY pilot/gateway/requirements.txt .
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; \
    pip install --no-cache-dir -r requirements.txt && python -c "import ssl; assert ssl.HAS_PSK"
COPY --chmod=0444 pilot/gateway/*.py .
ENV PYTHONDONTWRITEBYTECODE=1 PILOT_GATEWAY_CONFIG=/etc/pilot/gateway.json
USER 1000:1000
ENTRYPOINT ["python", "server.py"]
