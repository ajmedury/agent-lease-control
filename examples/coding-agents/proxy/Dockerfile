# syntax=docker/dockerfile:1
# Build from the repository root.
FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS engine
WORKDIR /build
COPY dogwood-local/ .
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export CARGO_HTTP_CAINFO=/run/secrets/build_ca; fi; \
    cargo build --locked --release

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY examples/coding-agents/proxy/requirements.txt /tmp/requirements.txt
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; \
    pip install --no-cache-dir -r /tmp/requirements.txt
COPY --from=engine /build/target/release/agent-dogwood-local /usr/local/bin/
COPY --chmod=0555 examples/runtime-proxy/proxy/admission.py examples/runtime-proxy/proxy/authorization.py \
    examples/runtime-proxy/proxy/lifecycle_dogwood.py examples/coding-agents/proxy/coding_proxy.py /proxy/
COPY --chmod=0555 examples/coding-agents/proxy/entrypoint.sh /usr/local/bin/coding-proxy
USER 1000:1000
ENTRYPOINT ["coding-proxy"]
