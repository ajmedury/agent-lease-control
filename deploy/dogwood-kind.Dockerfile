FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS engine
WORKDIR /build
COPY dogwood-local/ .
RUN cargo build --locked --release

FROM python:3.12-bookworm@sha256:4209fae09a3e20afd863e528bfddc235da5fd5977983e1996cd54cc9a72e6267 AS node-free-broker
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 AWS_EC2_METADATA_DISABLED=true
COPY --from=engine /build/target/release/agent-dogwood-local /usr/local/bin/agent-dogwood-local
COPY proxy/broker-requirements.txt /tmp/broker-requirements.txt
RUN pip install --no-cache-dir -r /tmp/broker-requirements.txt
WORKDIR /broker
COPY --chmod=0644 proxy/*.py ./
RUN chmod 0755 /broker
COPY --chmod=0755 lifecycle-broker /usr/local/bin/lifecycle-broker
USER 1000:1000
