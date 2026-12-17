# Spike image: Dogwood evaluator plus the OpenShell middleware wrapper.
# Build from this directory with the evaluator source as a named context:
#   docker build --build-context dogwood=../../dogwood-local -t dogwood-middleware:spike .
FROM rust:1.100-bookworm AS engine
WORKDIR /build
COPY --from=dogwood . .
RUN cargo build --locked --release

FROM python:3.12-slim-bookworm
ARG OPENSHELL_SHA=507c41feb1b83f442d6c0691181c4423e0783e71
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir grpcio grpcio-tools
WORKDIR /app
ADD https://raw.githubusercontent.com/ai-openshell/openshell/${OPENSHELL_SHA}/proto/supervisor_middleware.proto proto/
ADD https://raw.githubusercontent.com/ai-openshell/openshell/${OPENSHELL_SHA}/proto/extension.proto proto/
RUN python -m grpc_tools.protoc -Iproto --python_out=. --grpc_python_out=. \
      proto/extension.proto proto/supervisor_middleware.proto \
    && mkdir -p /run/dogwood && chown 1000:1000 /run/dogwood
COPY --from=engine /build/target/release/agent-dogwood-local /usr/local/bin/agent-dogwood-local
COPY server.py .
USER 1000:1000
ENTRYPOINT ["python", "/app/server.py"]
