# syntax=docker/dockerfile:1
# Set BASE_IMAGE to an image with your repository's toolchain. It needs Node.js 22,
# Python 3.11 or newer, git and tar. The Pod has no package registry access at run time.
ARG BASE_IMAGE=node:22-bookworm
FROM ${BASE_IMAGE}
ARG HARNESS_INSTALL
ARG REVIEW_INSTALL="npm install --global @alibaba-group/open-code-review@1.15.0"
USER root
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi; \
    sh -c "$HARNESS_INSTALL" && sh -c "$REVIEW_INSTALL" && npm cache clean --force
COPY --chmod=0555 worker.py open_code_review.py /app/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 1000:1000
ENTRYPOINT ["python3", "/app/worker.py"]
