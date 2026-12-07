# SPDX-License-Identifier: BUSL-1.1
# The deployment controller for the installer lab: what a customer's Linux
# jump host needs (Ansible, SSH, cosign) and no probectl source tree.
FROM ghcr.io/sigstore/cosign/cosign:v3.1.6@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769 AS cosign
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ansible-core openssh-client python3 ca-certificates curl jq coreutils && rm -rf /var/lib/apt/lists/*
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign-real
RUN ln -s /usr/local/bin/cosign-real /usr/local/bin/cosign
ENV ANSIBLE_HOST_KEY_CHECKING=False
WORKDIR /work
CMD ["sleep", "infinity"]
