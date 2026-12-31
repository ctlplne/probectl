# SPDX-License-Identifier: BUSL-1.1
# The deployment controller for the installer lab: what a customer's Linux
# jump host needs (Ansible, SSH, cosign) and no probectl source tree.
FROM ghcr.io/sigstore/cosign/cosign:v2.5.3@sha256:f1946d0f30fc8e3777b02f2201e02efdba9fe38f4918162f937052fac98e083f AS cosign
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ansible-core openssh-client python3 ca-certificates curl jq coreutils && rm -rf /var/lib/apt/lists/*
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign-real
RUN ln -s /usr/local/bin/cosign-real /usr/local/bin/cosign
ENV ANSIBLE_HOST_KEY_CHECKING=False
WORKDIR /work
CMD ["sleep", "infinity"]
