# SPDX-License-Identifier: BUSL-1.1
# A stand-in branch host for the installer lab: systemd, sshd and Python, and
# nothing of probectl. BASE selects the family (debian:bookworm, rockylinux:9).
ARG BASE=debian:bookworm
FROM ${BASE}
RUN if command -v apt-get >/dev/null; then \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv openssh-server python3 sudo ca-certificates curl iproute2 procps && \
      rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && systemctl enable ssh; \
    else \
      dnf install -y systemd openssh-server python3 sudo ca-certificates iproute procps-ng && dnf clean all && \
      ssh-keygen -A && systemctl enable sshd; \
    fi && \
    systemctl mask getty.target console-getty.service systemd-logind.service systemd-udevd.service \
      systemd-udev-trigger.service systemd-firstboot.service systemd-resolved.service 2>/dev/null || true && \
    mkdir -p -m 700 /root/.ssh
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
