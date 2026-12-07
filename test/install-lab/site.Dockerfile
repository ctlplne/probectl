# SPDX-License-Identifier: BUSL-1.1
# Stand-in branch hosts for the installer lab. The replay selects an explicit,
# digest-pinned Debian or Rocky target; a tag or build argument cannot change it.
FROM debian:bookworm@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 AS debian
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv openssh-server python3 sudo ca-certificates curl iproute2 procps && \
    rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && systemctl enable ssh && \
    (systemctl mask getty.target console-getty.service systemd-logind.service systemd-udevd.service \
      systemd-udev-trigger.service systemd-firstboot.service systemd-resolved.service 2>/dev/null || true) && \
    mkdir -p -m 700 /root/.ssh
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

FROM rockylinux:10@sha256:48fbd5632d0593a347f3a36b30ae857b3a4a66862a013be9d2ce47d1eb94d61c AS rocky
RUN dnf install -y systemd openssh-server python3 sudo ca-certificates iproute procps-ng && \
    dnf clean all && ssh-keygen -A && systemctl enable sshd && \
    (systemctl mask getty.target console-getty.service systemd-logind.service systemd-udevd.service \
      systemd-udev-trigger.service systemd-firstboot.service systemd-resolved.service 2>/dev/null || true) && \
    mkdir -p -m 700 /root/.ssh
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
