#!/bin/sh
# OPS-004: create the unprivileged system account this sensor runs as
# (idempotent). Every sensor package has its OWN account, probectl-${AGENT}, so
# one sensor's process cannot read another sensor's identity, state or config.
set -e
if ! getent group "probectl-${AGENT}" >/dev/null 2>&1; then
    groupadd --system "probectl-${AGENT}"
fi
if ! getent passwd "probectl-${AGENT}" >/dev/null 2>&1; then
    useradd --system --gid "probectl-${AGENT}" --no-create-home \
        --home-dir "/var/lib/probectl-${AGENT}" --shell /usr/sbin/nologin "probectl-${AGENT}"
fi
