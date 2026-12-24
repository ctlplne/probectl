#!/bin/sh
# OPS-004: register the unit. We do NOT auto-start a FRESH install — the agent
# has no identity until it is enrolled (mTLS) or registered (bus collectors);
# starting it before that just produces connect errors. The operator enrolls,
# then starts it.
#
# SUP-05: on an UPGRADE, restart THIS package's own unit (and only if it is
# already running) so the freshly-installed binary actually takes effect.
# `try-restart` is a no-op on an inactive unit, so an un-enrolled agent stays
# stopped — no connect-error noise — while a running agent is bounced onto the
# new binary. The agent name is baked in at package-build time, so this names
# only this package's own unit.
#
# Upgrade vs fresh install:
#   deb postinst: $1 = "configure"; $2 = the previously-configured version,
#                 which is empty on a fresh install and set on an upgrade.
#   rpm %post   : $1 = the number of installed versions — 1 on a fresh install,
#                 >=2 on an upgrade.
set -e

svc="probectl-${AGENT}"

# RTO-22: the unit runs as User=probectl-${AGENT}, so its own config must be
# readable by that account and by no other sensor. nfpm records the owner by
# name and some unpack paths leave the conffile root-owned, so set it here (the
# account already exists: preinstall created it). root owns the file, so the
# sensor can read its config but not rewrite it. Only this package's own file
# is touched; an upgrade from a release with one shared account moves it over.
if getent group "probectl-${AGENT}" >/dev/null 2>&1 && [ -f "/etc/probectl/${AGENT}.yaml" ]; then
    chown "root:probectl-${AGENT}" "/etc/probectl/${AGENT}.yaml" 2>/dev/null || true
    chmod 0640 "/etc/probectl/${AGENT}.yaml" 2>/dev/null || true
fi

upgrade=0
case "${1:-}" in
    configure)                 [ -n "${2:-}" ] && upgrade=1 ;;   # deb
    2|[3-9]|[1-9][0-9]*)       upgrade=1 ;;                      # rpm: installed count >=2
esac

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    if [ "$upgrade" -eq 1 ]; then
        systemctl try-restart "$svc" >/dev/null 2>&1 || true
    fi
fi

if [ "$upgrade" -eq 0 ]; then
    echo "probectl agent installed. Next:"
    if [ "$AGENT" = agent ]; then
        echo "  Paste the command that the console gives under Admin & Settings > Agents & collectors >"
        echo "  Add a test agent, or run"
        echo "  probectl-agent join --server https://<control-host>:8443 --ca-pin <fingerprint>"
        echo "     --expected-tenant <tenant-uuid>, with a one-use token on standard input."
        echo "  It writes the configuration and starts the agent."
    else
        echo "  1. Register this collector with probectl-control register-collector on the control plane."
        echo "  2. edit /etc/probectl/${AGENT}.yaml"
        echo "  3. systemctl enable --now probectl-${AGENT}"
    fi
fi
