# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Independent evidence from the control plane's API, not the installer's own verdict.

usage: api_evidence.py <api-base> <ca.pem> <token-file> <deployment-dir> <expected-version>

For every site in plan.json: a registry entry under the plan's agent id in the
plan's tenant, online, last seen after the unit's latest attempt started
(state.json), reporting the expected version, and a successful http result for
the site's own target observed after that start. A site the operator deferred
is reported as deferred. Exits 1 if any other site is not proven. The token is
read from a file and sent only in the Authorization header.
"""
import datetime
import json
import ssl
import sys
import urllib.parse
import urllib.request

base, ca, tokfile, dep, want = sys.argv[1:6]
with open(tokfile) as f:
    tok = f.read().strip()
ctx = ssl.create_default_context(cafile=ca)


def get(path):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + tok})
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        return json.load(resp)


def ts(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    if "." in s:  # trim nanoseconds to microseconds
        head, rest = s.split(".", 1)
        frac = rest[: len(rest) - 6] if rest.endswith("+00:00") else rest
        s = head + "." + frac[:6].ljust(6, "0") + "+00:00"
    return datetime.datetime.fromisoformat(s)


with open(dep + "/plan.json") as f:
    plan = json.load(f)
with open(dep + "/state.json") as f:
    state = json.load(f)
agents, after = [], ""
while True:
    page = get("/v1/agents?limit=1000" + ("&after=" + urllib.parse.quote(after) if after else ""))
    agents += page["items"]
    after = page.get("next_cursor") or ""
    if not after:
        break
by_id = {a["id"].lower(): a for a in agents}
results = get("/v1/results/latest")["items"]
print("api: %s  tenant(plan)=%s  registry agents=%d  latest results=%d  now=%s" % (
    base, plan["tenant_id"], len(agents), len(results),
    datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
print("tenant ids present in registry answer:", sorted({a.get("tenant_id", "?") for a in agents}))
ok = bad = deferred = 0
vers = {}
for s in plan["sites"]:
    name, aid = s["name"], s["agent_id"].lower()
    u = state["units"].get(name, {})
    line = "%-10s agent=%s state=%-9s attempts=%s " % (name, aid, u.get("status"), u.get("attempts"))
    if u.get("status") == "deferred":
        deferred += 1
        print(line + "DEFERRED by the operator")
        continue
    since = ts(u.get("started"))
    a = by_id.get(aid)
    why, meas = [], None
    if not a:
        why.append("not in registry")
    else:
        v = (a.get("agent_version") or "").lstrip("v")
        vers[v] = vers.get(v, 0) + 1
        if a.get("name") != name:
            why.append("registry name %r" % a.get("name"))
        if a.get("tenant_id", plan["tenant_id"]) != plan["tenant_id"]:
            why.append("tenant mismatch")
        if a.get("status") != "online":
            why.append("status " + str(a.get("status")))
        seen = ts(a.get("last_seen_at"))
        if not seen or not since or seen < since:
            why.append("no fresh connection (last_seen %s, attempt start %s)" % (a.get("last_seen_at"), u.get("started")))
        if v != want:
            why.append("version " + str(a.get("agent_version")))
        for r in results:
            if r["agent_id"].lower() == aid and r.get("type") == "http" and r.get("target") == s["target"]:
                meas = r
        if not meas:
            why.append("no http result for its target")
        elif not meas.get("success"):
            why.append("measurement failed: " + str(meas.get("error"))[:120])
        elif since and ts(meas["observed_at"]) < since:
            why.append("measurement is older than the attempt")
    if why:
        bad += 1
        print(line + "NOT PROVEN: " + "; ".join(why))
    else:
        ok += 1
        print(line + "PROVEN v%s last_seen=%s result=%s success=%s" % (
            a["agent_version"].lstrip("v"), a["last_seen_at"], meas["observed_at"], meas["success"]))
print("SUMMARY: %d sites; %d proven by API (fresh connection + successful measurement at %s); "
      "%d deferred; %d not proven; versions seen: %s" % (len(plan["sites"]), ok, want, deferred, bad, vers))
sys.exit(1 if bad else 0)
