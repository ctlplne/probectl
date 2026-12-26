-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Three more rules in the default pack (internal/alert DefaultRules): a line that
-- loses packets, a call that sounds poor and a way that takes longer than usual
-- raise an alert and an incident. Until now such a line passed every test, and
-- nobody was told. New tenants get them when they are created; this gives them to
-- the tenants that exist. Idempotent: a tenant that already has a rule with one of
-- these names keeps its own.
-- Keep the values in step with internal/alert/defaults.go
-- (TestDefaultRuleMigrationMatchesThePack checks that they agree).
INSERT INTO alert_rules (tenant_id, name, enabled, metric, type, comparison, threshold, for_n, severity)
    SELECT t.id, v.name, true, v.metric, 'threshold', v.comparison, v.threshold, v.for_n, v.severity
    FROM tenants t
    CROSS JOIN (VALUES
        ('Packets lost',      'probectl_probe_recent_loss_ratio', 'gte', 0.05::double precision, 2, 'warning'),
        ('Poor calls',        'probectl_probe_recent_mos',        'lt',  3.6::double precision, 2, 'warning'),
        ('Slower than usual', 'probectl_probe_added_delay_ms',    'gte', 30::double precision, 5, 'warning')
    ) AS v(name, metric, comparison, threshold, for_n, severity)
ON CONFLICT (tenant_id, name) DO NOTHING;
