-- SPDX-License-Identifier: BUSL-1.1
--
-- Every tenant starts with the default alert rule pack (internal/alert
-- DefaultRules), so a failing test, an offline agent, an unreachable device or
-- an interface taking errors raises an alert and an incident without anyone
-- writing a rule first. New tenants get the pack when they are created
-- (store.AlertRules.EnsureDefaultRules); this backfills the tenants that
-- existed before, including the default tenant. Idempotent: a tenant that
-- already has a rule with one of these names keeps its own rule unchanged.
-- Keep the values in step with internal/alert/defaults.go
-- (TestDefaultRuleMigrationMatchesThePack checks that they agree).
INSERT INTO alert_rules (tenant_id, name, enabled, metric, type, comparison, threshold, for_n, severity)
    SELECT t.id, v.name, true, v.metric, 'threshold', v.comparison, v.threshold, 2, v.severity
    FROM tenants t
    CROSS JOIN (VALUES
        ('Test failing',                'probectl_probe_success',             'lt', 1::double precision, 'critical'),
        ('Agent offline',               'probectl_agent_up',                  'lt', 1::double precision, 'warning'),
        ('Device unreachable',          'probectl_device_reachable',          'lt', 1::double precision, 'critical'),
        ('Interface errors increasing', 'probectl_device_if_errors_increase', 'gt', 0::double precision, 'warning')
    ) AS v(name, metric, comparison, threshold, severity)
ON CONFLICT (tenant_id, name) DO NOTHING;
