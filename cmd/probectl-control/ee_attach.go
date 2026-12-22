// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build !probectl_core

// Commercial linkage seam: imported ee/ source is governed separately by
// ee/LICENSE; this BUSL-1.1 wiring file (a core cmd/ file, per the SPDX header
// above) grants no rights to that source.
//
// This file is THE sanctioned ee attach seam (allowlisted in
// scripts/check_editions_imports.sh): the one place core meets ee/. The
// default build links the commercial tree (one repo, one binary lineage —
// runtime activation is license-gated, never source-gated); the core-only CI
// build (-tags probectl_core) compiles the no-op twin in ee_attach_core.go
// instead, proving core stands alone with ee/ absent.

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/ee/billing"
	"github.com/ctlplne/probectl/ee/governance"
	"github.com/ctlplne/probectl/ee/provider"
	eeremediation "github.com/ctlplne/probectl/ee/remediation"
	"github.com/ctlplne/probectl/ee/rmm"
	"github.com/ctlplne/probectl/ee/silo"
	"github.com/ctlplne/probectl/ee/tenantkeys"
	"github.com/ctlplne/probectl/ee/whitelabel"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/cluster"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/remediation"
	"github.com/ctlplne/probectl/internal/secrets"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/chclient"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/store/endpointstore"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/otelstore"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
	"github.com/ctlplne/probectl/internal/tenantlife"
	"github.com/ctlplne/probectl/internal/topology"
	"github.com/ctlplne/probectl/internal/usage"
)

// attachMetering wires per-tenant metering + quotas (S-T3) when licensed. The
// recorder hooks the core usage seam (results/flows/AI calls meter as they
// already flow); the collector snapshots per-tenant gauges inside each tenant's
// own scope; the quota checker gates resource creation (telemetry is never
// quota-dropped). Returns nil when the feature is not licensed.
func attachMetering(ctx context.Context, cfg *config.Config, lic *license.Manager, pool *pgxpool.Pool, log *slog.Logger) (*provider.Metering, error) {
	if !lic.Has(license.FeatureMetering) {
		return nil, nil
	}
	bstore := billing.NewPGStore(pool)
	recorder := billing.NewRecorder(bstore, log).WithWriterFence(tenancy.NewPostgresWriterFence(pool))
	checker := attachQuotaChecker(lic, pool)
	collector := billing.NewCollector(bstore, billing.PGTenantLister(pool), billing.PGTenantCounter(pool), log)
	// AUD-21: every usage/billing export is signed with the deployment signing
	// key so the MSP can prove its origin + completeness. A missing key fails the
	// export closed (ee/provider), never serves it unsigned.
	signKey, err := deploymentExportSignKey(cfg, log)
	if err != nil {
		return nil, err
	}
	usage.SetRecorder(recorder)
	go collector.Run(ctx, 15*time.Minute)
	log.Info("per-tenant metering attached", "counter_write", "durable_event", "snapshot", "15m", "export_signing", "ed25519")
	return &provider.Metering{Store: bstore, Quotas: checker, SignKey: signKey}, nil
}

// deploymentExportSignKey resolves the Ed25519 private key used to sign usage
// exports (AUD-21). It reuses the deployment's incident-evidence signing key —
// one signing identity for every offline-verifiable export — honoring the
// multi-replica inline key first, then the single-node key file. With neither
// set it mints an EPHEMERAL key so exports are still self-verifiable via the
// public key in the response, and warns the operator to configure a stable key.
func deploymentExportSignKey(cfg *config.Config, log *slog.Logger) ([]byte, error) {
	switch {
	case strings.TrimSpace(cfg.EvidenceSigningKey) != "":
		priv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.EvidenceSigningKey))
		if err != nil {
			return nil, fmt.Errorf("metering export signing key (PROBECTL_EVIDENCE_SIGNING_KEY): %w", err)
		}
		return priv, nil
	case strings.TrimSpace(cfg.EvidenceSigningKeyFile) != "":
		priv, _, _, err := crypto.LoadOrGenerateEd25519KeyFile(cfg.EvidenceSigningKeyFile)
		if err != nil {
			return nil, fmt.Errorf("metering export signing key: %w", err)
		}
		return priv, nil
	default:
		priv, _, err := crypto.GenerateEd25519KeyPEM()
		if err != nil {
			return nil, fmt.Errorf("metering export signing key: %w", err)
		}
		log.Warn("metering export signing: no deployment signing key configured (PROBECTL_EVIDENCE_SIGNING_KEY[_FILE]); generated an EPHEMERAL key. Exports stay self-verifiable via the public key in the response, but the signing key changes on restart — configure a stable key to pin a fingerprint out of band")
		return priv, nil
	}
}

// registerProviderMaintenanceWorkers keeps both provider-owned repair loops
// singleton across replicas. Registration failure prevents provider startup.
func registerProviderMaintenanceWorkers(singletons *cluster.Coordinator, cfg *config.Config,
	svc *provider.Service, log *slog.Logger) error {
	// Abandoning a stranded provision tears down the silo before removing its
	// staging row, so a sweep cannot create the orphan it repairs.
	if err := singletons.Register("provider-provision-reaper", func(ctx context.Context, _ cluster.LeaseToken) error {
		ticker := time.NewTicker(cfg.ProvisionReapInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				n, err := svc.ReapStrandedProvisions(ctx, "system:provision-reaper",
					cfg.ProvisionReapAfter, cfg.ProvisionReapMax)
				if err != nil {
					log.Warn("stranded provisioning sweep incomplete", "reaped", n, "error", err.Error())
					continue
				}
				if n > 0 {
					log.Info("abandoned stranded provisioning attempts", "count", n)
				}
			}
		}
	}); err != nil {
		return err
	}
	return singletons.Register("provider-tenant-revoke-audit", func(ctx context.Context, _ cluster.LeaseToken) error {
		// A revoked grant stays unusable while its tenant receipt is missing.
		// Failed rows rotate to the back of each bounded retry batch.
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			n, err := svc.ReconcilePendingTenantRevokes(ctx, 100)
			if err != nil {
				log.Warn("tenant break-glass revoke audit reconciliation incomplete", "delivered", n, "error", err.Error())
			} else if n > 0 {
				log.Info("tenant break-glass revoke audit receipts reconciled", "delivered", n)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
			}
		}
	})
}

// attachEE wires licensed ee/ features onto the core server — the Build* seam
// pattern (CONTRIBUTING.md, editions): one Has() check per feature, here and
// nowhere else. Unlicensed features are simply never constructed; their
// surfaces stay hidden (404).
func attachEE(ctx context.Context, srv *control.Server, cfg *config.Config, log *slog.Logger,
	lic *license.Manager, pool *pgxpool.Pool, results *control.LatestResults,
	flowStore flowstore.Store, pathCH *pathstore.ClickHouse, ebpfStore ebpfstore.Store, otelStore otelstore.Store, endpointStore endpointstore.Store,
	life *tenantlife.Engine,
	worm *audit.WormExporter,
	secretsResolver *secrets.Resolver,
	fairGate *fairness.Gate, topoStore topology.Store,
	singletons *cluster.Coordinator) error {
	// One dynamic lifecycle capability is shared by every attached commercial
	// mutation adapter. Entitlement stays in the Has checks below; this method
	// value re-evaluates the license clock on every write, so active/grace can
	// become read-only without rebuilding or restarting the server.
	writeCapability := lic.WriteCapability()

	// Siloed/hybrid isolation (S-T2). Attached BEFORE the provider plane so
	// tenant provisioning can create isolated stores from the first call.
	var siloOps provider.SiloOps
	var routerInvalidate func()
	if lic.Has(license.FeatureSiloedIsolation) {
		var err error
		siloOps, routerInvalidate, err = attachSiloIsolation(ctx, cfg, log, pool, flowStore, pathCH, ebpfStore, otelStore, endpointStore)
		if err != nil {
			return err
		}
	}

	// Per-tenant metering + quotas + signed usage export (S-T3; see attachMetering).
	metering, err := attachMetering(ctx, cfg, lic, pool, log)
	if err != nil {
		return err
	}
	if metering != nil && (cfg.HaloBillingConfig != "" || cfg.AutotaskBillingConfig != "") {
		var raw billing.PSAConfigurations
		for _, entry := range []struct {
			name string
			ref  string
			body *[]byte
		}{
			{"PROBECTL_HALO_PSA_BILLING_CONFIG", cfg.HaloBillingConfig, &raw.Halo},
			{"PROBECTL_AUTOTASK_PSA_BILLING_CONFIG", cfg.AutotaskBillingConfig, &raw.Autotask},
		} {
			if entry.ref == "" {
				continue
			}
			if !secrets.IsRef(entry.ref) || secretsResolver == nil {
				return fmt.Errorf("%s requires a deployment secret reference", entry.name)
			}
			body, cleanup, err := secretsResolver.ResolveBytes(ctx, entry.ref)
			if err != nil {
				return fmt.Errorf("%s: %w", entry.name, err)
			}
			defer cleanup()
			if len(body) == 0 {
				return fmt.Errorf("%s resolved to an empty value", entry.name)
			}
			*entry.body = body
		}
		client, err := control.NotifyHTTPClient(cfg) // the ticketing connectors reach the same PSA with it
		if err != nil {
			return err
		}
		psa, err := billing.NewPSASync(raw, pool, writeCapability, log, client)
		if err != nil {
			return err
		}
		if err := singletons.Register("psa-billing-sync", func(ctx context.Context, token cluster.LeaseToken) error {
			psa.Run(tenancy.WithTxGuard(ctx, cluster.LeaseGuard(token)))
			return nil
		}); err != nil {
			return err
		}
	}

	// Per-tenant key isolation / BYOK (S-T6). The keyring replaces the
	// deployment envelope as the PRIMARY sealer; the deployment sealer stays
	// registered as an opener (main installed it), so pre-existing dv1 rows
	// keep decrypting — decrypt-on-read, no migration. BYOK references
	// resolve through the S41 secrets resolver at use time and are validated
	// resolvable BEFORE activation (the lockout guard in ee/tenantkeys).
	if lic.Has(license.FeatureBYOK) {
		if cfg.EnvelopeKey == "" {
			// Fail loudly: a licensed byok deployment without a master KEK
			// would silently store managed tenant KEKs unprotectable.
			return fmt.Errorf("byok is licensed but PROBECTL_ENVELOPE_KEY is not set (the deployment master wraps managed tenant keys)")
		}
		master, merr := byokMaster(cfg)
		if merr != nil {
			return merr
		}
		keyPool, err := openOnlineKeyPool(ctx, cfg, pool)
		if err != nil {
			return fmt.Errorf("per-tenant key database: %w", err)
		}
		// AUTHZ-10: tenant-supplied BYOK references are fenced to the operator-
		// configured per-tenant namespace. Empty prefix = BYOK refs refused
		// (fail closed); managed rotation is unaffected.
		ring, err := tenantkeys.NewDeploymentKeyring(
			tenantkeys.NewPGStoreWithProviderPool(keyPool, pool), master, secretsResolver, cfg.BYOKRefPrefix, log)
		if err != nil {
			keyPool.Close()
			return err
		}
		go func() {
			<-ctx.Done()
			keyPool.Close()
		}()
		if cfg.BYOKRefPrefix == "" {
			log.Warn("byok licensed but PROBECTL_BYOK_REF_PREFIX is unset: tenant BYOK references are refused (fail closed); set the allowed per-tenant reference namespace to enable BYOK (docs/configuration.md)")
		}
		// FX-48 (F34): hold your own key ships under the BYOK entitlement. A
		// tenant's KMS must resolve inside the approved CIDRs; none = hyok
		// rotations refused (fail closed).
		modes := "managed|byok"
		if len(cfg.HYOKApprovedCIDRs) > 0 {
			if err := ring.EnableHYOK(cfg.HYOKApprovedCIDRs, cfg.HYOKCAFile, cfg.HYOKTimeout); err != nil {
				keyPool.Close()
				return fmt.Errorf("hyok: %w", err)
			}
			modes = "managed|byok|hyok"
		}
		tenantcrypto.SetPrimary(ring) // dv1 opener stays registered (main)
		srv.WithKeyManager(tenantcrypto.GateKeyManagerWrites(tenantkeys.NewManager(ring), writeCapability))
		log.Info("per-tenant key isolation attached", "scheme", "tk1", "modes", modes)
	}

	// Advanced data governance (S-EE3). The governance feature installs the
	// per-tenant classification + redaction POLICY onto the core govern seam
	// (so redacted exports honor per-tenant overrides) and exposes the
	// composed governance view on the provider plane. Classification +
	// redaction MECHANISM is core; this is the policy + surface.
	var governanceCap *provider.Governance
	if lic.Has(license.FeatureGovernance) {
		gstore := governance.NewStore(pool)
		govern.SetSource(gstore)
		governanceCap = &provider.Governance{Store: gstore, Pool: pool}
		// AUD-12: unlock the TENANT-scoped governance policy management surface
		// on the core /v1 API (GET/PUT /v1/governance/policy). It lets an
		// Enterprise tenant admin read/update its own policy — incl the
		// ai_remote_egress consent — audited in the tenant chain, instead of an
		// operator hand-editing SQL. The store is core (govern.PolicyStore); only
		// this attach (the Build* seam, under the license Has check) turns the
		// surface on — unlicensed/core builds never reach here, so it 404s.
		// Read-only license degrade, shared with keys/remediation (govern.GatePolicyWrites).
		srv.WithGovernance(govern.GatePolicyWrites(govern.NewPolicyStore(pool), writeCapability))
		log.Info("advanced data governance attached (tenant policy management)")
	}

	// Guarded agentic remediation (S-EE5, F44 — guardrail-critical). The AI
	// PROPOSES; a human APPROVES; probectl NEVER executes — there is NO executor
	// in the codebase. The dry-run blast radius is a READ-ONLY S43 topology
	// what-if; approvals are advisory-only by default (the master switch off)
	// and the full propose→approve→reject trail is written to the tenant's
	// tamper-evident audit stream. Unlicensed: the whole surface 404s.
	if lic.Has(license.FeatureRemediation) {
		estimator := eeremediation.NewTopologyEstimator(topoStore, nil) // SLO impact optional
		remed := eeremediation.New(eeremediation.NewPGStore(pool), estimator, eeremediation.NewTenantAudit(pool), eeremediation.Config{
			ApprovalsEnabled: cfg.RemediationApprovalsEnabled,
			MaxBlastRadius:   cfg.RemediationMaxBlastRadius,
			PrefixImpact:     srv,
		})
		srv.WithRemediation(remediation.GateServiceWrites(remed, writeCapability))
		log.Info("guarded remediation attached",
			"approvals_enabled", cfg.RemediationApprovalsEnabled,
			"max_blast_radius", cfg.RemediationMaxBlastRadius)
	}

	if lic.Has(license.FeatureProviderPlane) {
		if cfg.RMMInventoryConfig != "" {
			if !secrets.IsRef(cfg.RMMInventoryConfig) || secretsResolver == nil {
				return errors.New("PROBECTL_RMM_INVENTORY_CONFIG requires a deployment secret reference")
			}
			raw, cleanup, err := secretsResolver.ResolveBytes(ctx, cfg.RMMInventoryConfig)
			if err != nil {
				return errors.New("PROBECTL_RMM_INVENTORY_CONFIG could not be resolved")
			}
			syncer, err := rmm.NewInventorySync(raw, secretsResolver, writeCapability, nil)
			cleanup()
			if err != nil {
				return err
			}
			srv.WithDiscoveryInventorySync(syncer.Start, syncer.Available)
			log.Info("MSP RMM inventory review attached")
		}
		irSidecar, investigator, err := buildIRInvestigator(
			ctx,
			cfg,
			log,
			pool,
			worm,
		)
		if err != nil {
			return err
		}
		srv.WithIRInvestigator(investigator)
		life.WithIRAttributionLifecycle(investigator)
		customerBrands := whitelabel.NewStore(pool, cfg.ThemeOverrides, cfg.OIDCRedirectURL)
		srv.WithCustomerBranding(customerBrands)
		h, err := provider.Build(cfg, provider.Deps{
			Branding: customerBrands,
			Reaper: func(svc *provider.Service) error {
				return registerProviderMaintenanceWorkers(singletons, cfg, svc, log)
			},
			Pool:              pool,
			MonthlyReports:    srv.MonthlyReportQueue(),
			ComplianceReports: srv.ComplianceReportQueue(),
			DDoSReports:       srv.DDoSReportQueue(),
			ProspectReports:   srv.ProspectProviderQueue(),
			License:           lic,
			Log:               log,
			Results:           results,
			Sessions:          srv.SessionManager(),
			Perms:             srv.PermissionLoader(),
			IRSidecar:         irSidecar,
			Silo:              siloOps,
			SiloInvalidate: func() {
				if routerInvalidate != nil {
					routerInvalidate()
				}
			},
			Metering:  metering,
			Lifecycle: life,
			// S-T7: operator fairness views over the CORE gate (enforcement
			// is core; only the views/tuning ride the provider plane).
			Fairness: &provider.Fairness{Gate: fairGate, Store: fairness.NewPGStore(pool)},
			// S-EE3: the data-governance policy store + composed view.
			Governance: governanceCap,
		})
		if err != nil {
			return err
		}
		srv.WithProviderPlane(h)
		log.Info("provider plane attached",
			"tier", lic.Tier(), "state", lic.State(), "tenant_band", lic.TenantBand())
		return nil
	}
	return attachIsolationAdmin(cfg, srv, lic, pool, log, siloOps, routerInvalidate, singletons)
}

// attachIsolationAdmin gives a deployment licensed for siloed isolation but
// not the provider plane (Enterprise) the reduced provider surface that
// provisions and manages its tenants, siloed ones included (blind test G6).
// The MSP provider plane, when licensed, already carries all of it.
func attachIsolationAdmin(cfg *config.Config, srv *control.Server, lic *license.Manager, pool *pgxpool.Pool,
	log *slog.Logger, siloOps provider.SiloOps, routerInvalidate func(), singletons *cluster.Coordinator) error {
	if !lic.Has(license.FeatureSiloedIsolation) || lic.Has(license.FeatureProviderPlane) {
		return nil
	}
	h, err := provider.BuildIsolationAdmin(cfg, provider.Deps{
		Reaper: func(svc *provider.Service) error {
			return registerProviderMaintenanceWorkers(singletons, cfg, svc, log)
		},
		Pool: pool, License: lic, Log: log,
		Sessions: srv.SessionManager(), Perms: srv.PermissionLoader(),
		Silo: siloOps,
		SiloInvalidate: func() {
			if routerInvalidate != nil {
				routerInvalidate()
			}
		},
	})
	if err != nil {
		return err
	}
	srv.WithProviderPlane(h)
	log.Info("tenant isolation admin attached (Enterprise; provider plane not licensed)",
		"tier", lic.Tier(), "state", lic.State(), "tenant_band", lic.TenantBand())
	return nil
}

// attachSiloIsolation attaches siloed/hybrid isolation (S-T2): the registry
// router on every ClickHouse-backed plane, the provisioner, and the startup
// catch-ups that must succeed before the router is published.
func attachSiloIsolation(ctx context.Context, cfg *config.Config, log *slog.Logger, pool *pgxpool.Pool,
	flowStore flowstore.Store, pathCH *pathstore.ClickHouse, ebpfStore ebpfstore.Store, otelStore otelstore.Store, endpointStore endpointstore.Store,
) (provider.SiloOps, func(), error) {
	planes, err := dataPlanes(cfg)
	if err != nil {
		return nil, nil, err
	}
	// The ClickHouse leg exists per plane only when that store runs
	// ClickHouse; memory stores are process-local (logically tenant-keyed).
	// TENANT-001: ALL FOUR planes (flow/path/eBPF/otel) get the silo router
	// and a per-tenant database, not flow alone.
	// D-62: the router refuses every routed read and write of a quarantined
	// tenant. In stop mode the registry stays empty: any failed precondition
	// below refuses startup for every tenant instead.
	registry := tenancy.NewQuarantine()
	tenancy.SetQuarantine(registry) // the API edges and /metrics read it too
	router := silo.NewRouter(pool, planes, 0).WithQuarantine(registry)
	silo.InstallResidencyObjects(router, planes) // FX-48 (F34): objects stay on their plane
	silo.InstallResidencyBus(router, planes)     // and so do the tenant's bus lanes
	silo.InstallResidencyMetrics(router, planes) // and its series
	quarantine := cfg.QuarantineOnSiloFailure()
	// DPR-324 (D-62): a tenant pinned to a plane that is no longer configured
	// would be routed to the default plane; refuse to start instead (stop
	// mode), or quarantine it (quarantine mode, in bootSiloQuarantine).
	if !quarantine {
		if err := siloResidencyPreflight(ctx, pool, silo.PlaneNames(planes)); err != nil {
			return nil, nil, err
		}
	}

	var ch silo.CHPlanes
	var flowCH *flowstore.ClickHouse
	var ebpfCH *ebpfstore.ClickHouse
	var otelCH *otelstore.ClickHouse
	var endpointCH *endpointstore.ClickHouse
	if c, ok := flowstore.ClickHouseStore(flowStore); ok {
		flowCH, ch.Flows = c, c
		c.WithRouter(func(ctx context.Context, tenantID string) (flowstore.Target, error) {
			t, err := router.TargetsFor(ctx, tenantID)
			if err != nil {
				return flowstore.Target{}, err
			}
			return flowstore.Target{BaseURL: t.CHBaseURL, Database: t.CHDatabase}, nil
		})
	}
	if pathCH != nil {
		ch.Paths = pathCH
		pathCH.WithRouter(func(ctx context.Context, tenantID string) (pathstore.Target, error) {
			t, err := router.TargetsFor(ctx, tenantID)
			if err != nil {
				return pathstore.Target{}, err
			}
			return pathstore.Target{BaseURL: t.CHBaseURL, Database: t.CHDatabase}, nil
		})
	}
	if c, ok := ebpfstore.ClickHouseStore(ebpfStore); ok {
		ebpfCH, ch.EBPF = c, c
		c.WithRouter(func(ctx context.Context, tenantID string) (ebpfstore.Target, error) {
			t, err := router.TargetsFor(ctx, tenantID)
			if err != nil {
				return ebpfstore.Target{}, err
			}
			return ebpfstore.Target{BaseURL: t.CHBaseURL, Database: t.CHDatabase}, nil
		})
	}
	if c, ok := otelstore.ClickHouseStore(otelStore); ok {
		otelCH, ch.Otel = c, c
		c.WithRouter(func(ctx context.Context, tenantID string) (otelstore.Target, error) {
			t, err := router.TargetsFor(ctx, tenantID)
			if err != nil {
				return otelstore.Target{}, err
			}
			return otelstore.Target{BaseURL: t.CHBaseURL, Database: t.CHDatabase}, nil
		})
	}
	if c, ok := endpointstore.ClickHouseStore(endpointStore); ok {
		endpointCH, ch.Endpoint = c, c
		c.WithRouter(func(ctx context.Context, tenantID string) (endpointstore.Target, error) {
			t, err := router.TargetsFor(ctx, tenantID)
			if err != nil {
				return endpointstore.Target{}, err
			}
			return endpointstore.Target{BaseURL: t.CHBaseURL, Database: t.CHDatabase}, nil
		})
	}
	ch.Readers = siloReaderScopes(flowCH, pathCH, ebpfCH, otelCH, endpointCH)
	prov, err := newSiloProvisioner(ctx, cfg, pool, ch, planes, log)
	if err != nil {
		return nil, nil, err
	}
	// DPR-385: every siloed transaction verifies its schema carries every
	// tenant-owned table, so a missing table never resolves to public.
	required, err := silo.RequiredSiloTables(ctx, pool)
	if err != nil {
		return nil, nil, err
	}
	tenancy.SetSiloRequiredTables(required)
	var supervisor *silo.QuarantineSupervisor
	if quarantine {
		// D-62 quarantine mode: the same preconditions, per tenant. Each
		// tenant that fails one is quarantined BEFORE the router is
		// published, so no request ever routes to it.
		if supervisor, err = bootSiloQuarantine(ctx, cfg, pool, prov, planes, registry, len(ch.Readers) > 0, log); err != nil {
			return nil, nil, err
		}
	} else if err := siloStartupPreconditions(ctx, pool, prov, len(ch.Readers) > 0, log); err != nil {
		return nil, nil, err
	}
	tenancy.SetRouter(router) // Postgres search_path + bus lanes + object prefixes
	if supervisor != nil {
		supervisor.Start(ctx) // audits the quarantines, re-checks, releases
	}
	log.Info("siloed/hybrid isolation attached (all planes)",
		"data_planes", silo.PlaneNames(planes),
		"flow_routed", flowCH != nil, "path_routed", pathCH != nil,
		"ebpf_routed", ebpfCH != nil, "otel_routed", otelCH != nil, "endpoint_routed", endpointCH != nil,
		"reader_scoped_stores", len(ch.Readers))
	return prov, router.Invalidate, nil
}

// siloStartupPreconditions runs the stop-mode startup catch-ups: any failure
// refuses startup for every tenant.
func siloStartupPreconditions(ctx context.Context, pool *pgxpool.Pool, prov *silo.Provisioner, scoped bool, log *slog.Logger) error {
	// Startup catch-up is a routing precondition (ARCH-001): a siloed tenant
	// must not become routable until its storage/query-layer schema is at the
	// current public shape. Idempotent DDL keeps retries safe; failures keep
	// the control plane from serving a stale silo.
	if err := siloCatchUpAll(ctx, pool, prov, log); err != nil {
		return fmt.Errorf("silo catch-up before routing: %w", err)
	}
	// DPR-323: every existing per-tenant database is under the reader scope,
	// and proven, before any tenant read can be routed to it.
	// DPR-385: the catch-up must have left every silo complete.
	if err := siloSchemasComplete(ctx, pool, prov); err != nil {
		return fmt.Errorf("silo schema check before routing: %w", err)
	}
	if err := siloReaderCatchUpAll(ctx, pool, prov, scoped, log); err != nil {
		return fmt.Errorf("silo reader-scope catch-up before routing: %w", err)
	}
	return nil
}

type siloSchemaVerifier interface {
	MissingSiloTables(ctx context.Context, tenantIDs []string) (map[string][]string, error)
}

// siloSchemasComplete (DPR-385, stop mode) refuses startup when a siloed
// tenant's schema still lacks a tenant-owned table after the catch-up,
// naming each tenant and table.
func siloSchemasComplete(ctx context.Context, pool *pgxpool.Pool, v siloSchemaVerifier) error {
	var ids []string
	err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		// The tenants the catch-up covers (siloCatchUpAll), offboarding
		// included (D-71).
		rows, err := q.Query(ctx, `SELECT id::text FROM tenants WHERE isolation_model = 'siloed' AND status IN ('active','suspended','offboarding') ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	missing, err := v.MissingSiloTables(ctx, ids)
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	var parts []string
	for _, id := range ids {
		if m := missing[id]; len(m) > 0 {
			parts = append(parts, fmt.Sprintf("tenant %s lacks %s", id, strings.Join(m, ", ")))
		}
	}
	return fmt.Errorf("%d siloed tenant schema(s) are incomplete: %s; a missing table would resolve to the pooled public one. Restore the tables (for example from backup) or let the catch-up recreate them",
		len(parts), strings.Join(parts, "; "))
}

// bootSiloQuarantine (D-62, PROBECTL_SILO_FAILURE_MODE=quarantine) evaluates
// every siloed and hybrid tenant's startup preconditions and quarantines each
// one that fails, so the control plane starts for every other tenant. Only an
// unreadable tenant registry refuses startup.
func bootSiloQuarantine(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, prov *silo.Provisioner,
	planes map[string]silo.DataPlane, registry *tenancy.Quarantine, scoped bool, log *slog.Logger) (*silo.QuarantineSupervisor, error) {
	sup := silo.NewQuarantineSupervisor(silo.QuarantineConfig{
		Pool: pool, Checks: prov, Registry: registry,
		ReaderScoped: scoped, ReaderGap: cfg.DataPlaneReaderGap,
		Planes: silo.PlaneNames(planes), Interval: cfg.SiloQuarantineRecheck,
		CheckTimeout: cfg.SiloQuarantineCheckTimeout, Log: log,
	})
	held, err := sup.Boot(ctx)
	if err != nil {
		return nil, err
	}
	log.Info("silo isolation preconditions evaluated per tenant (quarantine mode)",
		"quarantined", len(held), "replica", sup.Replica(), "recheck", cfg.SiloQuarantineRecheck.String())
	return sup, nil
}

// siloReaderScopes collects the reader scope of every ClickHouse-backed store
// whose tenant reads are scoped (DPR-323). A nil store is memory-backed.
func siloReaderScopes(flowCH *flowstore.ClickHouse, pathCH *pathstore.ClickHouse, ebpfCH *ebpfstore.ClickHouse,
	otelCH *otelstore.ClickHouse, endpointCH *endpointstore.ClickHouse) []silo.ReaderScope {
	var scopers []func() (chclient.SiloScope, bool)
	if flowCH != nil {
		scopers = append(scopers, flowCH.SiloReaderScope)
	}
	if pathCH != nil {
		scopers = append(scopers, pathCH.SiloReaderScope)
	}
	if ebpfCH != nil {
		scopers = append(scopers, ebpfCH.SiloReaderScope)
	}
	if otelCH != nil {
		scopers = append(scopers, otelCH.SiloReaderScope)
	}
	if endpointCH != nil {
		scopers = append(scopers, endpointCH.SiloReaderScope)
	}
	var out []silo.ReaderScope
	for _, scoper := range scopers {
		if scope, scoped := scoper(); scoped {
			out = append(out, scope)
		}
	}
	return out
}

func attachProviderIRDurability(
	ctx context.Context,
	worm *audit.WormExporter,
	sidecar *audit.IRStagePG,
) error {
	if worm == nil {
		// DPR-011: provider/break-glass audit rows must have a signed WORM
		// export before any operator is admitted. Name the setting.
		return errors.New(
			"provider plane admission requires signed WORM audit export: set PROBECTL_AUDIT_WORM_DIR to a durable absolute directory (deploy/compose/provider.yml or Helm control.extraEnv; docs/provider-plane.md)",
		)
	}
	if sidecar == nil {
		return errors.New("provider IR sidecar is unavailable")
	}
	worm.WithIRWORMDurability(sidecar)
	if err := worm.ReconcileIRWORMDurability(ctx); err != nil {
		return fmt.Errorf(
			"provider IR WORM reconciliation before admission: %w",
			err,
		)
	}
	return nil
}

// newSiloProvisioner builds the provisioner. A silo schema is migration-class
// DDL the least-privilege serve login cannot run (TEN-01), so it runs as the
// migration login when PROBECTL_MIGRATE_DATABASE_URL is set.
func newSiloProvisioner(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, ch silo.CHPlanes,
	planes map[string]silo.DataPlane, log *slog.Logger) (*silo.Provisioner, error) {
	prov := silo.NewProvisioner(pool, ch, planes, cfg.FlowRetentionDays, log).
		WithEndpointRetentionDays(cfg.EndpointRetentionDays).
		WithReaderPlaneCheck(cfg.DataPlaneReaderGap) // DPR-327
	if cfg.MigrateDatabaseURL == "" {
		return prov, nil
	}
	ddl, err := store.Open(ctx, cfg.MigrateDatabaseURL, 2, 0, cfg.DatabaseConnTimeout)
	if err != nil {
		return nil, fmt.Errorf("open the silo DDL database (PROBECTL_MIGRATE_DATABASE_URL): %w", err)
	}
	return prov.WithDDLPool(ddl.Pool()), nil
}

type siloCatchUpper interface {
	CatchUp(ctx context.Context, tenantID string) error
	CatchUpSchema(ctx context.Context, tenantID string) error
}

// siloCatchUpAll runs the schema catch-up for every siloed tenant whose silo
// is still used: active and suspended in full, offboarding schema-only
// (D-71, DPR-387) so its export and erasure keep working after an upgrade.
func siloCatchUpAll(ctx context.Context, pool *pgxpool.Pool, prov siloCatchUpper, log *slog.Logger) error {
	var ids []string
	offboarding := map[string]bool{}
	err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx,
			`SELECT id::text, status FROM tenants WHERE isolation_model = 'siloed' AND status IN ('active','suspended','offboarding')`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, status string
			if err := rows.Scan(&id, &status); err != nil {
				return err
			}
			ids = append(ids, id)
			offboarding[id] = status == "offboarding"
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	return siloCatchUpTenants(ctx, ids, offboarding, prov, log)
}

func siloCatchUpTenants(ctx context.Context, ids []string, schemaOnly map[string]bool, prov siloCatchUpper, log *slog.Logger) error {
	var errs []error
	for _, id := range ids {
		catchUp := prov.CatchUp
		if schemaOnly[id] {
			catchUp = prov.CatchUpSchema
		}
		if err := catchUp(ctx, id); err != nil {
			log.Warn("silo catch-up failed for tenant", "tenant", id, "error", err.Error())
			errs = append(errs, fmt.Errorf("tenant %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// isolatedTenantsOffPlane lists the siloed and hybrid tenants (not deleted)
// whose residency names a data plane absent from planes (the configured plane
// names), as "id (residency)".
func isolatedTenantsOffPlane(ctx context.Context, pool *pgxpool.Pool, planes []string) ([]string, error) {
	configured := map[string]bool{}
	for _, name := range planes {
		configured[name] = true
	}
	var missing []string
	err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx, `SELECT id::text, residency FROM tenants
			 WHERE isolation_model IN ('siloed','hybrid') AND status <> 'deleted' AND residency <> ''
			 ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, residency string
			if err := rows.Scan(&id, &residency); err != nil {
				return err
			}
			if !configured[residency] {
				missing = append(missing, id+" ("+residency+")")
			}
		}
		return rows.Err()
	})
	return missing, err
}

// siloResidencyPreflight (DPR-324, decision D-62 option c) refuses startup
// when a siloed or hybrid tenant's residency plane is missing from
// PROBECTL_DATAPLANES. The router resolves an unknown plane to the default
// one, so the tenant's telemetry would be sent to a server (and possibly a
// jurisdiction) its database was never created on: a residency claim must
// fail loudly, not degrade into database errors.
func siloResidencyPreflight(ctx context.Context, pool *pgxpool.Pool, planes []string) error {
	missing, err := isolatedTenantsOffPlane(ctx, pool, planes)
	if err != nil {
		return fmt.Errorf("silo residency preflight: %w", err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("silo residency preflight: %d siloed/hybrid tenant(s) are pinned to a data plane that PROBECTL_DATAPLANES no longer names: %s; restore each plane (configured: %s) or move the tenants before starting",
			len(missing), strings.Join(missing, ", "), strings.Join(planes, ", "))
	}
	return nil
}

type siloReaderCatchUpper interface {
	CatchUpReaderScope(ctx context.Context, tenantID, residency string) error
}

// siloReaderCatchUpQuery lists the tenants whose per-tenant databases the
// reader can be routed to: every siloed and hybrid tenant that is not deleted.
// An offboarding tenant stays in, as the silo router still routes it (its
// stores remain for the verifiable-deletion flow). A deleted tenant's
// databases were erased, so proving them costs a round trip per server at
// every boot forever, and an unreachable plane that hosts only deleted
// tenants must not block startup for everyone else.
const siloReaderCatchUpQuery = `SELECT id::text, residency FROM tenants
	 WHERE isolation_model IN ('siloed','hybrid') AND status <> 'deleted'
	 ORDER BY id`

// siloReaderCatchUpAll runs the reader-scope catch-up (DPR-323) for every
// tenant siloReaderCatchUpQuery lists. scoped=false (no store scopes its
// tenant reads, so none runs as the reader login) skips it. Every tenant is
// attempted; any failure refuses startup.
func siloReaderCatchUpAll(ctx context.Context, pool *pgxpool.Pool, prov siloReaderCatchUpper, scoped bool, log *slog.Logger) error {
	if !scoped {
		return nil
	}
	type isolated struct{ id, residency string }
	var tenants []isolated
	err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx, siloReaderCatchUpQuery)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t isolated
			if err := rows.Scan(&t.id, &t.residency); err != nil {
				return err
			}
			tenants = append(tenants, t)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range tenants {
		if err := prov.CatchUpReaderScope(ctx, t.id, t.residency); err != nil {
			log.Warn("silo reader-scope catch-up failed for tenant", "tenant", t.id, "error", err.Error())
			errs = append(errs, fmt.Errorf("tenant %s: %w", t.id, err))
		}
	}
	if len(tenants) > 0 && len(errs) == 0 {
		log.Info("per-tenant ClickHouse databases are read as the policy-bound reader login", "tenants", len(tenants))
	}
	return errors.Join(errs...)
}

// attachEETenancyRouter (DPR-045) installs, for the one-shot DB commands, the
// same tenancy router the serving process installs in attachEE: it maps a
// siloed tenant to its own Postgres schema (and bus lanes / object prefixes).
// Without it `bootstrap-admin`, `mcp-token`, `scim-token`, `enroll-token` and
// `register-collector` wrote a siloed tenant's rows into the pooled public
// schema, where the serving control plane never looks — the documented
// first-admin path left a siloed tenant with no admin and every token minted
// for it answered 401. The core build is a no-op: siloed isolation is ee/.
// byokMaster builds the deployment master envelope that wraps managed/BYOK
// tenant KEKs. It carries the active key plus the PROBECTL_ENVELOPE_OPENER_KEYS
// keyring (CRY-02) so values sealed under a retired key still open after a
// rotation — the single source of truth used by both attach and envelope-rewrap.
func byokMaster(cfg *config.Config) (*crypto.Envelope, error) {
	openerKeys, err := parseEnvelopeOpenerKeys(cfg.EnvelopeOpenerKeys)
	if err != nil {
		return nil, fmt.Errorf("byok master opener keyring: %w", err)
	}
	kp, err := crypto.NewStaticKeyProviderFromBase64Keyring(cfg.EnvelopeKeyID, cfg.EnvelopeKey, openerKeys)
	if err != nil {
		return nil, fmt.Errorf("byok master key: %w", err)
	}
	return crypto.NewEnvelope(kp), nil
}

// rewrapTenantKeysEnvelope is the ee half of the envelope-rewrap command (CRY-02):
// it re-seals every managed tenant KEK from a retired deployment-envelope key to
// the active one. The core-only build links the no-op twin in ee_attach_core.go.
// With no master configured there are no managed KEKs to touch.
func rewrapTenantKeysEnvelope(ctx context.Context, cfg *config.Config, _ *store.DB, activeKeyID, fromKeyID string, dryRun, verifyOpen bool) (store.EnvelopeRewrapStats, error) {
	if cfg.EnvelopeKey == "" {
		return store.EnvelopeRewrapStats{Store: "tenant_keys.wrapped_kek"}, nil
	}
	maintenance, err := loadEnvelopeMaintenanceConfig(os.Getenv)
	if err != nil {
		return store.EnvelopeRewrapStats{Store: "tenant_keys.wrapped_kek"}, err
	}
	pool, err := openEnvelopeMaintenancePool(ctx, maintenance)
	if err != nil {
		return store.EnvelopeRewrapStats{Store: "tenant_keys.wrapped_kek"}, err
	}
	defer pool.Close()
	rewrapStore, err := tenantkeys.NewMaintenancePGStore(ctx, pool)
	if err != nil {
		return store.EnvelopeRewrapStats{Store: "tenant_keys.wrapped_kek"}, err
	}
	master, err := byokMaster(cfg)
	if err != nil {
		return store.EnvelopeRewrapStats{Store: "tenant_keys.wrapped_kek"}, err
	}
	return tenantkeys.RewrapManagedKEKs(ctx, master, rewrapStore, activeKeyID, fromKeyID, dryRun, verifyOpen)
}

// rewrapProviderTOTPEnvelope is the ee half of the envelope-rewrap command for
// the provider plane (PLAT-04): it re-seals every provider operator's TOTP
// secret from a retired deployment-envelope key to the active one, using the
// same opener keyring (byokMaster) so a value sealed under the retired key still
// opens. The core-only build links the no-op twin in ee_attach_core.go.
func rewrapProviderTOTPEnvelope(ctx context.Context, cfg *config.Config, db *store.DB, activeKeyID, fromKeyID string, dryRun, verifyOpen bool) (store.EnvelopeRewrapStats, error) {
	if cfg.EnvelopeKey == "" {
		return store.EnvelopeRewrapStats{Store: "provider_operators.totp"}, nil
	}
	master, err := byokMaster(cfg)
	if err != nil {
		return store.EnvelopeRewrapStats{Store: "provider_operators.totp"}, err
	}
	return provider.RewrapOperatorTOTP(ctx, master, provider.NewPGStore(db.Pool()), activeKeyID, fromKeyID, dryRun, verifyOpen)
}

func attachEETenancyRouter(cfg *config.Config, pool *pgxpool.Pool, _ *slog.Logger) error {
	if pool == nil {
		return nil
	}
	planes, err := dataPlanes(cfg)
	if err != nil {
		return err
	}
	// D-62: honor the quarantines the serving replicas hold, so a one-shot
	// command never serves or writes a tenant they refuse.
	registry := tenancy.NewQuarantine()
	if _, err := silo.LoadReplicaQuarantine(context.Background(), pool, registry, 3*cfg.SiloQuarantineRecheck); err != nil {
		return err
	}
	tenancy.SetQuarantine(registry)
	required, err := silo.RequiredSiloTables(context.Background(), pool)
	if err != nil {
		return err
	}
	tenancy.SetSiloRequiredTables(required) // DPR-385
	router := silo.NewRouter(pool, planes, 0).WithQuarantine(registry)
	silo.InstallResidencyObjects(router, planes) // FX-48 (F34): objects stay on their plane
	silo.InstallResidencyBus(router, planes)     // and so do the tenant's bus lanes
	silo.InstallResidencyMetrics(router, planes) // and its series
	tenancy.SetRouter(router)
	return nil
}

// dataPlanes parses PROBECTL_DATAPLANES and applies each plane's residency
// settings: its pinned object store and its in-region shared services
// (FX-48, F34).
func dataPlanes(cfg *config.Config) (map[string]silo.DataPlane, error) {
	planes, err := silo.ParseDataPlanes(cfg.DataPlanes)
	if err != nil {
		return nil, err
	}
	if err := silo.ConfigureResidency(planes, cfg.DataPlaneObjectStoreDirs, cfg.DataPlaneInRegion); err != nil {
		return nil, err
	}
	if err := silo.ConfigurePlaneBuses(planes, cfg.DataPlaneBusBrokers, func(brokers []string) (bus.Bus, error) {
		return planeBus(cfg, brokers)
	}); err != nil {
		return nil, err
	}
	if err := silo.ConfigurePlaneTSDBs(planes, cfg.DataPlaneTSDBURLs, func(plane, endpoint string) (tsdb.Writer, *promapi.Upstream, error) {
		return planeTSDB(cfg, plane, endpoint)
	}); err != nil {
		return nil, err
	}
	return planes, nil
}

// planeTSDBs holds one TSDB client per plane endpoint, shared by the one-shot
// router attach and the serving attach.
var planeTSDBs struct {
	mu    sync.Mutex
	byURL map[string]planeTSDBClient
}

type planeTSDBClient struct {
	writer   tsdb.Writer
	upstream *promapi.Upstream
}

// planeTSDB opens a plane's TSDB writer and PromQL upstream with the plane's
// own credential file, never the default TSDB's (FX-48, F34).
func planeTSDB(cfg *config.Config, plane, endpoint string) (tsdb.Writer, *promapi.Upstream, error) {
	planeTSDBs.mu.Lock()
	defer planeTSDBs.mu.Unlock()
	if c, ok := planeTSDBs.byURL[endpoint]; ok {
		return c.writer, c.upstream, nil
	}
	var client *http.Client
	if file := cfg.DataPlaneTSDBBasicAuthFiles[plane]; file != "" {
		factory, err := crypto.LoadBasicAuthClientFactory(file)
		if err != nil {
			return nil, nil, err
		}
		if client, err = factory.HTTPClient(30*time.Second, endpoint); err != nil {
			return nil, nil, err
		}
	}
	c := planeTSDBClient{writer: tsdb.NewPrometheusWithClient(endpoint, client), upstream: promapi.NewUpstreamWithClient(endpoint, client)}
	if planeTSDBs.byURL == nil {
		planeTSDBs.byURL = map[string]planeTSDBClient{}
	}
	planeTSDBs.byURL[endpoint] = c
	return c.writer, c.upstream, nil
}

// planeBuses holds one client per plane broker list: the one-shot router
// attach and the serving attach both parse the planes, and must share them.
var planeBuses struct {
	mu    sync.Mutex
	byKey map[string]bus.Bus
}

// planeBus opens a plane's bus with the default bus's mode and TLS/SASL
// settings (FX-48, F34).
func planeBus(cfg *config.Config, brokers []string) (bus.Bus, error) {
	key := cfg.BusMode + "|" + strings.Join(brokers, ",")
	planeBuses.mu.Lock()
	defer planeBuses.mu.Unlock()
	if b, ok := planeBuses.byKey[key]; ok {
		return b, nil
	}
	b, err := bus.New(cfg.BusMode, brokers, cfg.BusSecurity())
	if err != nil {
		return nil, err
	}
	switch t := b.(type) {
	case *bus.Kafka:
		t.WithSubscribeWorkers(cfg.BusWorkers)
	case *bus.NATS:
		t.WithSubscribeWorkers(cfg.BusWorkers)
	}
	if planeBuses.byKey == nil {
		planeBuses.byKey = map[string]bus.Bus{}
	}
	planeBuses.byKey[key] = b
	return b, nil
}

// attachQuotaChecker installs the per-tenant quota seam when the license
// grants metering and returns the checker (nil when unlicensed). It is the one
// place the quota checker is built, so the serving process and the control-host
// CLI (`register-collector`) enforce the same cap: before DPR-081 the CLI built
// its enrollment service without it and registered collectors past the quota.
func attachQuotaChecker(lic *license.Manager, pool *pgxpool.Pool) *billing.QuotaChecker {
	if lic == nil || !lic.Has(license.FeatureMetering) {
		return nil
	}
	checker := billing.NewQuotaChecker(billing.NewPGStore(pool), billing.PGTenantCounter(pool), 30*time.Second)
	usage.SetQuotaChecker(checker)
	return checker
}
