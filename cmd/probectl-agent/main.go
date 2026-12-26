// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command probectl-agent is the probectl canary agent — a single, statically linked,
// multi-arch binary with compiled-in canary plugins, a disk-backed
// store-and-forward buffer, and a tenant-bound mTLS connection to the control
// plane.
//
//	probectl-agent -config /etc/probectl/agent.yml
//	probectl-agent enroll --server https://control:8443 --token-stdin --expected-tenant <tenant-uuid> --dir /var/lib/probectl-agent/identity
//	probectl-agent rotate --server https://control:8443 --dir /var/lib/probectl-agent/identity
//	probectl-agent version
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/ctlplne/probectl/internal/agent"
	agentmetrics "github.com/ctlplne/probectl/internal/agent/metrics"
	"github.com/ctlplne/probectl/internal/browsercanary"
	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/version"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			fmt.Println("probectl-agent", version.Get())
			return
		case "enroll":
			// Sprint 11 (ADR docs/adr/agent-enrollment.md): redeem a one-time
			// join token for a tenant-bound SVID and write the identity dir.
			if err := runEnroll(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-agent enroll:", err)
				os.Exit(1)
			}
			return
		case "join":
			if err := runJoin(os.Args[2:], os.Stdin, os.Stdout, packagedHost()); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-agent:", err)
				os.Exit(1)
			}
			return
		case "routes":
			if err := runRoutes(os.Args[2:], os.Stdout, packagedHost()); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-agent:", err)
				os.Exit(1)
			}
			return
		case "rotate":
			// Manual rotation uses the same proof-of-possession endpoint as the
			// automatic ~2/3-lifetime loop. It is useful for an operator drill and
			// gives the black-box release test a public binary surface.
			if err := runRotate(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-agent rotate:", err)
				os.Exit(1)
			}
			return
		case "import-mrt":
			if err := runImportMRT(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-agent import-mrt:", err)
				os.Exit(1)
			}
			return
		}
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "probectl-agent:", err)
		os.Exit(1)
	}
}

func run() error {
	fs := flag.NewFlagSet("probectl-agent", flag.ContinueOnError)
	configPath := fs.String("config", os.Getenv("PROBECTL_AGENT_CONFIG"), "path to the agent YAML config; without one the agent joins the control plane that PROBECTL_AGENT_ENROLL_SERVER names")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	load := func() (*agent.Config, error) { return agent.Load(*configPath) }
	if *configPath == "" {
		load = agent.LoadWithoutFile
	}
	cfg, err := load()
	if err != nil {
		return err
	}

	log := logging.New(os.Stdout, envOr("PROBECTL_AGENT_LOG_LEVEL", "info"), envOr("PROBECTL_AGENT_LOG_FORMAT", "json"))
	slog.SetDefault(log)

	// S-EE1/guardrail 3: prove the shared crypto provider before first-boot
	// enrollment, mTLS identity loading, or probe runtime setup.
	if err := crypto.RunPowerOnSelfTest(log); err != nil {
		return err
	}
	build := version.Get()
	metricsRuntime, err := agentmetrics.New("probectl-agent", build.Version, build.Commit,
		agentmetrics.ConfigFromEnv(os.Getenv, "PROBECTL_AGENT", agentmetrics.DefaultCanaryAddr))
	if err != nil {
		return err
	}

	// Signal context first, so SIGTERM cancels a first-boot enrollment retry.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, endCollection := cfg.ProspectCollectionEndsAt.Context(ctx)
	defer endCollection()
	if ctx.Err() != nil {
		return nil
	}

	// First-boot enrollment (optional, RED-002): with no identity yet and a
	// one-time join token available (PROBECTL_AGENT_JOIN_TOKEN or
	// enroll.token_file), enroll before starting — idempotent and fail-closed.
	joinToken, err := cfg.JoinToken()
	if err != nil {
		return err
	}
	enrollServer := cfg.Enroll.Server
	if enrollServer == "" {
		enrollServer = cfg.Identity.Server
	}
	if err := agent.EnsureIdentity(ctx, agent.EnrollOptions{
		Server:                 enrollServer,
		Token:                  joinToken,
		Dir:                    filepath.Dir(cfg.TLS.CertFile),
		Hostname:               cfg.Agent.Hostname,
		Version:                version.Get().Version,
		CAFile:                 cfg.TLS.CAFile,
		CAPin:                  cfg.Enroll.CAPin,
		ExpectedTenant:         cfg.Enroll.ExpectedTenant,
		AllowPlaintextLoopback: cfg.Enroll.AllowPlaintextLoopback,
	}, log); err != nil {
		return err
	}

	// RED-008: constrain probe ca_file parameters to the allowlisted dir
	// ("" = the parameter is refused — fail closed).
	canary.SetCAFileDir(cfg.TLS.CanaryCADir)

	var artifactStore objectstore.Store
	if cfg.ArtifactStore.Mode == "s3" {
		store, err := objectstore.NewS3(objectstore.S3Config{
			Endpoint: cfg.ArtifactStore.Endpoint, Bucket: cfg.ArtifactStore.Bucket,
			Region: cfg.ArtifactStore.Region, AccessKey: cfg.ArtifactStore.AccessKey,
			SecretKey: cfg.ArtifactStore.SecretKey, SessionToken: cfg.ArtifactStore.SessionToken,
			Prefix: cfg.ArtifactStore.Prefix,
		})
		if err != nil {
			return err
		}
		artifactStore = store
		log.Info("agent tenant artifact store enabled", "mode", "s3", "bucket", cfg.ArtifactStore.Bucket)
	} else if cfg.ArtifactStore.Dir != "" {
		store, err := objectstore.NewFS(cfg.ArtifactStore.Dir)
		if err != nil {
			return err
		}
		artifactStore = store
		log.Info("agent tenant artifact store enabled", "mode", "filesystem", "dir", cfg.ArtifactStore.Dir)
	}
	if artifactStore != nil && cfg.ArtifactStore.Isolation != "" {
		// The browser fleet keys artifacts through the tenancy router; an agent
		// has no tenant registry, so it answers from the model its operator
		// declared (a hybrid or siloed tenant's artifacts go under silo/<id>/).
		tenancy.SetRouter(tenancy.DeclaredRouter{Model: tenancy.IsolationModel(cfg.ArtifactStore.Isolation)})
		log.Info("agent tenant artifact namespace declared", "isolation", cfg.ArtifactStore.Isolation)
	}

	// Compiled-in canary plugins.
	reg := canary.NewRegistry()
	reg.Register("noop", canary.NewNoop)
	reg.Register("icmp", canary.NewICMP)
	reg.Register("tcp", canary.NewTCP)
	reg.Register("udp", canary.NewUDP)
	reg.Register("dns", canary.NewDNS)
	reg.Register("http", canary.NewHTTP)
	reg.Register("voice", canary.NewVoice) // RTP MOS/jitter/loss (S47c)
	reg.Register("sip", canary.NewSIP)
	browserFactory, err := browsercanary.NewFactory(browsercanary.DriverConfig{
		Driver:        cfg.Browser.Driver,
		WorkerCommand: cfg.Browser.Worker.Command,
		WorkerPath:    cfg.Browser.Worker.Path,
		WorkerArgs:    cfg.Browser.Worker.Args,
		WorkerSocket:  cfg.Browser.Worker.Socket,
		StepTimeout:   cfg.Browser.Worker.StepTimeout.Std(),
		API:           cfg.Browser.API,
	}, artifactStore, log)
	if err != nil {
		return fmt.Errorf("browser driver: %w", err)
	}
	reg.Register(browsercanary.Type, browserFactory)

	a, err := agent.New(cfg, reg, log)
	if err != nil {
		return err
	}
	a.WithMetrics(metricsRuntime)
	var evidenceClient *agent.EvidenceClient
	if cfg.Evidence.Enabled() {
		client, err := agent.DialEntityEvidence(cfg.Evidence.ControlAddr,
			cfg.Evidence.CertFile, cfg.Evidence.KeyFile, cfg.Evidence.CAFile,
			cfg.Evidence.ServerName)
		if err != nil {
			return fmt.Errorf("agent site evidence identity: %w", err)
		}
		defer client.Close()
		evidenceClient = client
		regular, err := crypto.SPIFFEIDFromCertFile(cfg.TLS.CertFile)
		if err != nil {
			return fmt.Errorf("agent identity for site evidence: %w", err)
		}
		tenantID, agentID := client.Identity()
		if tenantID != regular.TenantID || agentID != regular.AgentID {
			return fmt.Errorf("site evidence certificate does not match the registered agent tenant and ID")
		}
		a.WithSiteEvidence(client)
		a.WithProbeEvidence(client)
	}

	// Automatic SVID rotation (Sprint 11): rotate the on-disk identity at
	// ~2/3 of its lifetime; the mTLS client hot-reloads the swap.
	if cfg.Identity.Server != "" && (cfg.Identity.AutoRotate == nil || *cfg.Identity.AutoRotate) {
		go agent.RotationLoop(ctx, log, cfg.Identity.Server,
			cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.CAFile, 0)
		log.Info("automatic SVID rotation enabled", "server", cfg.Identity.Server)
		if cfg.Evidence.Enabled() {
			// The evidence identity has its own versioned directory. The
			// existing rotation endpoint preserves its entity plane and agent
			// ID; the ordinary agent credential is never replaced by this loop.
			go agent.RotationLoopOnSuccess(ctx, log, cfg.Identity.Server,
				cfg.Evidence.CertFile, cfg.Evidence.KeyFile, cfg.Evidence.CAFile, 0,
				func() {
					if err := evidenceClient.ReconnectAfterRotation(); err != nil {
						log.Warn("site evidence connection renewal failed", "error", err.Error())
					}
					a.RefreshSiteEvidenceAfterRotation()
				})
			log.Info("automatic evidence SVID rotation enabled", "server", cfg.Identity.Server)
		}
	}
	return metricsRuntime.RunTogether(ctx, a.Run)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
