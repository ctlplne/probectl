// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command probectl-ebpf-agent is the probectl eBPF host agent (Linux): zero-
// instrumentation L3/L4 flow capture + a live service map, emitted to the bus as
// probectl.ebpf.flows (S20). It is observe-only and never loads policy-enforcing
// programs (docs/guardrails.md G7-8).
//
// The CO-RE eBPF loader is compiled in only with `-tags ebpf` on Linux (it needs
// clang at build time and a BTF kernel + CAP_BPF at run time). Every other build
// — the default build, macOS, CI — runs from a recorded fixture
// (PROBECTL_EBPF_FIXTURE_PATH / fixture_path), which is also the no-kernel test
// path. See docs/ebpf-agent.md and docs/adr/ebpf-design.md (S19a).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ctlplne/probectl/internal/agent"
	agentmetrics "github.com/ctlplne/probectl/internal/agent/metrics"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/ebpf"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/version"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			fmt.Println("probectl-ebpf-agent", version.Get())
			return
		case "healthcheck":
			if err := runHealthcheck(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-ebpf-agent healthcheck:", err)
				os.Exit(1)
			}
			return
		case "bpf-manifest":
			if err := runBPFManifest(os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-ebpf-agent bpf-manifest:", err)
				os.Exit(1)
			}
			return
		case "admission-check":
			os.Exit(runAdmissionCheck(os.Args[2:], os.Getenv))
		case "install-seccomp-profile":
			if err := runInstallSeccompProfile(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-ebpf-agent install-seccomp-profile:", err)
				os.Exit(1)
			}
			return
		}
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "probectl-ebpf-agent:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("probectl-ebpf-agent", flag.ContinueOnError)
	configPath := fs.String("config", os.Getenv("PROBECTL_EBPF_CONFIG"), "path to the eBPF agent YAML config")
	inventoryOnly := fs.Bool("inventory-only", false, "run a namespace-scoped Kubernetes inventory collector")
	rolloutOnly := fs.Bool("rollout-evidence-only", false, "only report which images the agents' Pods in one Kubernetes namespace run")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := ebpf.Load(*configPath)
	if err != nil {
		return err
	}

	log := logging.New(os.Stdout, envOr("PROBECTL_EBPF_LOG_LEVEL", "info"), envOr("PROBECTL_EBPF_LOG_FORMAT", "json"))
	slog.SetDefault(log)

	if err := crypto.RunPowerOnSelfTest(log); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *inventoryOnly || *rolloutOnly {
		if cfg.KubernetesInventory == nil {
			mode := "--inventory-only"
			if *rolloutOnly {
				mode = "--rollout-evidence-only"
			}
			return fmt.Errorf("%s requires kubernetes_inventory configuration", mode)
		}
		stopInventory, err := startKubernetesInventory(ctx, cfg, *rolloutOnly, log)
		if err != nil {
			return err
		}
		defer stopInventory()
		<-ctx.Done()
		return nil
	}
	build := version.Get()
	metricsRuntime, err := agentmetrics.New("probectl-ebpf-agent", build.Version, build.Commit, metricsConfig())
	if err != nil {
		return err
	}

	if err := bus.CheckStandalone(log, "probectl-ebpf-agent", cfg.Bus.Mode); err != nil {
		return err
	}
	rawBus, err := bus.NewTenantProducer(cfg.Bus.Mode, cfg.Bus.Brokers, bus.SecurityFromEnv(os.Getenv, "PROBECTL_EBPF_BUS"), cfg.TenantID, cfg.Bus.Namespace)
	if err != nil {
		return err
	}
	b := agentmetrics.ObserveBus(rawBus, metricsRuntime)
	defer func() { _ = b.Close() }()

	agent, err := ebpf.New(cfg, b, log)
	if err != nil {
		return err
	}

	// DPR-071's delivery verification drove readiness and the agent log, but
	// nothing on the metrics endpoint: an operator could not alert on "this
	// agent says it is emitting while the bus is rejecting every record".
	metricsRuntime.WatchGauge("probectl_ebpf_publish_failures_total",
		"eBPF records the bus reported undelivered, plus flushes never acknowledged.",
		func() float64 { return float64(agent.PublishFailures()) })
	// FX-48 (F11): shutdown flushes kept on disk for the next start.
	metricsRuntime.WatchGauge("probectl_ebpf_flush_spooled_total",
		"Undelivered eBPF shutdown flushes kept in spool_dir for the next start.",
		func() float64 { spooled, _, _ := agent.FlushSpoolStats(); return float64(spooled) })
	metricsRuntime.WatchGauge("probectl_ebpf_flush_spool_replayed_total",
		"Spooled eBPF flushes delivered after a restart.",
		func() float64 { _, replayed, _ := agent.FlushSpoolStats(); return float64(replayed) })
	metricsRuntime.WatchGauge("probectl_ebpf_flush_spool_dropped_total",
		"eBPF shutdown flushes the spool could not keep, or spooled batches refused on replay.",
		func() float64 { _, _, dropped := agent.FlushSpoolStats(); return float64(dropped) })
	metricsRuntime.WatchGauge("probectl_ebpf_publish_degraded",
		"1 while the most recent eBPF flush failed to deliver; the agent's readiness follows it.",
		func() float64 {
			if agent.PublishDegraded() {
				return 1
			}
			return 0
		})

	// DPR-128: the encrypted-traffic capability could be requested, consented
	// and scoped, come up NOT attached, and the only sign was one WARN at
	// startup — pod Ready, flows emitting, L7 silently absent. Alert on
	// requested == 1 AND active == 0.
	metricsRuntime.WatchGauge("probectl_ebpf_l7_capture_requested",
		"1 while live TLS-plaintext capture is enabled and consented for this agent's tenant.",
		func() float64 {
			if agent.L7CaptureRequested() {
				return 1
			}
			return 0
		})
	metricsRuntime.WatchGauge("probectl_ebpf_l7_capture_active",
		"1 while TLS uprobes are attached and encrypted-traffic visibility is actually on.",
		func() float64 {
			if agent.L7CaptureActive() {
				return 1
			}
			return 0
		})
	// D-43: consented capture refused because the local redaction is looser
	// than the tenant's floor (or a tightened floor stopped it). requested == 1
	// with active == 0 already alerts; this says why.
	metricsRuntime.WatchGauge("probectl_ebpf_l7_capture_floor_refused",
		"1 while consented L7 capture is refused because l7_capture_redaction is looser than the tenant's redaction floor.",
		func() float64 {
			if agent.L7CaptureRefusedByFloor() {
				return 1
			}
			return 0
		})
	metricsRuntime.WatchGauge("probectl_ebpf_control_plane_cert_not_after_unix_seconds",
		"Expiry of the policy channel's certificate (unix seconds; 0 = no channel). The agent renews it at two thirds of its lifetime.",
		func() float64 { return float64(agent.ChannelCertNotAfter()) })
	metricsRuntime.WatchGauge("probectl_ebpf_control_plane_cert_rotation_failures_total",
		"Failed renewals of the policy channel's short-lived certificate; new policy-channel handshakes may fail after expiry.",
		func() float64 { return float64(agent.CertRotationFailures()) })
	metricsRuntime.WatchGauge("probectl_ebpf_l7_capture_channel_refused",
		"1 while consented L7 capture is refused because the control-plane channel is missing, cannot record the capture posture, or presents another identity.",
		func() float64 {
			if agent.L7CaptureChannelRefused() {
				return 1
			}
			return 0
		})
	metricsRuntime.WatchGauge("probectl_ebpf_l7_attach_failures_total",
		"TLS-uprobe attach failures: an encrypted-traffic visibility gap, never a silent no-op.",
		func() float64 { return float64(agent.L7AttachFailures()) })
	metricsRuntime.WatchGauge("probectl_ebpf_l7_payload_suppressed",
		"1 while requested live payload capture runs at effective length because framing is unverified or the tenant floor was unavailable; no parsed L7 calls are available.",
		func() float64 {
			if agent.L7PayloadSuppressed() {
				return 1
			}
			return 0
		})

	stopInventory, err := startKubernetesInventory(ctx, cfg, false, log)
	if err != nil {
		return err
	}
	defer stopInventory()
	if cfg.RolloutEvidence != nil {
		// Telemetry does not depend on it: an agent that cannot prove its Pod
		// stays unverified and keeps measuring.
		go func() {
			if err := ebpf.RunRolloutEvidence(ctx, cfg, log); err != nil {
				log.Error("rollout evidence is off", "error", err.Error())
			}
		}()
	}

	// OPS-001/G7-12: exec probes read state files; no plaintext health listener.
	if err := ebpf.StartHealthFileWriter(ctx, cfg.HealthStateDir, agent); err != nil {
		return err
	}
	runErr := metricsRuntime.RunTogether(ctx, agent.Run)
	if f, ok := b.(bus.Flusher); ok {
		flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Flush(flushCtx); err != nil && runErr == nil {
			return fmt.Errorf("flush bus: %w", err)
		}
	}
	return runErr
}

// startKubernetesInventory runs the inventory collector and, where asked for, the
// rollout report beside it; rolloutOnly runs the report alone, which needs only
// to list Pods.
func startKubernetesInventory(ctx context.Context, cfg *ebpf.Config, rolloutOnly bool, log *slog.Logger) (func(), error) {
	if cfg.KubernetesInventory == nil {
		return func() {}, nil
	}
	settings := *cfg.KubernetesInventory
	if settings.APIServer == "" {
		var err error
		settings.APIServer, err = ebpf.InClusterAPIServer(os.Getenv)
		if err != nil {
			return nil, err
		}
	}
	if settings.TokenFile == "" {
		settings.TokenFile = ebpf.DefaultServiceAccountTokenFile
	}
	if settings.CAFile == "" {
		settings.CAFile = ebpf.DefaultServiceAccountCAFile
	}
	if err := ebpf.SeedEvidenceIdentity(settings); err != nil {
		return nil, err
	}
	id, err := crypto.EntitySPIFFEIDFromCertFile(settings.EvidenceCertFile)
	if err != nil || id.TenantID != cfg.TenantID || id.AgentID != cfg.AgentID {
		return nil, fmt.Errorf("inventory evidence identity must name this Kubernetes tenant and collector")
	}
	client, err := agent.DialEntityEvidence(settings.EvidenceGRPCAddr, settings.EvidenceCertFile, settings.EvidenceKeyFile,
		settings.EvidenceCAFile, settings.EvidenceServerName)
	if err != nil {
		return nil, err
	}
	runs := []func(context.Context){func(ctx context.Context) {
		if err := ebpf.RenewEvidenceIdentity(ctx, settings, log, func() {
			if err := client.ReconnectAfterRotation(); err != nil {
				log.Warn("reconnect with the renewed evidence certificate", "error", err.Error())
			}
		}); err != nil {
			log.Error("the Kubernetes evidence certificate will not be renewed", "error", err.Error())
		}
	}}
	if !rolloutOnly {
		collector, err := ebpf.NewKubernetesInventoryCollector(settings, client.SubmitKubernetesInventory, log)
		if err != nil {
			_ = client.Close()
			return nil, err
		}
		runs = append(runs, collector.Run)
	}
	if rolloutOnly || settings.RolloutEvidence {
		reporter, err := ebpf.NewKubernetesRolloutReporter(settings, client.SubmitKubernetesRollout, log)
		if err != nil {
			_ = client.Close()
			return nil, err
		}
		runs = append(runs, reporter.Run)
	}
	ctx, cancel := context.WithCancel(ctx)
	var running sync.WaitGroup
	for _, run := range runs {
		running.Go(func() { run(ctx) })
	}
	return func() {
		cancel()
		running.Wait()
		_ = client.Close()
	}, nil
}

// metricsConfig reads the agent's PROBECTL_EBPF_METRICS_* settings. With none
// set, the agent opens no metrics socket.
func metricsConfig() agentmetrics.Config {
	return agentmetrics.ConfigFromEnv(os.Getenv, "PROBECTL_EBPF", agentmetrics.DefaultEBPFAddr)
}

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	stateDir := fs.String("state-dir", ebpf.DefaultHealthStateDir, "directory containing eBPF agent health state files")
	live := fs.Bool("live", false, "check liveness")
	ready := fs.Bool("ready", false, "check readiness")
	maxAge := fs.Duration("max-age", ebpf.DefaultHealthStateMaxAge, "maximum accepted state file age")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *live == *ready {
		return fmt.Errorf("set exactly one of --live or --ready")
	}
	name := "live"
	if *ready {
		name = "ready"
	}
	return ebpf.CheckHealthState(*stateDir, name, *maxAge)
}

// runBPFManifest prints the digest manifest this binary was built with beside
// the digest of each BPF object it links (U-014), as JSON, and fails when an
// object does not match its manifest row or no object is linked at all. It
// reads only what the build embedded: no kernel load, no config, no network.
// The release integrity proof compares this output with objects regenerated
// from the tagged source (scripts/release_ebpf_integrity.sh).
func runBPFManifest(w io.Writer) error {
	objects := ebpf.EmbeddedObjectIntegrity()
	if len(objects) == 0 {
		return fmt.Errorf("this build links no BPF object (it is not the -tags ebpf Linux build)")
	}
	if err := json.NewEncoder(w).Encode(struct {
		Objects []ebpf.ObjectIntegrity `json:"objects"`
	}{objects}); err != nil {
		return err
	}
	linked := 0
	for _, object := range objects {
		if object.Embedded == "" {
			continue
		}
		linked++
		if object.Embedded != object.Manifest {
			return fmt.Errorf("BPF object %q does not match its manifest row; the agent refuses to load it", object.Name)
		}
	}
	if linked == 0 {
		return fmt.Errorf("the manifest covers no BPF object this binary links")
	}
	return nil
}

// runInstallSeccompProfile is the chart's install-seccomp-profile
// initContainer (EBPF-003): it copies the bundled strict profile onto the
// node's kubelet seccomp root. The agent image does it itself, so the
// privileged DaemonSet carries no image the policy does not verify (RTO-12).
func runInstallSeccompProfile(args []string) error {
	fs := flag.NewFlagSet("install-seccomp-profile", flag.ContinueOnError)
	src := fs.String("src", "/profile/seccomp.json", "bundled seccomp profile")
	dest := fs.String("dest", "", "destination under the mounted kubelet seccomp root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := ebpf.InstallSeccompProfile(*src, *dest); err != nil {
		return err
	}
	log := logging.New(os.Stdout, envOr("PROBECTL_EBPF_LOG_LEVEL", "info"), envOr("PROBECTL_EBPF_LOG_FORMAT", "json"))
	log.Info("installed strict seccomp profile", "dest", *dest)
	return nil
}

// runAdmissionCheck is the observe-only Kyverno admission check the agent
// chart runs as a CronJob (RTO-12): exit 0 when the image-integrity
// ImageValidatingPolicy is live and Ready and Kyverno's validating webhook
// serves it with failurePolicy=Fail; exit 1 (with one ERROR line naming every
// problem) otherwise, including when the state cannot be read. It only reads.
func runAdmissionCheck(args []string, getenv func(string) string) int {
	log := logging.New(os.Stdout, envOr("PROBECTL_EBPF_LOG_LEVEL", "info"), envOr("PROBECTL_EBPF_LOG_FORMAT", "json"))
	fs := flag.NewFlagSet("admission-check", flag.ContinueOnError)
	policy := fs.String("policy", "", "image-integrity ImageValidatingPolicy name")
	sum := fs.String("policy-sha256", "", "expected probectl.dev/policy-sha256 annotation (empty: any)")
	cfgName := fs.String("webhook-configuration", ebpf.DefaultKyvernoWebhookConfiguration, "Kyverno's ValidatingWebhookConfiguration")
	api := fs.String("api-server", "", "API server URL (default: the in-cluster service)")
	tokenFile := fs.String("token-file", ebpf.DefaultServiceAccountTokenFile, "service-account token file")
	caFile := fs.String("ca-file", ebpf.DefaultServiceAccountCAFile, "API server CA bundle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	problems, err := admissionCheck(*policy, *sum, *cfgName, *api, *tokenFile, *caFile, getenv, log)
	if err != nil {
		log.Error("kyverno admission check could not read the cluster state", "policy", *policy, "error", err.Error())
		return 1
	}
	if len(problems) > 0 {
		log.Error("kyverno admission check FAILED: the agent image is not being verified at admission", "policy", *policy, "problems", problems)
		return 1
	}
	log.Info("kyverno admission check ok", "policy", *policy, "webhook_configuration", *cfgName)
	return 0
}

func admissionCheck(policy, sum, cfgName, api, tokenFile, caFile string, getenv func(string) string, log *slog.Logger) ([]string, error) {
	if err := crypto.RunPowerOnSelfTest(log); err != nil {
		return nil, err
	}
	if api == "" {
		var err error
		if api, err = ebpf.InClusterAPIServer(getenv); err != nil {
			return nil, err
		}
	}
	client, err := ebpf.NewAdmissionCheckClient(caFile)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return ebpf.AdmissionCheck{APIServer: api, TokenFile: tokenFile, Policy: policy, PolicySHA256: sum,
		WebhookConfiguration: cfgName, Client: client}.Run(ctx)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
