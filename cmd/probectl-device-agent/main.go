// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command probectl-device-agent is the probectl device-telemetry collector
// (S39, F18): an SNMP poller (v2c/v3 — IF-MIB interface health + HC counters,
// HOST-RESOURCES CPU/memory, optional entity temperature sensors) and a
// gNMI/OpenConfig streaming subscriber, both normalized into DeviceMetric and
// published to the bus as probectl.device.metrics. The control plane consumes
// the topic and lands the samples in the TSDB; SNMP polls also build the
// interface inventory that correlates path hops and flow records onto devices.
//
// Credentials are referenced by NAME and resolved through the CredentialSource
// seam: the PROBECTL_DEVICE_CRED_<NAME>_* environment layout, where each field
// value may be a SECRET REFERENCE (S41 — env:/vault:/cyberark:/aws:/azure:/gcp:)
// resolved through the secret backends configured in the environment, with
// short-lived leases and per-poll re-resolution. Plain values pass through as
// literals. Secrets are never logged. See docs/secrets.md and
// docs/device-telemetry.md.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/agent"
	agentmetrics "github.com/ctlplne/probectl/internal/agent/metrics"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/secrets"
	"github.com/ctlplne/probectl/internal/version"
)

const maxDiscoveryInputFileBytes = 8 << 20

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			fmt.Println("probectl-device-agent", version.Get())
			return
		case "discover":
			if err := runDiscover(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-device-agent discover:", err)
				os.Exit(1)
			}
			return
		case "config-check":
			if err := runConfigCheck(os.Args[2:], os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "probectl-device-agent config-check:", err)
				os.Exit(1)
			}
			return
		}
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "probectl-device-agent:", err)
		os.Exit(1)
	}
}

// runConfigCheck expands the effective collection plan without constructing a
// secret resolver, bus, runtime, or network client. Its JSON is therefore safe
// to attach to a review ticket before agent startup.
func runConfigCheck(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("probectl-device-agent config-check", flag.ContinueOnError)
	configPath := fs.String("config", os.Getenv("PROBECTL_DEVICE_CONFIG"), "path to the device collector YAML config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	cfg, err := device.Load(*configPath)
	if err != nil {
		return err
	}
	if err := validateRegisteredIdentity(cfg); err != nil {
		return err
	}
	preview, err := cfg.EffectiveCollectionPreview()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(preview)
}

func run() error {
	fs := flag.NewFlagSet("probectl-device-agent", flag.ContinueOnError)
	configPath := fs.String("config", os.Getenv("PROBECTL_DEVICE_CONFIG"), "path to the device collector YAML config")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}

	cfg, err := device.Load(*configPath)
	if err != nil {
		return err
	}
	if err := validateRegisteredIdentity(cfg); err != nil {
		return err
	}

	log := logging.New(os.Stdout, envOr("PROBECTL_DEVICE_LOG_LEVEL", "info"), envOr("PROBECTL_DEVICE_LOG_FORMAT", "json"))
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, endCollection := cfg.ProspectCollectionEndsAt.Context(ctx)
	defer endCollection()
	if ctx.Err() != nil {
		return nil
	}

	if err := crypto.RunPowerOnSelfTest(log); err != nil {
		return err
	}
	build := version.Get()
	metricsRuntime, err := agentmetrics.New("probectl-device-agent", build.Version, build.Commit,
		agentmetrics.ConfigFromEnv(os.Getenv, "PROBECTL_DEVICE", agentmetrics.DefaultDeviceAddr))
	if err != nil {
		return err
	}

	rawBus, err := bus.NewTenantProducer(cfg.Bus.Mode, cfg.Bus.Brokers, bus.SecurityFromEnv(os.Getenv, "PROBECTL_DEVICE_BUS"), cfg.TenantID, cfg.Bus.Namespace)
	if err != nil {
		return err
	}
	// ING-19: this is a standalone collector — nothing consumes the bus in this
	// process. Memory mode would silently drop every batch, so warn loudly.
	bus.WarnIfInProcess(log, "probectl-device-agent", cfg.Bus.Mode)
	b := agentmetrics.ObserveBus(rawBus, metricsRuntime)
	defer func() { _ = b.Close() }()

	// S41: device credentials resolve through the secret backends configured in
	// the environment. Plain env values keep working (literal passthrough); a
	// misconfigured backend fails closed at startup.
	res, err := secrets.FromEnv(0)
	if err != nil {
		return err
	}
	defer res.Close()
	creds, err := device.NewSecretsCredentials(nil, res.Resolve)
	if err != nil {
		return err
	}
	log.Info("secret backends configured", "schemes", res.Schemes())

	emitter, eerr := device.NewNamespacedBusEmitter(b, cfg.TenantID, cfg.Bus.Namespace)
	if eerr != nil {
		return eerr // RED-006: malformed silo namespace refuses start
	}
	if err := emitter.WithCounterResources(cfg.CounterMemoryBytes, cfg.CounterWorkUnits); err != nil {
		return err
	}
	rt, err := device.New(cfg, emitter, creds, log)
	if err != nil {
		return err
	}
	var evidenceClient *agent.EvidenceClient
	if cfg.Evidence.Enabled() {
		if err := agent.ValidateEvidenceRotation(cfg.Evidence.RotateURL,
			cfg.Evidence.CertFile, cfg.Evidence.KeyFile, cfg.Evidence.CAFile); err != nil {
			return fmt.Errorf("device evidence renewal: %w", err)
		}
		client, err := agent.DialEntityEvidence(cfg.Evidence.ControlAddr,
			cfg.Evidence.CertFile, cfg.Evidence.KeyFile, cfg.Evidence.CAFile,
			cfg.Evidence.ServerName)
		if err != nil {
			return fmt.Errorf("device canonical evidence identity: %w", err)
		}
		defer client.Close()
		evidenceClient = client
		emitter.WithCounterWitness(client)
		certTenant, certAgent := client.Identity()
		if certTenant != cfg.TenantID || certAgent != cfg.AgentID {
			return fmt.Errorf("device canonical evidence SVID does not match configured tenant and agent")
		}
		rt.WithEntityEvidence(observedDeviceEvidence{client: client, metrics: metricsRuntime})
	}

	if cfg.Evidence.Enabled() {
		go agent.RotationLoopOnSuccess(ctx, log, cfg.Evidence.RotateURL,
			cfg.Evidence.CertFile, cfg.Evidence.KeyFile, cfg.Evidence.CAFile, 0,
			func() {
				if err := evidenceClient.ReconnectAfterRotation(); err != nil {
					log.Warn("device evidence connection renewal failed", "error", err.Error())
				}
				rt.RefreshEvidenceAfterRotation()
			})
	}
	if cfg.Discovery.Enabled {
		link, err := device.NewHTTPDiscoveryLink(cfg.Discovery)
		if err != nil {
			return err
		}
		rt.WithDiscovery(link, device.SNMPDiscoveryProber{})
		log.Info("console device discovery on", "collector_id", cfg.Discovery.CollectorID, "interval", cfg.Discovery.Interval.String())
	}
	return metricsRuntime.RunTogether(ctx, rt.Run)
}

// validateRegisteredIdentity checks the shape of the registry keys before a
// networked producer or evidence client starts. The control plane remains the
// authority for the actual tenant/agent binding (docs/guardrails.md G7-1).
func validateRegisteredIdentity(cfg *device.Config) error {
	if cfg.Bus.Mode != "kafka" && cfg.Bus.Mode != "nats" && !cfg.Evidence.Enabled() {
		return nil
	}
	if id, err := uuid.Parse(cfg.TenantID); err != nil || id == uuid.Nil {
		return fmt.Errorf("device: networked delivery or evidence requires a registered UUID tenant_id; set the enrolled tenant ID")
	}
	if id, err := uuid.Parse(cfg.AgentID); err != nil || id == uuid.Nil {
		return fmt.Errorf("device: networked delivery or evidence requires a registered UUID agent_id; set the collector registry ID instead of the hostname")
	}
	return nil
}

type observedDeviceEvidence struct {
	client  *agent.EvidenceClient
	metrics *agentmetrics.Runtime
}

func (o observedDeviceEvidence) Submit(ctx context.Context, observations []entity.Observation) (int, int, error) {
	accepted, unresolved, err := o.client.Submit(ctx, observations)
	o.metrics.EntityEvidence(accepted, unresolved, err)
	return accepted, unresolved, err
}

func (o observedDeviceEvidence) SubmitFault(ctx context.Context, fault entity.FaultObservation) error {
	err := o.client.SubmitFault(ctx, fault)
	o.metrics.EntityFault(err)
	return err
}

func runDiscover(args []string) error {
	if len(args) > 0 && args[0] == "import" {
		return runDiscoverImport(args[1:])
	}
	fs := flag.NewFlagSet("probectl-device-agent discover", flag.ContinueOnError)
	jobPath := fs.String("job", "", "path to JSON discovery job")
	fixturePath := fs.String("fixture", "", "optional JSON fixture for offline discovery")
	outPath := fs.String("out", "-", "output path for review JSON (- for stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *jobPath == "" {
		return fmt.Errorf("-job is required")
	}
	jobData, err := readDiscoveryInputFile(*jobPath)
	if err != nil {
		return fmt.Errorf("read job: %w", err)
	}
	var job device.DiscoveryJob
	dec := json.NewDecoder(bytes.NewReader(jobData))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&job); err != nil {
		return fmt.Errorf("parse job: %w", err)
	}

	res, err := secrets.FromEnv(0)
	if err != nil {
		return err
	}
	defer res.Close()
	creds, err := device.NewSecretsCredentials(nil, res.Resolve)
	if err != nil {
		return err
	}
	var prober device.DiscoveryProber = device.SNMPDiscoveryProber{}
	if *fixturePath != "" {
		fixtureData, err := readDiscoveryInputFile(*fixturePath)
		if err != nil {
			return fmt.Errorf("read fixture: %w", err)
		}
		prober, err = device.LoadDiscoveryFixture(bytes.NewReader(fixtureData))
		if err != nil {
			return fmt.Errorf("parse fixture: %w", err)
		}
	}
	result, err := device.RunDiscovery(context.Background(), job, creds, prober, time.Now)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if *outPath == "-" {
		_, err = os.Stdout.Write(raw)
		return err
	}
	return os.WriteFile(*outPath, raw, 0o600)
}

// runDiscoverImport is the human-gated import step: it reads a discovery result
// (from `discover`) and a reviewer approval, validates the approval against the
// result, and writes the device targets to import plus the
// discovery.device_approved audit events. The approval is tenant-scoped and
// audited (docs/guardrails.md G7-8 — human-gated, fully audited). This command
// never probes the network; it only transforms already-reviewed JSON.
func runDiscoverImport(args []string) error {
	fs := flag.NewFlagSet("probectl-device-agent discover import", flag.ContinueOnError)
	resultPath := fs.String("result", "", "path to the discovery result JSON produced by 'discover'")
	reviewPath := fs.String("review", "", "path to the reviewer approval JSON (accepted candidate IDs)")
	outPath := fs.String("out", "-", "output path for import JSON (- for stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *resultPath == "" {
		return fmt.Errorf("-result is required")
	}
	if *reviewPath == "" {
		return fmt.Errorf("-review is required")
	}

	resultData, err := readDiscoveryInputFile(*resultPath)
	if err != nil {
		return fmt.Errorf("read result: %w", err)
	}
	var result device.DiscoveryResult
	rdec := json.NewDecoder(bytes.NewReader(resultData))
	rdec.DisallowUnknownFields()
	if err := rdec.Decode(&result); err != nil {
		return fmt.Errorf("parse result: %w", err)
	}

	reviewData, err := readDiscoveryInputFile(*reviewPath)
	if err != nil {
		return fmt.Errorf("read review: %w", err)
	}
	var review device.DiscoveryReview
	vdec := json.NewDecoder(bytes.NewReader(reviewData))
	vdec.DisallowUnknownFields()
	if err := vdec.Decode(&review); err != nil {
		return fmt.Errorf("parse review: %w", err)
	}

	imported, err := device.ApplyDiscoveryReview(result, review, time.Now)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(imported, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if *outPath == "-" {
		_, err = os.Stdout.Write(raw)
		return err
	}
	return os.WriteFile(*outPath, raw, 0o600)
}

func readDiscoveryInputFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxDiscoveryInputFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDiscoveryInputFileBytes {
		return nil, fmt.Errorf("discovery input exceeds %d-byte limit", maxDiscoveryInputFileBytes)
	}
	return data, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
