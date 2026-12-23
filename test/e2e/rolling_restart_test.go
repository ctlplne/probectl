// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const controlRepo = registryHost + "/ctlplne/probectl-control"

// proveRollingRestart runs the shipped control-plane chart with two replicas on
// the run's own stores and restarts it while a client keeps asking. No request
// may fail (docs/lifecycle.md): a stopping replica answers until nothing is
// routed to it any more.
func proveRollingRestart(t *testing.T, r *release, reg registry, c *cluster) {
	const space, deployment = "probectl", "deployment/control-probectl"
	digest := reg.push(t, r.ctl.image, controlRepo+":e2e")

	// The chart's replicas take over from the container that served until now.
	runCmd(t, r.root, nil, "docker", "stop", r.project+"-control")
	c.kubectl(t, "create", "namespace", space)
	installControlPlane(t, r, c, space, digest)
	t.Cleanup(func() {
		if t.Failed() {
			for _, args := range [][]string{{"get", "pods", "-o", "wide"}, {"describe", "pods"}, {"logs", deployment, "--all-containers", "--tail=80"}} {
				out, _ := exec.Command("kubectl", append([]string{"--kubeconfig", c.kubeconfig, "-n", space}, args...)...).CombinedOutput()
				t.Logf("$ kubectl %s\n%s", strings.Join(args, " "), out)
			}
		}
	})

	arch := strings.TrimSpace(runCmdOutput(t, r.root, nil, "docker", "version", "-f", "{{.Server.Arch}}"))
	binary, token := filepath.Join(r.work, "rollprobe"), filepath.Join(r.work, "rollprobe.token")
	runCmd(t, r.root, []string{"GOOS=linux", "GOARCH=" + arch, "CGO_ENABLED=0"}, "go", "build", "-o", binary, "./test/e2e/rollprobe")
	writeFile(t, token, c.api.token)
	port := strings.TrimSpace(c.kubectl(t, "-n", space, "get", "service", "control-probectl", "-o", "jsonpath={.spec.ports[0].nodePort}"))
	name := r.project + "-rollprobe"
	args := r.ctl.baseArgs(name, nil, "-d", "--network", r.network, "--entrypoint", r.ctl.path(t, binary))
	runCmd(t, r.root, nil, "docker", append(args, r.ctl.image, "-url", "https://"+c.node+"-control-plane:"+port+"/v1/agents",
		"-server-name", "control", "-ca", r.ctl.path(t, r.serverCA), "-token", r.ctl.path(t, token))...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	time.Sleep(5 * time.Second)

	c.kubectl(t, "-n", space, "rollout", "restart", deployment)
	c.kubectl(t, "-n", space, "rollout", "status", deployment, "--timeout=8m")
	// The last old replica is still draining when the new ones are ready.
	waitFor(t, "the old replicas to exit", 90*time.Second, func() bool {
		return strings.TrimSpace(c.kubectl(t, "-n", space, "get", "pods", "-o", "jsonpath={.items[*].metadata.deletionTimestamp}")) == ""
	})
	time.Sleep(5 * time.Second)

	runCmd(t, r.root, nil, "docker", "stop", "-t", "20", name)
	var result struct {
		Answered int      `json:"answered"`
		Failed   int      `json:"failed"`
		Failures []string `json:"failures"`
	}
	out := runCmdOutput(t, r.root, nil, "docker", "logs", name)
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("the client's count: %v: %s", err, out)
	}
	if result.Failed != 0 || result.Answered < 200 {
		t.Fatalf("a rolling restart failed %d requests and answered %d: %s", result.Failed, result.Answered, strings.Join(result.Failures, "; "))
	}
	t.Logf("rolling restart PASS: two replicas replaced while %d requests were answered and none failed", result.Answered)
}

// installControlPlane gives the chart what the running container was given: the
// same stores, keys and identity provider.
func installControlPlane(t *testing.T, r *release, c *cluster, space, digest string) {
	t.Helper()
	const trust, credentials = "/etc/probectl/trust/ca-bundle.crt", "/etc/probectl/credentials/"
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	state := func(key string) string { // the container's path of a file, on this host
		return filepath.Join(r.work, strings.TrimPrefix(r.env[key], containerWorkDir+"/"))
	}
	dir := mkdir(t, r.work, "control-chart")
	var bundle strings.Builder
	for _, ca := range r.signInCAs {
		bundle.WriteString(read(ca) + "\n")
	}
	writeFile(t, filepath.Join(dir, "ca-bundle.crt"), bundle.String())
	c.kubectl(t, "-n", space, "create", "configmap", "trust", "--from-file="+filepath.Join(dir, "ca-bundle.crt"))
	c.kubectl(t, "-n", space, "create", "secret", "tls", "control-tls",
		"--cert="+filepath.Join(r.tlsDir, "tls.crt"), "--key="+filepath.Join(r.tlsDir, "tls.key"))

	// A key read from a file seals under the name "file", and one from a Secret under
	// this name: the stored keys open only under the name they were sealed with.
	extra, files := map[string]string{"PROBECTL_ENVELOPE_KEY_ID": "file"}, []string{"-n", space, "create", "secret", "generic", "store-credentials"}
	for key, value := range r.env {
		switch {
		case strings.HasSuffix(key, "_BASIC_AUTH_FILE"):
			files = append(files, "--from-file="+state(key))
			extra[key] = credentials + filepath.Base(value)
		case key == "PROBECTL_BUS_TLS_CA_FILE":
			extra[key] = trust
		case strings.HasPrefix(key, "PROBECTL_BUS_") && key != "PROBECTL_BUS_SASL_PASSWORD",
			strings.HasPrefix(key, "PROBECTL_TSDB_"), strings.HasSuffix(key, "_TENANT_SCOPING"), strings.HasSuffix(key, "_READER_USER"),
			strings.HasSuffix(key, "STORE_MODE"), strings.HasSuffix(key, "STORE_URL"), key == "PROBECTL_INGEST_STRICT_TENANT_LANES":
			extra[key] = value
		}
	}
	c.kubectl(t, files...)
	writeFile(t, filepath.Join(dir, "runtime.env"), strings.Join([]string{
		"PROBECTL_DATABASE_URL=" + strings.ReplaceAll(r.env["PROBECTL_DATABASE_URL"], r.ctl.path(t, r.serverCA), trust),
		"PROBECTL_ENVELOPE_KEY=" + strings.TrimSpace(read(state("PROBECTL_ENVELOPE_KEY_FILE"))),
		"PROBECTL_SESSION_HMAC_KEY=" + r.env["PROBECTL_SESSION_HMAC_KEY"],
		"PROBECTL_OIDC_CLIENT_SECRET=" + r.env["PROBECTL_OIDC_CLIENT_SECRET"],
		"PROBECTL_BUS_SASL_PASSWORD=" + r.env["PROBECTL_BUS_SASL_PASSWORD"],
		"PROBECTL_EVIDENCE_SIGNING_KEY=" + base64.StdEncoding.EncodeToString([]byte(read(state("PROBECTL_EVIDENCE_SIGNING_KEY_FILE")))),
		"PROBECTL_TESTSYNC_SIGNING_KEY=" + base64.StdEncoding.EncodeToString([]byte(read(state("PROBECTL_TESTSYNC_SIGNING_KEY_FILE")))),
	}, "\n")+"\n")
	c.kubectl(t, "-n", space, "create", "secret", "generic", "control-runtime", "--from-env-file="+filepath.Join(dir, "runtime.env"))

	values, err := json.Marshal(map[string]any{
		"image":        map[string]any{"repository": controlRepo, "digest": digest},
		"replicaCount": 2, "migrateOnBoot": false,
		"service": map[string]any{"type": "NodePort"}, "ingress": map[string]any{"enabled": false},
		"networkPolicy": map[string]any{"enabled": false}, // the client is outside the cluster
		"secrets":       map[string]any{"existingSecret": "control-runtime"},
		"oidc": map[string]any{"issuer": r.env["PROBECTL_OIDC_ISSUER"], "clientId": r.env["PROBECTL_OIDC_CLIENT_ID"],
			"redirectUrl": r.env["PROBECTL_OIDC_REDIRECT_URL"]},
		"control": map[string]any{"tls": map[string]any{"existingSecret": "control-tls"},
			"trustBundle":     map[string]any{"existingConfigMap": "trust"},
			"credentialFiles": map[string]any{"existingSecret": "store-credentials"}, "extraEnv": extra},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "values.json"), string(values))
	runCmd(t, r.root, nil, "helm", "install", "control", "deploy/helm/probectl", "--kubeconfig", c.kubeconfig, "-n", space,
		"-f", filepath.Join(dir, "values.json"), "--wait", "--timeout", "8m")
}
