// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// The cluster's own Gateway in this test: Envoy Gateway, with the Gateway API that its chart brings.
const (
	gatewayChart       = "oci://docker.io/envoyproxy/gateway-helm"
	gatewayVersion     = "v1.10.1"
	gatewayChartSHA256 = "dfbd40989c21e3a75434e45c5bbf0ecd4cdf5a05443861eaa4f1d80782cc3148"
	gatewayImage       = "docker.io/envoyproxy/gateway:v1.10.1@sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd"
	envoyImage         = "docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"
)

// proveGateway reaches the shipped control-plane chart the way deploy/helm/README.md describes for a cluster with
// the Gateway API. It is not enough that the page comes: a Gateway that does not check who answers behind it would
// show it too. So the policy that the chart brings must refuse a control plane under another name.
func proveGateway(t *testing.T, r *release, c *cluster) {
	const space, gateways, system, host = "probectl", "gateways", "envoy-gateway-system", "probectl.corp.example"
	dir := mkdir(t, r.work, "gateway")
	runCmd(t, r.root, nil, "helm", "pull", gatewayChart, "--version", gatewayVersion, "-d", dir)
	chart := filepath.Join(dir, "gateway-helm-"+gatewayVersion+".tgz")
	raw, err := os.ReadFile(chart)
	if err != nil {
		t.Fatal(err)
	}
	if sum := hex.EncodeToString(crypto.Hash(raw)); sum != gatewayChartSHA256 {
		t.Fatalf("the chart of the Gateway is another one: %s", sum)
	}
	runCmd(t, r.root, nil, "helm", "install", "eg", chart, "--kubeconfig", c.kubeconfig, "-n", system, "--create-namespace",
		"--set", "global.images.envoyGateway.image="+gatewayImage, "--wait", "--timeout", "8m")

	// What a platform team has: a Gateway for the cluster, and its certificate for the name that people type.
	ca, err := crypto.GenerateCA("platform", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := ca.IssueServerCert(host, []string{host}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "tls.crt"), string(cert))
	writeFile(t, filepath.Join(dir, "tls.key"), string(key))
	c.kubectl(t, "create", "namespace", gateways)
	c.kubectl(t, "-n", gateways, "create", "secret", "tls", "public", "--cert="+filepath.Join(dir, "tls.crt"), "--key="+filepath.Join(dir, "tls.key"))
	writeFile(t, filepath.Join(dir, "gateway.yaml"), fmt.Sprintf(`apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: { name: inside, namespace: %[1]s }
spec:
  provider:
    type: Kubernetes
    kubernetes:
      envoyService: { type: ClusterIP }
      envoyDeployment: { container: { image: %[2]q } }
---
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: { name: eg }
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
  parametersRef: { group: gateway.envoyproxy.io, kind: EnvoyProxy, name: inside, namespace: %[1]s }
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: public, namespace: %[3]s }
spec:
  gatewayClassName: eg
  listeners:
    - { name: http, protocol: HTTP, port: 80, allowedRoutes: { namespaces: { from: All } } }
    - name: https
      protocol: HTTPS
      port: 443
      tls: { certificateRefs: [{ name: public }] }
      allowedRoutes: { namespaces: { from: All } }
`, system, envoyImage, gateways))
	c.kubectl(t, "apply", "-f", filepath.Join(dir, "gateway.yaml"))
	c.kubectl(t, "-n", gateways, "wait", "--for=condition=Programmed", "gateway/public", "--timeout=5m")

	// The chart, with the values of its guide.
	c.kubectl(t, "-n", space, "create", "configmap", "control-ca", "--from-file=ca.crt="+r.serverCA)
	behind := func(serverName string) {
		t.Helper()
		values, err := json.Marshal(map[string]any{
			"gateway": map[string]any{"enabled": true, "name": "public", "namespace": gateways, "listener": "https", "httpListener": "http", "host": host,
				"backendTLS": map[string]any{"caConfigMap": "control-ca", "serverName": serverName}},
			"control": map[string]any{"trustedProxies": []string{"10.244.0.0/16"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "values.json"), string(values))
		runCmd(t, r.root, nil, "helm", "upgrade", "control", "deploy/helm/probectl", "--kubeconfig", c.kubeconfig, "-n", space,
			"-f", filepath.Join(r.work, "control-chart", "values.json"), "-f", filepath.Join(dir, "values.json"), "--wait", "--timeout", "8m")
	}
	behind("control")

	service := strings.TrimSpace(c.kubectl(t, "-n", system, "get", "service", "-l", "gateway.envoyproxy.io/owning-gateway-name=public", "-o", "jsonpath={.items[0].metadata.name}"))
	secure, plain := c.forward(t, system, "service/"+service, "443"), c.forward(t, system, "service/"+service, "80")
	roots, err := crypto.CertPoolFromPEM(ca.CertPEM())
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if strings.HasSuffix(address, ":443") {
					return (&net.Dialer{}).DialContext(ctx, network, secure)
				}
				return (&net.Dialer{}).DialContext(ctx, network, plain)
			}},
	}
	get := func(url string) (int, string, string) {
		response, err := browser.Get(url)
		if err != nil {
			return 0, "", err.Error()
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return response.StatusCode, response.Header.Get("Location"), string(body)
	}
	expect := func(what, url string, want func(code int, location string) bool) {
		t.Helper()
		var code int
		var location, body string
		waitFor(t, what, 3*time.Minute, func() bool {
			code, location, body = get(url)
			return want(code, location)
		})
		t.Logf("%s: %d %s %.120s", what, code, location, body)
	}
	well := func(code int, _ string) bool { return code == http.StatusOK }
	expect("the page through the Gateway", "https://"+host+"/readyz", well)
	expect("plain HTTP sent on to HTTPS", "http://"+host+"/ui/", func(code int, location string) bool {
		return code == http.StatusMovedPermanently && strings.HasPrefix(location, "https://"+host)
	})
	behind("somebody-else")
	expect("a control plane under another name refused", "https://"+host+"/readyz", func(code int, _ string) bool { return code >= 500 })
	behind("control")
	expect("the page again", "https://"+host+"/readyz", well)
}

// forward makes a port of something in the cluster reachable from here, for as long as the test runs.
func (c *cluster) forward(t *testing.T, space, target, port string) string {
	t.Helper()
	cmd := exec.Command("kubectl", "--kubeconfig", c.kubeconfig, "-n", space, "port-forward", target, ":"+port)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if found := regexp.MustCompile(`127\.0\.0\.1:\d+`).FindString(line); err == nil && found != "" {
		go func() { _, _ = io.Copy(io.Discard, out) }()
		return found
	}
	t.Fatalf("port-forward to %s:%s: %q (%v)", target, port, line, err)
	return ""
}
