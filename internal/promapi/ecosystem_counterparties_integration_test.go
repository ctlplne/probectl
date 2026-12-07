// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package promapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// The counterparties of the ecosystem receipt are stock third-party software
// this test starts and removes itself: a NetBox (with its PostgreSQL and
// cache), one Prometheus per tenant, and promtool. Their image pins are read
// from the files that already own them, so this test adds no pin of its own.
const (
	netBoxPinFile     = "test/netbox/compose.yml"
	prometheusPinFile = "deploy/compose/dev.yml"
	// grafanaPinFile pins the Grafana test counterparty. docs/dependency-policy.md
	// allows it as a separate container in tests only; grafanaImageEnv lets an
	// operator name another image for the same leg.
	grafanaPinFile  = "test/grafana/compose.yml"
	grafanaImageEnv = "PROBECTL_TEST_GRAFANA_IMAGE"
)

var pinnedImageRe = regexp.MustCompile(`(?m)^\s*image:\s*(\S+@sha256:[0-9a-f]{64})\b`)

// pinnedImage returns the digest-pinned reference file declares for repo.
func pinnedImage(t *testing.T, file, repo string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", file))
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range pinnedImageRe.FindAllStringSubmatch(string(raw), -1) {
		if strings.HasPrefix(match[1], repo+":") || strings.HasPrefix(match[1], repo+"@") {
			return match[1]
		}
	}
	t.Fatalf("%s pins no %s image by digest", file, repo)
	return ""
}

// lab owns every container and network the receipt starts.
type lab struct {
	t       *testing.T
	prefix  string
	network string
	user    string // the invoking uid:gid, so mounted credentials stay owner-only
}

func newLab(t *testing.T, stamp string) *lab {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		testsupport.SkipOrFatal(t, "the ecosystem receipt starts its counterparties with docker, which is not installed")
	}
	l := &lab{t: t, prefix: "probectl-it-eco-" + stamp, user: fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())}
	l.network = l.prefix + "-net"
	l.docker(time.Minute, "network", "create", l.network)
	t.Cleanup(func() { _, _ = l.try(time.Minute, "network", "rm", l.network) })
	return l
}

func (l *lab) try(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (l *lab) docker(timeout time.Duration, args ...string) string {
	l.t.Helper()
	out, err := l.try(timeout, args...)
	if err != nil {
		// Arguments can carry a generated credential; name only the verb.
		l.t.Fatalf("docker %s: %v\n%s", args[0], err, out)
	}
	return out
}

// ensure makes a pinned image present, pulling it once when it is absent.
func (l *lab) ensure(image string) {
	l.t.Helper()
	if _, err := l.try(time.Minute, "image", "inspect", image); err == nil {
		return
	}
	l.docker(10*time.Minute, "pull", "--quiet", image)
}

// start runs one detached container on the lab network and removes it, with
// its anonymous volumes, when the test ends. Secrets travel in an env file.
func (l *lab) start(role, image string, env map[string]string, flags []string, command ...string) string {
	l.t.Helper()
	l.ensure(image)
	name := l.prefix + "-" + role
	run := []string{"run", "--detach", "--pull=never", "--name", name, "--network", l.network, "--network-alias", role}
	if len(env) > 0 {
		var lines strings.Builder
		for key, value := range env {
			lines.WriteString(key + "=" + value + "\n")
		}
		file := filepath.Join(l.t.TempDir(), role+".env")
		if err := os.WriteFile(file, []byte(lines.String()), 0o600); err != nil {
			l.t.Fatal(err)
		}
		run = append(run, "--env-file", file)
	}
	l.t.Cleanup(func() {
		if l.t.Failed() {
			logs, _ := l.try(time.Minute, "logs", "--tail", "30", name)
			l.t.Logf("container %s log tail:\n%s", role, logs)
		}
		_, _ = l.try(time.Minute, "rm", "--force", "--volumes", name)
	})
	run = append(append(run, flags...), image)
	l.docker(2*time.Minute, append(run, command...)...)
	return name
}

// publishedPort is the loopback port docker assigned to a container port.
func (l *lab) publishedPort(name, port string) string {
	l.t.Helper()
	out := l.docker(time.Minute, "port", name, port)
	_, published, err := net.SplitHostPort(strings.TrimSpace(strings.Split(out, "\n")[0]))
	if err != nil {
		l.t.Fatalf("container %s publishes no %s: %q", name, port, out)
	}
	return published
}

// routableHostAddress is this host's address on a non-loopback interface: the
// address the counterparty containers reach the control plane on, and the one
// the control plane reaches the CMDB on.
func routableHostAddress(t *testing.T) string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		network, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ip := network.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.IsGlobalUnicast() {
			continue
		}
		return ip.String()
	}
	t.Fatal("this host has no non-loopback IPv4 interface for the counterparties")
	return ""
}

// throwaway is a generated credential that is not key-shaped in source.
func throwaway(t *testing.T, length int) string {
	t.Helper()
	var out strings.Builder
	for out.Len() < length {
		id, err := crypto.UUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(strings.ReplaceAll(id, "-", ""))
	}
	return out.String()[:length]
}

// netBox is one stock NetBox application with the records the receipt seeded
// through NetBox's own REST API.
type netBox struct {
	t        *testing.T
	admin    string // loopback origin of NetBox's own listener, for seeding
	adminKey string
	URL      string // the HTTPS origin the control plane is configured with
	CAFile   string
	ReadKey  string // the read-only token the control plane holds

	mu       sync.Mutex
	requests []netBoxRequest
}

// netBoxRequest is one request the control plane sent to NetBox.
type netBoxRequest struct {
	Path, Tenant, Name string
	Authenticated      bool
	Status             int
}

// netBoxDevice is a device as NetBox itself returns it.
type netBoxDevice struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Serial string `json:"serial"`
	Tenant struct {
		ID int64 `json:"id"`
	} `json:"tenant"`
	Site struct {
		Name string `json:"name"`
	} `json:"site"`
	Role struct {
		Name string `json:"name"`
	} `json:"role"`
	DeviceType struct {
		Model string `json:"model"`
	} `json:"device_type"`
}

// launchNetBox starts the application without waiting for it: its first boot
// migrates a fresh database while the control plane starts.
func launchNetBox(t *testing.T, l *lab) *netBox {
	t.Helper()
	database, key := throwaway(t, 24), throwaway(t, 40)
	l.start("netbox-db", pinnedImage(t, netBoxPinFile, "postgres"), map[string]string{
		"POSTGRES_USER": "netbox", "POSTGRES_DB": "netbox", "POSTGRES_PASSWORD": database,
	}, nil)
	l.start("netbox-cache", pinnedImage(t, netBoxPinFile, "valkey/valkey"), nil, nil)
	name := l.start("netbox", pinnedImage(t, netBoxPinFile, "ghcr.io/netbox-community/netbox"), map[string]string{
		"DB_HOST": "netbox-db", "DB_NAME": "netbox", "DB_USER": "netbox", "DB_PASSWORD": database,
		"REDIS_HOST": "netbox-cache", "REDIS_CACHE_HOST": "netbox-cache", "REDIS_DATABASE": "0", "REDIS_CACHE_DATABASE": "1",
		"REDIS_SSL": "false", "REDIS_CACHE_SSL": "false", "REDIS_PASSWORD": "", "REDIS_CACHE_PASSWORD": "",
		"SECRET_KEY":     throwaway(t, 64),
		"SKIP_SUPERUSER": "false", "SUPERUSER_NAME": "seed", "SUPERUSER_EMAIL": "seed@netbox.invalid",
		"SUPERUSER_PASSWORD": throwaway(t, 24), "SUPERUSER_API_TOKEN": key,
		// The source application must not call out either.
		"CENSUS_REPORTING_ENABLED": "false", "ISOLATED_DEPLOYMENT": "true", "RELEASE_CHECK_URL": "", "GRAPHQL_ENABLED": "false",
	}, []string{"--publish", "127.0.0.1::8080"})
	return &netBox{t: t, admin: "http://127.0.0.1:" + l.publishedPort(name, "8080/tcp"), adminKey: key}
}

// api calls NetBox's own REST API as the seeding administrator.
func (n *netBox) api(method, path string, body, out any) int {
	n.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			n.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(n.t.Context(), method, n.admin+path, reader)
	if err != nil {
		n.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Token "+n.adminKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := crypto.HardenedHTTPClient(30 * time.Second).Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			n.t.Fatalf("NetBox %s %s returned an unreadable body: %v", method, path, err)
		}
	}
	return resp.StatusCode
}

// create posts one object and returns the id NetBox assigned.
func (n *netBox) create(path string, body map[string]any) int64 {
	n.t.Helper()
	var made struct {
		ID int64 `json:"id"`
	}
	if code := n.api(http.MethodPost, path, body, &made); code != http.StatusCreated || made.ID <= 0 {
		n.t.Fatalf("NetBox refused to create %s: HTTP %d", path, code)
	}
	return made.ID
}

// awaitReady waits for the migrated application to answer its status API.
func (n *netBox) awaitReady() {
	n.t.Helper()
	shipped.Await(n.t, "the stock NetBox application's first boot", 12*time.Minute, func() bool {
		return n.api(http.MethodGet, "/api/status/", nil, nil) == http.StatusOK
	})
}

// seedTenants creates two NetBox tenants, each with its own site and role,
// the named devices, and a device both tenants name alike. It returns the
// NetBox tenant ids.
func (n *netBox) seedTenants(stamp string, own [2]string, shared string) [2]string {
	n.t.Helper()
	maker := n.create("/api/dcim/manufacturers/", map[string]any{"name": "Maker " + stamp, "slug": "maker-" + stamp})
	var ids [2]string
	for lane, device := range own {
		label := fmt.Sprintf("%s-%d", stamp, lane)
		tenant := n.create("/api/tenancy/tenants/", map[string]any{"name": "Customer " + label, "slug": "customer-" + label})
		site := n.create("/api/dcim/sites/", map[string]any{"name": "Site " + label, "slug": "site-" + label, "tenant": tenant})
		role := n.create("/api/dcim/device-roles/", map[string]any{"name": "Role " + label, "slug": "role-" + label, "color": "607d8b"})
		model := n.create("/api/dcim/device-types/", map[string]any{"manufacturer": maker, "model": "Model " + label, "slug": "model-" + label})
		for _, name := range []string{device, shared} {
			n.create("/api/dcim/devices/", map[string]any{
				"name": name, "tenant": tenant, "site": site, "role": role, "device_type": model, "serial": "SN-" + label + "-" + name,
			})
		}
		ids[lane] = fmt.Sprint(tenant)
	}
	return ids
}

// issueReadKey creates the view-only token the control plane is given.
func (n *netBox) issueReadKey() {
	n.t.Helper()
	var users struct {
		Results []struct {
			ID int64 `json:"id"`
		} `json:"results"`
	}
	if code := n.api(http.MethodGet, "/api/users/users/?username=seed", nil, &users); code != http.StatusOK || len(users.Results) != 1 {
		n.t.Fatalf("NetBox did not return its seeding user: HTTP %d", code)
	}
	// NetBox returns a token's key only to the session that typed it, so the
	// operator chooses it, as NetBox's token form allows.
	n.ReadKey = throwaway(n.t, 40)
	code := n.api(http.MethodPost, "/api/users/tokens/", map[string]any{
		"user": users.Results[0].ID, "write_enabled": false, "description": "probectl read-only correlation", "key": n.ReadKey,
	}, nil)
	if code != http.StatusCreated {
		n.t.Fatalf("NetBox did not issue the read-only token: HTTP %d", code)
	}
	admin := n.adminKey
	n.adminKey = n.ReadKey
	refused := n.api(http.MethodPost, "/api/tenancy/tenants/", map[string]any{"name": "must not exist", "slug": "must-not-exist"}, nil)
	n.adminKey = admin
	if refused != http.StatusForbidden {
		n.t.Fatalf("NetBox let the control plane's token write: HTTP %d", refused)
	}
}

// devices reads what NetBox itself holds for a tenant and device name.
func (n *netBox) devices(tenant, name string) []netBoxDevice {
	n.t.Helper()
	var page struct {
		Results []netBoxDevice `json:"results"`
	}
	query := url.Values{"tenant_id": {tenant}, "name": {name}}
	if code := n.api(http.MethodGet, "/api/dcim/devices/?"+query.Encode(), nil, &page); code != http.StatusOK {
		n.t.Fatalf("NetBox did not list its devices: HTTP %d", code)
	}
	return page.Results
}

// serveTLS puts NetBox behind HTTPS on a non-loopback interface, the way an
// operator fronts it: a reverse proxy holding a certificate from a private CA.
// The proxy forwards every byte to the stock application and records what the
// control plane asked for.
func (n *netBox) serveTLS(dir, host string) {
	n.t.Helper()
	ca, err := crypto.GenerateCA("netbox front CA", 24*time.Hour)
	if err != nil {
		n.t.Fatal(err)
	}
	certificate, key, err := ca.IssueServerCert("netbox-front", []string{host}, 12*time.Hour)
	if err != nil {
		n.t.Fatal(err)
	}
	n.CAFile = filepath.Join(dir, "netbox-front.ca.pem")
	certFile, keyFile := filepath.Join(dir, "netbox-front.pem"), filepath.Join(dir, "netbox-front.key")
	for file, data := range map[string][]byte{n.CAFile: ca.CertPEM(), certFile: certificate, keyFile: key} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			n.t.Fatal(err)
		}
	}
	tlsConfig, err := crypto.ServerTLSConfig(certFile, keyFile)
	if err != nil {
		n.t.Fatal(err)
	}
	upstream, err := url.Parse(n.admin)
	if err != nil {
		n.t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = r.In.Host
			r.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		ModifyResponse: func(resp *http.Response) error {
			query := resp.Request.URL.Query()
			n.mu.Lock()
			defer n.mu.Unlock()
			n.requests = append(n.requests, netBoxRequest{
				Path: resp.Request.URL.Path, Tenant: query.Get("tenant_id"), Name: query.Get("name"),
				Authenticated: resp.Request.Header.Get("Authorization") == "Token "+n.ReadKey, Status: resp.StatusCode,
			})
			return nil
		},
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		n.t.Fatal(err)
	}
	// A refused handshake is the expected outcome of the untrusted leg; the
	// test asserts it through the request count, not the server's log.
	server := &http.Server{Handler: proxy, TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	n.t.Cleanup(func() { _ = server.Close() })
	n.URL = "https://" + listener.Addr().String()
}

// seen returns the requests NetBox has answered for the control plane.
func (n *netBox) seen() []netBoxRequest {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]netBoxRequest(nil), n.requests...)
}

// scrapeFiles writes the trust anchor, the tenant credential and the client
// configurations one tenant's Prometheus and promtool mount.
func scrapeFiles(t *testing.T, caFile, token, target string, matches []string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "prometheus")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	quoted := make([]string, len(matches))
	for i, match := range matches {
		quoted[i] = "'" + match + "'"
	}
	client := "tls_config:\n  ca_file: /etc/probectl/ca.crt\nauthorization:\n  type: Bearer\n  credentials_file: /etc/probectl/token\n"
	// The scrape job is the one docs/ecosystem-integrations.md documents, plus
	// the credential and trust anchor a production scrape carries.
	scrape := fmt.Sprintf(`global:
  scrape_interval: 5s
  scrape_timeout: 4s
scrape_configs:
  - job_name: probectl
    honor_labels: true
    metrics_path: /v1/prometheus/federate
    params:
      "match[]": [%s]
    scheme: https
    tls_config:
      ca_file: /etc/probectl/ca.crt
    authorization:
      type: Bearer
      credentials_file: /etc/probectl/token
    static_configs: [{ targets: [%q] }]
`, strings.Join(quoted, ", "), target)
	for name, data := range map[string][]byte{
		"ca.crt": ca, "token": []byte(token), "http.yml": []byte(client), "prometheus.yml": []byte(scrape),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// federator is one tenant's stock Prometheus scraping the control plane.
type federator struct {
	t     *testing.T
	lab   *lab
	image string
	files string
	base  string // the loopback origin of this Prometheus's own API
}

func startFederator(t *testing.T, l *lab, role, files string) *federator {
	t.Helper()
	image := pinnedImage(t, prometheusPinFile, "prom/prometheus")
	name := l.start(role, image, nil, []string{"--user", l.user, "--publish", "127.0.0.1::9090", "--volume", files + ":/etc/probectl:ro"},
		"--config.file=/etc/probectl/prometheus.yml", "--storage.tsdb.path=/tmp/tsdb", "--web.listen-address=:9090")
	return &federator{t: t, lab: l, image: image, files: files, base: "http://127.0.0.1:" + l.publishedPort(name, "9090/tcp")}
}

// read calls this Prometheus's own HTTP API.
func (f *federator) read(path string, out any) bool {
	f.t.Helper()
	req, err := http.NewRequestWithContext(f.t.Context(), http.MethodGet, f.base+path, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	resp, err := crypto.HardenedHTTPClient(15 * time.Second).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode == http.StatusOK && json.Unmarshal(raw, out) == nil
}

// series is every series this Prometheus holds under the probectl namespace.
func (f *federator) series() []map[string]string {
	f.t.Helper()
	var got struct {
		Data []map[string]string `json:"data"`
	}
	query := url.Values{"match[]": {`{__name__=~"probectl_.+"}`}}
	if !f.read("/api/v1/series?"+query.Encode(), &got) {
		return nil
	}
	return got.Data
}

// promtool runs the stock Prometheus client against the control plane's
// datasource API with the tenant's credential and trust anchor.
func (f *federator) promtool(server string, args ...string) (string, error) {
	f.t.Helper()
	run := []string{"run", "--rm", "--pull=never", "--user", f.lab.user, "--network", f.lab.network,
		"--volume", f.files + ":/etc/probectl:ro", "--entrypoint", "/bin/promtool", f.image, "query"}
	run = append(run, args[0], "--http.config.file=/etc/probectl/http.yml", "-o", "json", server)
	return f.lab.try(time.Minute, append(run, args[1:]...)...)
}

// grafana is an operator-supplied Grafana the optional leg drives through
// Grafana's own HTTP API.
type grafana struct {
	t        *testing.T
	base     string
	password string
}

// startGrafana runs the supplied image with its outbound reporting off and
// waits for its API.
func startGrafana(t *testing.T, l *lab, image string) *grafana {
	t.Helper()
	g := &grafana{t: t, password: throwaway(t, 24)}
	name := l.start("grafana", image, map[string]string{
		"GF_SECURITY_ADMIN_USER": "admin", "GF_SECURITY_ADMIN_PASSWORD": g.password,
		"GF_ANALYTICS_REPORTING_ENABLED": "false", "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
		"GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false", "GF_NEWS_NEWS_FEED_ENABLED": "false",
		"GF_PLUGINS_PREINSTALL_DISABLED": "true", "GF_PUBLIC_DASHBOARDS_ENABLED": "false",
	}, []string{"--publish", "127.0.0.1::3000"})
	g.base = "http://127.0.0.1:" + l.publishedPort(name, "3000/tcp")
	shipped.Await(t, "the operator-supplied Grafana's API", 3*time.Minute, func() bool {
		code, _ := g.api(http.MethodGet, "/api/health", nil)
		return code == http.StatusOK
	})
	return g
}

// api calls Grafana's own HTTP API as its administrator.
func (g *grafana) api(method, path string, body any) (int, []byte) {
	g.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			g.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(g.t.Context(), method, g.base+path, reader)
	if err != nil {
		g.t.Fatal(err)
	}
	req.SetBasicAuth("admin", g.password)
	req.Header.Set("Content-Type", "application/json")
	resp, err := crypto.HardenedHTTPClient(30 * time.Second).Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, raw
}

// addDatasource provisions a Prometheus datasource the documented way: proxy
// access, POST, the tenant's credential as a header, the control plane's CA.
func (g *grafana) addDatasource(name, target, caPEM, token string) string {
	g.t.Helper()
	code, raw := g.api(http.MethodPost, "/api/datasources", map[string]any{
		"name": name, "type": "prometheus", "access": "proxy", "url": target,
		"jsonData":       map[string]any{"httpMethod": "POST", "tlsAuthWithCACert": true, "tlsSkipVerify": false, "httpHeaderName1": "Authorization"},
		"secureJsonData": map[string]string{"tlsCACert": caPEM, "httpHeaderValue1": "Bearer " + token},
	})
	var made struct {
		Datasource struct {
			UID string `json:"uid"`
		} `json:"datasource"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &made) != nil || made.Datasource.UID == "" {
		g.t.Fatalf("Grafana refused the %s datasource: HTTP %d", name, code)
	}
	return made.Datasource.UID
}

// query runs one instant expression through Grafana's /api/ds/query and
// returns the label sets of the frames it answers with.
func (g *grafana) query(uid, expr string) (int, []map[string]string, string) {
	g.t.Helper()
	code, raw := g.api(http.MethodPost, "/api/ds/query", map[string]any{
		"from": "now-15m", "to": "now",
		"queries": []map[string]any{{
			"refId": "A", "datasource": map[string]string{"uid": uid, "type": "prometheus"},
			"expr": expr, "instant": true, "range": false, "format": "time_series", "intervalMs": 15000, "maxDataPoints": 100,
		}},
	})
	var got struct {
		Results map[string]struct {
			Error  string `json:"error"`
			Frames []struct {
				Schema struct {
					Fields []struct {
						Labels map[string]string `json:"labels"`
					} `json:"fields"`
				} `json:"schema"`
			} `json:"frames"`
		} `json:"results"`
	}
	if json.Unmarshal(raw, &got) != nil {
		g.t.Fatalf("Grafana answered /api/ds/query with an unreadable body: HTTP %d", code)
	}
	var labels []map[string]string
	for _, frame := range got.Results["A"].Frames {
		for _, field := range frame.Schema.Fields {
			if len(field.Labels) > 0 {
				labels = append(labels, field.Labels)
			}
		}
	}
	return code, labels, got.Results["A"].Error
}

// enrollWithToken redeems a join token with the shipped agent.
func enrollWithToken(t *testing.T, stack *shipped.Stack, token, name string, index int) {
	t.Helper()
	dir := filepath.Join(stack.Dir, fmt.Sprintf("shared-name-%d", index))
	cmd := exec.Command(stack.Agent, "enroll", "--server", stack.BaseURL, "--token-stdin",
		"--dir", dir, "--ca-file", stack.CAFile, "--hostname", name)
	cmd.Stdin = strings.NewReader(token + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("enroll the shared-name agent: %v\n%s", err, out)
	}
}
