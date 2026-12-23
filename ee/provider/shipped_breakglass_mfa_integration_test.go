// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.

//go:build integration

package provider

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// keycloakImage is Keycloak 26, a real identity provider that asks for a second
// factor and says so in the signed ID token (amr).
const keycloakImage = "quay.io/keycloak/keycloak@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3"

// keycloakPerson signs in with a password and, when otp is set, a second factor.
type keycloakPerson struct{ email, otp string }

type keycloak struct {
	env      map[string]string // the control plane's identity provider settings
	cert     string
	password string
}

// startKeycloak runs a throwaway Keycloak over TLS with one realm: a client for
// the control plane, these people, and a sign-in flow that asks for a one-time
// code from everybody who has a second factor.
func startKeycloak(t *testing.T, people ...keycloakPerson) keycloak {
	t.Helper()
	redirect := os.Getenv("PROBECTL_TEST_DEX_REDIRECT_URL")
	if redirect == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_TEST_DEX_REDIRECT_URL not set: the shipped stack listens on that port")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	issueLocalhostCertificate(t, dir)
	const port = "18445"
	issuer := "https://localhost:" + port + "/realms/probectl"
	k := keycloak{cert: filepath.Join(dir, "tls.crt"), password: "keycloak-" + strconv.FormatInt(time.Now().UnixNano(), 36)}
	secret := "client-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	k.env = map[string]string{"PROBECTL_OIDC_ISSUER": issuer, "PROBECTL_OIDC_CLIENT_ID": "probectl",
		"PROBECTL_OIDC_CLIENT_SECRET": secret, "PROBECTL_OIDC_CA_FILE": filepath.Join(dir, "ca.crt")}

	var users []map[string]any
	for _, person := range people {
		credentials := []map[string]any{{"type": "password", "value": k.password}}
		if person.otp != "" {
			value, _ := json.Marshal(map[string]string{"value": person.otp})
			credentials = append(credentials, map[string]any{"type": "otp", "secretData": string(value),
				"credentialData": `{"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"}`})
		}
		name, _, _ := strings.Cut(person.email, "@")
		users = append(users, map[string]any{"username": person.email, "email": person.email, "emailVerified": true, "enabled": true,
			"firstName": name, "lastName": "Example", "credentials": credentials})
	}
	reference := func(alias string) map[string]any {
		return map[string]any{"alias": alias, "config": map[string]string{"default.reference.value": alias, "default.reference.maxAge": "3600"}}
	}
	step := func(authenticator, requirement, config string, priority int) map[string]any {
		out := map[string]any{"authenticator": authenticator, "requirement": requirement, "priority": priority, "authenticatorFlow": false}
		if config != "" {
			out["authenticatorConfig"] = config
		}
		return out
	}
	subflow := func(alias, requirement string, priority int) map[string]any {
		return map[string]any{"flowAlias": alias, "requirement": requirement, "priority": priority, "authenticatorFlow": true}
	}
	flow := func(alias string, topLevel bool, executions ...map[string]any) map[string]any {
		return map[string]any{"alias": alias, "providerId": "basic-flow", "topLevel": topLevel, "builtIn": false, "authenticationExecutions": executions}
	}
	realm, err := json.Marshal(map[string]any{
		"realm": "probectl", "enabled": true, "sslRequired": "all", "users": users, "browserFlow": "sign-in",
		"clients": []map[string]any{{"clientId": "probectl", "secret": secret, "enabled": true, "protocol": "openid-connect",
			"publicClient": false, "standardFlowEnabled": true, "directAccessGrantsEnabled": false, "redirectUris": []string{redirect},
			"protocolMappers": []map[string]any{{"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper",
				"config": map[string]string{"id.token.claim": "true"}}}}},
		"authenticatorConfig": []map[string]any{reference("pwd"), reference("otp")},
		"authenticationFlows": []map[string]any{
			flow("sign-in", true, subflow("sign-in forms", "ALTERNATIVE", 10)),
			flow("sign-in forms", false, step("auth-username-password-form", "REQUIRED", "pwd", 10), subflow("sign-in second factor", "CONDITIONAL", 20)),
			flow("sign-in second factor", false, step("conditional-user-configured", "REQUIRED", "", 10), step("auth-otp-form", "REQUIRED", "otp", 20)),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The container runs as another user, and nothing here outlives the test.
	if err := os.WriteFile(filepath.Join(dir, "realm.json"), realm, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{".": 0o755, "tls.crt": 0o644, "tls.key": 0o644, "realm.json": 0o644} {
		if err := os.Chmod(filepath.Join(dir, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	name := "probectl-test-keycloak-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	out, err := exec.Command("docker", "run", "-d", "--name", name, "-p", "127.0.0.1:"+port+":8443",
		"-v", dir+":/run/keycloak:ro", "-v", filepath.Join(dir, "realm.json")+":/opt/keycloak/data/import/realm.json:ro", keycloakImage,
		"start-dev", "--import-realm", "--hostname=https://localhost:"+port,
		"--https-certificate-file=/run/keycloak/tls.crt", "--https-certificate-key-file=/run/keycloak/tls.key").CombinedOutput()
	if err != nil {
		t.Fatalf("start Keycloak: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := exec.Command("docker", "logs", "--tail", "60", name).CombinedOutput()
			t.Logf("Keycloak log tail:\n%s", log)
		}
		_ = exec.Command("docker", "rm", "-f", "-v", name).Run()
	})
	client, err := crypto.HardenedHTTPClientWithCAFile(5*time.Second, filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	shipped.Await(t, "Keycloak's realm", 3*time.Minute, func() bool {
		resp, err := client.Get(issuer + "/.well-known/openid-configuration")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	return k
}

// issueLocalhostCertificate writes ca.crt, tls.crt and tls.key for one day, the
// way scripts/ci_dex.sh does for Dex.
func issueLocalhostCertificate(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "san.cnf"), []byte("subjectAltName=DNS:localhost,IP:127.0.0.1"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{
		"req -x509 -newkey rsa:2048 -nodes -days 1 -keyout ca.key -out ca.crt -subj /CN=probectl-test-keycloak-ca",
		"req -newkey rsa:2048 -nodes -keyout tls.key -out tls.csr -subj /CN=localhost",
		"x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out tls.crt -days 1 -extfile san.cnf",
	} {
		cmd := exec.Command("openssl", strings.Fields(args)...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %s: %v\n%s", args, err, out)
		}
	}
}

// signIn is one person's real sign-in at Keycloak's own pages, back to the
// control plane. It returns the session cookie the browser holds.
func (k keycloak) signIn(t *testing.T, stack *shipped.Stack, tenant string, person keycloakPerson) string {
	t.Helper()
	steps := []testsupport.RenderStep{{Fill: "#username", Value: person.email}, {Fill: "#password", Value: k.password}, {Click: "Sign In"}}
	if person.otp != "" {
		steps = append(steps, testsupport.RenderStep{Fill: "#otp", Value: crypto.TOTPNow([]byte(person.otp), time.Now())}, testsupport.RenderStep{Click: "Sign In"})
	}
	res := testsupport.RenderUI(t, testsupport.RenderSpec{URL: stack.BaseURL + "/auth/login?tenant=" + tenant,
		TrustCertFiles: []string{stack.ServerCert, k.cert}, CAFile: stack.CAFile, Expect: []string{"Sign in to your account"}, Steps: steps})
	cookie := res.Cookie(auth.SessionCookie)
	if cookie == "" {
		t.Fatalf("%s holds no session after signing in", person.email)
	}
	return cookie
}

func installIRKey(t *testing.T, stack *shipped.Stack, tenant, publicKey string) {
	t.Helper()
	raw, err := os.ReadFile(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(stack.Control, "ir-key-install", tenant, "-dir", filepath.Join(stack.Dir, "ir"))
	cmd.Stdin = bytes.NewReader(raw)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ir-key-install: %v\n%s", err, out)
	}
}

// grantInvestigator puts a person into the ir-investigator group the only way
// there is: the tenant's directory sync.
func grantInvestigator(t *testing.T, stack *shipped.Stack, tenant, email string) {
	t.Helper()
	var token string
	for line := range strings.Lines(stack.Subcommand(t, "scim-token", "-tenant", tenant, "-name", "directory")) {
		if line = strings.TrimSpace(line); line != "" && !strings.ContainsAny(line, " {") {
			token = line // the log lines around it are JSON
		}
	}
	if token == "" {
		t.Fatal("scim-token printed no token")
	}
	call := func(method, path string, body map[string]any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(t.Context(), method, stack.BaseURL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/scim+json")
		response, err := stack.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		answer, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		var out map[string]any
		if response.StatusCode/100 != 2 || json.Unmarshal(answer, &out) != nil {
			t.Fatalf("%s %s: %d %s", method, path, response.StatusCode, answer)
		}
		return out
	}
	var person map[string]any
	known := call(http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(fmt.Sprintf("userName eq %q", email)), nil)
	if listed, _ := known["Resources"].([]any); len(listed) == 1 {
		person, _ = listed[0].(map[string]any) // an administrator already
	} else {
		person = call(http.MethodPost, "/scim/v2/Users", map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
			"userName": email, "active": true, "emails": []map[string]any{{"value": email, "primary": true}}})
	}
	member := []map[string]any{{"value": person["id"]}}
	groups := call(http.MethodGet, "/scim/v2/Groups", nil)
	if listed, _ := groups["Resources"].([]any); len(listed) != 0 {
		for _, entry := range listed {
			if group, _ := entry.(map[string]any); group["displayName"] == "ir-investigator" {
				call(http.MethodPatch, "/scim/v2/Groups/"+group["id"].(string), map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
					"Operations": []map[string]any{{"op": "add", "path": "members", "value": member}}})
				return
			}
		}
	}
	call(http.MethodPost, "/scim/v2/Groups", map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "ir-investigator", "members": member})
}

// The two things that need somebody's second factor, on the shipped control plane
// with a real identity provider: a provider operator reads a tenant's results only
// between that tenant's consent and its withdrawal, and an investigator of the
// tenant learns who that operator was only after signing in with a second factor.
func TestConsentedReadAndRevealAfterARealSecondFactor(t *testing.T) {
	admin := keycloakPerson{"ada@acme.example", "acme-admin-second-factor"}
	investigator := keycloakPerson{"ivy@acme.example", "acme-investigator-factor"}
	oneFactor := keycloakPerson{"olaf@acme.example", ""}
	stranger := keycloakPerson{"bob@globex.example", "globex-investigator-key"}
	idp := startKeycloak(t, admin, investigator, oneFactor, stranger)
	stack := shipped.Start(t, shipped.Options{Name: "breakglassmfa", TenantBand: 3, Env: idp.env})
	const operatorEmail = "root@msp-breakglass.example"
	operator := map[string]string{"PROBECTL_API_TOKEN": stack.OnboardOperator(t, operatorEmail)}
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	var tenants [2]string
	for i, name := range []string{"acme", "globex"} {
		var tenant struct{ ID string }
		stack.MustCLI(t, operator, &tenant, "provider", "create-tenant", "--body", fmt.Sprintf(`{"slug":%q,"name":%q}`, name+"-"+stamp, name))
		tenants[i] = tenant.ID
	}
	acme, globex := tenants[0], tenants[1]

	// The tenant's key for sealed attribution, made and installed the way
	// docs/audit.md says: the private half never reaches the control plane until an
	// investigation mounts it.
	escrow, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(escrow, 0o700); err != nil { // the command writes a private key to nothing less
		t.Fatal(err)
	}
	public, sealed := filepath.Join(escrow, "public"), filepath.Join(escrow, "private")
	unlock, err := crypto.Random(32)
	if err != nil {
		t.Fatal(err)
	}
	unlockKey, unlockFile := base64.StdEncoding.EncodeToString(unlock), filepath.Join(escrow, "unlock.b64")
	for _, directory := range []string{public, sealed} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(unlockFile, []byte(unlockKey), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range tenants {
		private := filepath.Join(escrow, tenant+".pem")
		stack.MustCLI(t, nil, nil, "audit", "ir-keygen", tenant, "--public-key-dir", public, "--private-key-file", private)
		installIRKey(t, stack, tenant, filepath.Join(public, tenant+".pem"))
		stack.MustCLI(t, nil, nil, "audit", "seal-private-key", tenant, "--private-key-file", private, "--unlock-key-file", unlockFile,
			"--unlock-key-id", "operator-ir-unlock-v1", "--output-dir", sealed)
	}

	// Both tenants measure something, so that a read can show one and not the other.
	for i, name := range []string{"acme", "globex"} {
		agent := uuid.NewString()
		stack.StartAgent(t, stack.EnrollAgent(t, tenants[i], agent, name+"-probe"), name+"-probe", []string{"noop"},
			fmt.Sprintf("canaries:\n  - type: noop\n    target: %q\n    interval: 1s\n    timeout: 1s\n", name+"-private-target"))
	}
	for _, grant := range []struct{ tenant, email string }{{acme, admin.email}, {globex, stranger.email}} {
		stack.Subcommand(t, "bootstrap-admin", "-tenant", grant.tenant, "-email", grant.email)
	}
	adminCookie := idp.signIn(t, stack, acme, admin)
	shipped.Await(t, "acme's own result", time.Minute, func() bool {
		code, body := stack.Do(t, adminCookie, http.MethodGet, "/v1/results/latest", nil)
		return code == http.StatusOK && strings.Contains(string(body), "acme-private-target")
	})

	// Request, consent, read, withdraw.
	var grant Grant
	stack.MustCLI(t, operator, &grant, "provider", "request-breakglass", "--body",
		fmt.Sprintf(`{"tenant_id":%q,"reason":"INC-71 acme probe silent","ttl_minutes":30}`, acme))
	if grant.OperatorID == "" || grant.OperatorEmail != operatorEmail {
		t.Fatalf("the grant does not say who asked: %+v", grant)
	}
	refused := func(when string) {
		t.Helper()
		if out, stderr, code := stack.CLI(operator, "provider", "breakglass-results", grant.ID); code == 0 || !strings.Contains(stderr, "breakglass_not_active") {
			t.Fatalf("%s the operator read the tenant's results: exit %d %s%s", when, code, stderr, out)
		}
	}
	refused("before consent")
	if code, body := stack.Do(t, adminCookie, http.MethodPost, "/provider/v1/consent/"+grant.ID, map[string]string{"decision": "approve"}); code != http.StatusOK {
		t.Fatalf("the tenant's consent: %d %s", code, body)
	}
	out, stderr, code := stack.CLI(operator, "provider", "breakglass-results", grant.ID)
	if code != 0 || !strings.Contains(out, "acme-private-target") || strings.Contains(out, "globex-private-target") {
		t.Fatalf("the consented read: exit %d, want acme's results alone: %s%s", code, stderr, out)
	}
	if code, body := stack.Do(t, adminCookie, http.MethodPost, "/provider/v1/consent/"+grant.ID+"/revoke", nil); code != http.StatusOK {
		t.Fatalf("the tenant withdrew its consent: %d %s", code, body)
	}
	refused("after the tenant withdrew its consent")

	// The provider's own record of that read holds no name, only a reference.
	var stream struct{ Items []audit.Event }
	stack.MustCLI(t, operator, &stream, "provider", "audit", "--query", "action=breakglass_access")
	var reference string
	for _, event := range stream.Items {
		if event.Action == "provider.breakglass_access" {
			reference = event.Hash
		}
	}
	if reference == "" {
		t.Fatalf("the provider stream holds no consented read: %+v", stream.Items)
	}

	// The investigation mounts the sealed private keys, and only then.
	stack.RestartControl(t, "control-investigation", map[string]string{"PROBECTL_IR_PRIVATE_KEY_DIR": sealed,
		"PROBECTL_IR_UNLOCK_KEY": unlockKey, "PROBECTL_IR_UNLOCK_KEY_ID": "operator-ir-unlock-v1"})
	reveal := func(cookie string) (int, string) {
		t.Helper()
		code, body := stack.Do(t, cookie, http.MethodPost, "/v1/audit/ir/"+reference+"/reveal", map[string]string{"reason": "case IR-42"})
		return code, string(body)
	}
	cookies := map[string]string{}
	for _, person := range []struct {
		tenant string
		keycloakPerson
	}{{acme, investigator}, {acme, oneFactor}, {globex, stranger}} {
		grantInvestigator(t, stack, person.tenant, person.email)
		cookies[person.email] = idp.signIn(t, stack, person.tenant, person.keycloakPerson)
	}
	if code, body := reveal(cookies[oneFactor.email]); code != http.StatusForbidden || !strings.Contains(body, "multi-factor") || strings.Contains(body, grant.OperatorID) {
		t.Fatalf("an investigator with one factor: %d %s", code, body)
	}
	if code, body := reveal(adminCookie); code != http.StatusForbidden || strings.Contains(body, grant.OperatorID) {
		t.Fatalf("an administrator who is no investigator: %d %s", code, body)
	}
	if code, body := reveal(cookies[stranger.email]); code != http.StatusNotFound || strings.Contains(body, grant.OperatorID) {
		t.Fatalf("another tenant's investigator: %d %s", code, body)
	}
	code, body := reveal(cookies[investigator.email])
	var record struct {
		Operator string `json:"operator"`
		TenantID string `json:"tenant_id"`
		Grant    string `json:"grant"`
		EventRef string `json:"event_ref"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &record) != nil || record.Operator != grant.OperatorID || record.TenantID != acme ||
		record.Grant != grant.ID || record.EventRef != reference {
		t.Fatalf("the reveal after a real second factor: %d %s", code, body)
	}
	t.Log("break-glass PASS: consented read between consent and withdrawal; reveal only for an investigator who signed in with a second factor at Keycloak")
}
