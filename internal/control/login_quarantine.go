// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"encoding/base64"
	"html/template"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/branding"
	"github.com/ctlplne/probectl/internal/crypto"
)

// Fixed product tokens only. The emergency page does not load the SPA bundle
// or interpolate deployment and customer theme settings into its stylesheet.
const signInRefusalStyle = `
:root {
	color-scheme: light dark;
	--attribution-background: #231b16;
	--attribution-foreground: #fffefa;
	--attribution-border-color: #8e480b;
	--attribution-min-height: 24px;
	--attribution-radius: 999px;
}
.identity { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
.identity strong { min-inline-size: 0; overflow-wrap: anywhere; }
.attribution {
	display: inline-flex; flex: none; align-items: center; gap: 0.25rem;
	min-block-size: var(--attribution-min-height); padding-inline: 0.5rem;
	border: 1px solid var(--attribution-border-color); border-radius: var(--attribution-radius);
	background: var(--attribution-background); color: var(--attribution-foreground);
	font-size: 0.875rem;
}
.attribution svg { inline-size: 14px; block-size: 14px; flex: none; }
.attribution:focus-visible {
	outline: 2px solid var(--attribution-foreground);
	outline-offset: 2px; box-shadow: 0 0 0 5px var(--attribution-background);
}
`

var signInRefusalCSP = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; style-src 'sha256-" +
	base64.StdEncoding.EncodeToString(crypto.Hash([]byte(signInRefusalStyle))) + "'"

// This page needs no app bundle, scripts, remote assets or storage.
// Browser-native semantic HTML keeps recovery usable when tenant storage is held.
var signInRefusalPage = template.Must(template.New("sign-in-refusal").Parse(`{{define "mark"}}<svg aria-hidden="true" viewBox="0 0 32 32" width="26" height="26" xmlns="http://www.w3.org/2000/svg">
<circle cx="16" cy="16" r="16" fill="#8e480b"/>
<circle cx="16" cy="16" r="10" fill="none" stroke="#fffefa" stroke-width="2.2"/>
<circle cx="16" cy="16" r="4.2" fill="none" stroke="#fffefa" stroke-width="1.8"/>
<circle cx="16" cy="16" r="1.8" fill="#fffefa"/>
</svg>{{end}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><title>{{.Title}} · {{if .Customer}}{{.Customer}} · {{.Attribution}}{{else}}probectl{{end}}</title><style>` + signInRefusalStyle + `</style></head>
<body><main><p class="identity">{{if .Customer}}<strong><bdi>{{.Customer}}</bdi></strong> <a class="attribution" href="{{.AttributionURL}}">{{template "mark"}} {{.Attribution}}</a>{{else}}{{template "mark"}} probectl{{end}}</p><h1>{{.Title}}</h1>
<p>{{.Message}}</p><p>Error: <code>{{.Code}}</code></p>
{{if .RequestID}}<p>Request ID: <code>{{.RequestID}}</code></p>{{end}}
<p>{{.Advice}}</p>
<nav aria-label="Sign-in recovery"><a href="{{.Retry}}">Retry sign-in</a> · <a href="{{.Console}}">Return to console</a></nav>
</main></body></html>`))

func acceptsLoginHTML(accept string) bool {
	for _, part := range strings.Split(accept, ",") {
		media, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil || media != "text/html" {
			continue
		}
		quality := 1.0
		if raw, ok := params["q"]; ok {
			quality, err = strconv.ParseFloat(raw, 64)
			if err != nil {
				continue
			}
		}
		if quality > 0 && quality <= 1 {
			return true
		}
	}
	return false
}

// samlTenantRoute matches the browser half of a SAML sign-in.
var samlTenantRoute = regexp.MustCompile(`^/auth/saml/([^/]+)/(login|acs)$`)

// isBrowserSignIn reports whether r is a step of signing in that a person sees
// in the address bar, so a refusal there needs a page rather than JSON.
func isBrowserSignIn(r *http.Request) bool {
	switch {
	case !acceptsLoginHTML(r.Header.Get("Accept")):
		return false
	case r.URL.Path == "/auth/login", r.URL.Path == "/auth/callback":
		return r.Method == http.MethodGet
	default:
		return samlTenantRoute.MatchString(r.URL.Path)
	}
}

// signInRefusal is what the page says for one refusal.
func signInRefusal(domain *apierror.Error) (title, message, advice string) {
	switch domain.Code {
	case string(apierror.CodeTenantQuarantined):
		return "Sign-in temporarily unavailable", domain.Message,
			"Contact your deployment operator. After the tenant is restored, retry sign-in."
	case string(apierror.CodeTenantOffboarded):
		return "This tenant is closed", "Nobody can sign in to it any more.",
			"If you did not expect that, contact your administrator."
	}
	message = strings.TrimSpace(domain.Message)
	if first, size := utf8.DecodeRuneInString(message); size > 0 {
		message = string(unicode.ToUpper(first)) + message[size:]
	}
	if message != "" && !strings.ContainsAny(message[len(message)-1:], ".!?") {
		message += "."
	}
	return "Sign-in did not work", message,
		"Try again. If it keeps happening, give your administrator the error and the request ID."
}

// writeSignInRefusalPage changes only how a browser shows a refused sign-in.
// The status and the enforcement stay the same; API callers keep JSON.
func writeSignInRefusalPage(w http.ResponseWriter, r *http.Request, domain *apierror.Error, status int, requestID string) bool {
	if !isBrowserSignIn(r) {
		return false
	}
	retry, console := "/auth/login", "/ui/"
	// Keep only the validated public routing hint, never callback credentials,
	// arbitrary return destinations or the rest of the incoming query string.
	if tenant := r.URL.Query().Get("tenant"); uuidRe.MatchString(tenant) {
		retry += "?tenant=" + tenant
		console += "?login_tenant=" + tenant
	} else if route := samlTenantRoute.FindStringSubmatch(r.URL.Path); route != nil && uuidRe.MatchString(route[1]) {
		retry = "/auth/saml/" + route[1] + "/login"
		console += "?login_tenant=" + route[1]
	}
	title, message, advice := signInRefusal(domain)
	var body bytes.Buffer
	view := struct {
		Title, Message, Advice, Code, RequestID, Retry, Console string
		Customer, Attribution, AttributionURL                   string
	}{
		Title: title, Message: message, Advice: advice,
		Code: domain.Code, RequestID: requestID, Retry: retry, Console: console,
		Customer: branding.Output(r.Context()).CustomerName(), Attribution: branding.Attribution, AttributionURL: branding.AttributionURL,
	}
	if err := signInRefusalPage.Execute(&body, view); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", signInRefusalCSP)
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
	return true
}
