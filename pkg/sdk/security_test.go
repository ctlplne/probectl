// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package sdk

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

func TestSDKRefusesBearerOnPlaintextBaseURL(t *testing.T) {
	var requests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer plain.Close()
	client := NewClient(plain.URL, WithToken("sentinel"))
	if _, err := client.GetVersion(context.Background(), GetVersionRequest{}); err == nil {
		t.Fatal("plaintext SDK call with bearer succeeded")
	}
	if _, err := client.DownloadDashboardReportArtifactTo(context.Background(), DownloadDashboardReportArtifactRequest{Id: "artifact"}, io.Discard, 1024); err == nil {
		t.Fatal("plaintext report download with bearer succeeded")
	}
	client.BaseURL = plain.URL // exported field must be checked again at dispatch
	if _, err := client.GetVersion(context.Background(), GetVersionRequest{}); err == nil {
		t.Fatal("mutated plaintext base URL was accepted")
	}
	if requests.Load() != 0 {
		t.Fatalf("plaintext server saw %d requests", requests.Load())
	}
}

func TestSDKRefusesHTTPSRedirectToPlaintext(t *testing.T) {
	var requests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	client := NewClient(secure.URL, WithToken("sentinel"), WithHTTPClient(secure.Client()))
	if _, err := client.GetVersion(context.Background(), GetVersionRequest{}); err == nil {
		t.Fatal("HTTPS to HTTP redirect succeeded")
	}
	if requests.Load() != 0 {
		t.Fatalf("plaintext redirect target saw %d requests", requests.Load())
	}
}

func TestSDKRedirectsStayOnOriginalHTTPSOrigin(t *testing.T) {
	var foreignRequests atomic.Int32
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		foreignRequests.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer foreign.Close()
	var localRequests atomic.Int32
	var redirectForeign atomic.Bool
	redirectForeign.Store(true)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localRequests.Add(1)
		switch r.URL.Path {
		case "/version":
			if redirectForeign.Load() {
				http.Redirect(w, r, foreign.URL+"/version", http.StatusTemporaryRedirect)
			} else {
				http.Redirect(w, r, "/local", http.StatusTemporaryRedirect)
			}
		case "/local":
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer secure.Close()
	client := NewClient(secure.URL, WithToken("sentinel"), WithHTTPClient(secure.Client()))
	if _, err := client.GetVersion(context.Background(), GetVersionRequest{}); err == nil {
		t.Fatal("cross-origin HTTPS redirect succeeded")
	}
	if foreignRequests.Load() != 0 || localRequests.Load() != 1 {
		t.Fatalf("redirect counts local=%d foreign=%d", localRequests.Load(), foreignRequests.Load())
	}
	redirectForeign.Store(false)
	if _, err := client.GetVersion(context.Background(), GetVersionRequest{}); err != nil {
		t.Fatalf("same-origin HTTPS redirect was refused: %v", err)
	}
	if foreignRequests.Load() != 0 || localRequests.Load() != 3 {
		t.Fatalf("same-origin redirect counts local=%d foreign=%d", localRequests.Load(), foreignRequests.Load())
	}
}

func TestSDKRejectsMalformedBaseURLsBeforeDispatch(t *testing.T) {
	for _, base := range []string{
		"http://localhost:8080", "https://user:pass@example.test", "https://example.test?token=x",
		"https://example.test#frag", "https://example.test:0", "https://example.test/a/../b", "relative/path",
	} {
		client := NewClient(base, WithToken("sentinel"))
		if _, err := client.validatedBaseURL(); err == nil {
			t.Errorf("unsafe base %q accepted", base)
		}
	}
}

func TestSDKRechecksRedirectAfterCustomCallback(t *testing.T) {
	var plaintextRequests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plaintextRequests.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/local", http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	hc := secure.Client()
	hc.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		u, err := url.Parse(plain.URL + req.URL.Path)
		if err == nil {
			req.URL = u
		}
		return err
	}
	client := NewClient(secure.URL, WithToken("sentinel"), WithHTTPClient(hc))
	if _, err := client.GetVersion(context.Background(), GetVersionRequest{}); err == nil {
		t.Fatal("custom redirect callback downgraded a bearer request")
	}
	if plaintextRequests.Load() != 0 {
		t.Fatal("plaintext redirect target received a request")
	}
}
