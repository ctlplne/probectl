// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/logging"
)

func TestHTTPStatusMapping(t *testing.T) {
	cases := []struct {
		kind apierror.Kind
		want int
	}{
		{apierror.KindBadRequest, http.StatusBadRequest},
		{apierror.KindUnauthorized, http.StatusUnauthorized},
		{apierror.KindForbidden, http.StatusForbidden},
		{apierror.KindNotFound, http.StatusNotFound},
		{apierror.KindConflict, http.StatusConflict},
		{apierror.KindValidation, http.StatusUnprocessableEntity},
		{apierror.KindInternal, http.StatusInternalServerError},
		{apierror.KindUnavailable, http.StatusServiceUnavailable},
		{apierror.KindTooLarge, http.StatusRequestEntityTooLarge},
		{apierror.KindUnsupportedMediaType, http.StatusUnsupportedMediaType},
	}
	for _, c := range cases {
		if got := httpStatus(c.kind); got != c.want {
			t.Errorf("httpStatus(%v) = %d, want %d", c.kind, got, c.want)
		}
	}
}

func TestAPIHandlerMapsErrors(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"not_found", apierror.NotFound("nope"), http.StatusNotFound, "not_found"},
		{"validation", apierror.Validation("bad"), http.StatusUnprocessableEntity, "validation"},
		{"conflict", apierror.Conflict("dup"), http.StatusConflict, "conflict"},
		{"unauthorized", apierror.Unauthorized("no"), http.StatusUnauthorized, "unauthorized"},
		{"forbidden", apierror.Forbidden("no"), http.StatusForbidden, "forbidden"},
		{"too_large", apierror.TooLarge("no"), http.StatusRequestEntityTooLarge, "too_large"},
		{"internal", apierror.Internal("boom"), http.StatusInternalServerError, "internal"},
		{"plain", errors.New("leaky internal detail"), http.StatusInternalServerError, "internal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := apiHandler(func(http.ResponseWriter, *http.Request) error { return c.err })
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
			if rec.Code != c.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, c.wantStatus)
			}
			var body errorBody
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body.Error.Code != c.wantCode {
				t.Errorf("code = %q, want %q", body.Error.Code, c.wantCode)
			}
			// A non-domain error must not leak its internal detail to the client.
			if c.name == "plain" && body.Error.Message != "internal error" {
				t.Errorf("plain error leaked detail to client: %q", body.Error.Message)
			}
		})
	}
}

// TestACallerWhoLeavesIsNoServerError: closing a page stops its queries. A
// query that fails for any other reason stays a 500 in the log.
func TestACallerWhoLeavesIsNoServerError(t *testing.T) {
	for _, tc := range []struct {
		name string
		left bool
		err  error
		want int
	}{
		{"the caller left", true, fmt.Errorf("list tests: %w", context.Canceled), statusClientClosedRequest},
		{"the caller left, and something else broke", true, errors.New("disk full"), http.StatusInternalServerError},
		{"the server stopped a query of its own", false, fmt.Errorf("list tests: %w", context.Canceled), http.StatusInternalServerError},
		{"the caller left before a refusal", true, apierror.NotFound("no such test"), http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			ctx, cancel := context.WithCancel(logging.WithLogger(t.Context(), slog.New(slog.NewTextHandler(&log, nil))))
			defer cancel()
			if tc.left {
				cancel()
			}
			rec := httptest.NewRecorder()
			writeError(rec, httptest.NewRequest(http.MethodGet, "/v1/tests", nil).WithContext(ctx), tc.err)
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d", rec.Code, tc.want)
			}
			if logged := strings.Contains(log.String(), "level=ERROR"); logged != (tc.want == http.StatusInternalServerError) {
				t.Errorf("logged as an error: %v\n%s", logged, log.String())
			}
		})
	}
}

// TestAClosedPageIsNoFailedCredential: a warning about a credential must mean
// one that was refused, or nobody will read them.
func TestAClosedPageIsNoFailedCredential(t *testing.T) {
	for _, left := range []bool{false, true} {
		var log bytes.Buffer
		server := &Server{log: slog.New(slog.NewTextHandler(&log, nil))}
		ctx, cancel := context.WithCancel(t.Context())
		if left {
			cancel()
		}
		server.logResolveFailure(ctx, "session resolve failed", errors.New("commit tenant tx: conn closed"), "tenant_id", "red")
		cancel()
		if warned := strings.Contains(log.String(), "level=WARN"); warned == left {
			t.Errorf("caller left %v: warned %v\n%s", left, warned, log.String())
		}
		if !left && !strings.Contains(log.String(), "tenant_id=red") {
			t.Errorf("the warning lost its tenant: %s", log.String())
		}
	}
}
