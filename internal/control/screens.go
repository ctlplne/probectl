// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A screen in a hallway shows one board and stays signed in. Nobody signs in there as themselves: whoever sets it up gets a
// code for ten minutes and types it at the screen, which has a credential of its own from then on.
//
// That credential is an API token, so it is in the list of tokens, is revoked there, and ends with the person it belongs to.
// But it only works as the cookie of a screen (not as a bearer, and not for MCP), and it opens the board and what its panels
// ask for, and nothing else, whatever that person may do.

const (
	screenCookie = "probectl_screen"
	// Marks among the scopes of a token. They are no rights, and no caller can ask for them (validateTokenCreationScopes).
	screenMark     = "screen:"      // a screen; the ID of its board follows
	screenCodeMark = "screen-code:" // a code that was not used yet; the days that the screen lasts, and the ID of the board
	screenMFA      = "screen-mfa"   // whoever set it up had signed in with a second factor

	screenCodeTTL     = 10 * time.Minute
	screenCodeLength  = 8
	screenCodeLetters = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // 32 that nobody takes for another
	screenLongestDays = int(apiTokenMaxTTL / (24 * time.Hour))
)

// screenRights is what the panels of a board read.
var screenRights = []string{permTestRead, ai.PermMetricsRead, permAlertRead, permIncidentRead, permAgentRead, permFlowRead}

// screenMayAsk says what a screen may ask for: its board, and what the panels of a board read.
func screenMayAsk(board string, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/v1/custom-dashboards/" + board, "/v1/me", "/v1/tests", "/v1/agents", "/v1/incidents", "/v1/alerts/active", "/v1/flows/top":
		return true
	case "/v1/grafana/api/v1/query_range": // of all the metrics, those that a panel draws
		query := r.URL.Query().Get("query")
		return strings.HasPrefix(query, "probectl_probe_") || strings.HasPrefix(query, "probectl_flow_bits_per_second{")
	}
	return false
}

// screenReads keeps the audit trail readable: a screen asks for the same few things twice a minute, all year long. What it
// reads is recorded once an hour, with how often it did so since the last record.
type screenReads struct {
	mu   sync.Mutex
	last map[string]screenRead
}

type screenRead struct {
	at    time.Time
	since int
}

// due says whether a read has to be recorded now, and how many there were since the last record.
func (m *screenReads) due(key string, now time.Time) (since int, due bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	read, known := m.last[key]
	if known && now.Sub(read.at) < time.Hour {
		read.since++
		m.last[key] = read
		return 0, false
	}
	for other, old := range m.last { // screens that are switched off
		if now.Sub(old.at) > 24*time.Hour {
			delete(m.last, other)
		}
	}
	return read.since, true
}

// recorded starts the next hour. Without a record there is none, so the next read tries again.
func (m *screenReads) recorded(key string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last == nil {
		m.last = map[string]screenRead{}
	}
	m.last[key] = screenRead{at: now}
}

// markOf returns what follows a mark among the scopes of a token.
func markOf(scopes []string, mark string) string {
	for _, scope := range scopes {
		if rest, found := strings.CutPrefix(scope, mark); found {
			return rest
		}
	}
	return ""
}

// ofScreen says whether a token belongs to a screen, or is the code for one. Neither may be used like a token.
func ofScreen(scopes []string) bool {
	return markOf(scopes, screenMark) != "" || markOf(scopes, screenCodeMark) != ""
}

// screenCodeHash is not the hash of the code alone, so a code is no bearer token for anybody.
func screenCodeHash(code string) []byte { return crypto.Hash([]byte("screen code " + code)) }

func newScreenCode() (string, error) {
	random, err := crypto.Random(screenCodeLength)
	if err != nil {
		return "", err
	}
	for i, b := range random {
		random[i] = screenCodeLetters[int(b)%len(screenCodeLetters)]
	}
	return string(random), nil
}

func screenToken(r *http.Request) string {
	if c, err := r.Cookie(screenCookie); err == nil {
		return c.Value
	}
	return ""
}

type createScreenRequest struct {
	Name          string `json:"name"`
	ExpiresInDays int    `json:"expires_in_days"`
}

// handleCreateScreen gives out the code for a screen that shows a board. POST /v1/custom-dashboards/{id}/screens.
func (s *Server) handleCreateScreen(w http.ResponseWriter, r *http.Request) error {
	owner, err := customDashboardOwner(r)
	if err != nil {
		return err
	}
	var req createScreenRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if req.Name = strings.TrimSpace(req.Name); req.Name == "" || len(req.Name) > 100 {
		return apierror.Validation("name must be between 1 and 100 bytes, such as where the screen hangs")
	}
	if req.ExpiresInDays == 0 {
		req.ExpiresInDays = screenLongestDays
	}
	if req.ExpiresInDays < 1 || req.ExpiresInDays > screenLongestDays {
		return apierror.Validation("expires_in_days must be between 1 and " + strconv.Itoa(screenLongestDays))
	}
	p := auth.PrincipalFrom(r.Context())
	code, err := newScreenCode()
	if err != nil {
		return err
	}
	ends := time.Now().Add(screenCodeTTL).UTC()
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		board, err := (store.CustomDashboards{}).Get(ctx, sc, r.PathValue("id"), owner)
		if err != nil {
			return err
		}
		scopes := []string{screenCodeMark + strconv.Itoa(req.ExpiresInDays) + ":" + board.ID}
		for _, right := range screenRights { // what the caller may not read, the screen may not either
			if p.HasAny(right) {
				scopes = append(scopes, right)
			}
		}
		if p.MFASatisfied {
			scopes = append(scopes, screenMFA)
		}
		id, err := store.NewMCPTokens(s.pool).CreateWithLifetimeScoped(ctx, sc, p.UserID, "Screen: "+req.Name, screenCodeHash(code), ends, scopes)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "screen.code", board.ID, map[string]any{"name": req.Name, "code_id": id, "expires_in_days": req.ExpiresInDays})
	}); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"code": code[:4] + "-" + code[4:], "code_expires_at": ends})
	return nil
}

var errScreenCode = apierror.Unauthorized("this code is wrong, was used already, or is older than ten minutes")

// handleScreenSignIn turns a code into the credential of the screen that sends it, once. POST /auth/screen.
func (s *Server) handleScreenSignIn(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	code := strings.Map(func(c rune) rune {
		if strings.ContainsRune(screenCodeLetters, c) {
			return c
		}
		return -1
	}, strings.ToUpper(req.Code))
	if len(code) != screenCodeLength || s.pool == nil || s.sessions == nil {
		return errScreenCode
	}
	tokens := store.NewMCPTokens(s.pool)
	found, err := tokens.AuthenticateFull(r.Context(), screenCodeHash(code))
	if errors.Is(err, store.ErrInvalidToken) {
		return errScreenCode
	}
	if err != nil {
		return err
	}
	days, board, ok := strings.Cut(markOf(found.Scopes, screenCodeMark), ":")
	last, err := strconv.Atoi(days)
	if !ok || err != nil {
		return errScreenCode
	}
	if err := s.screenHost(r, found.TenantID); err != nil {
		return err
	}
	secret, err := auth.RandomToken()
	if err != nil {
		return err
	}
	ends := time.Now().Add(time.Duration(last) * 24 * time.Hour).UTC()
	if err := s.inTenantID(r.Context(), found.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		// It holds the code and its owner until the end: a second screen with the same code, or a person who was removed
		// a moment ago, comes too late.
		if _, err := tokens.HoldScoped(ctx, sc, found.TokenID); err != nil {
			return errScreenCode
		}
		if first, err := tokens.RevokeByIDScoped(ctx, sc, found.TokenID); err != nil || !first {
			return cmpErr(err, errScreenCode)
		}
		name, err := tokens.NameScoped(ctx, sc, found.TokenID)
		if err != nil {
			return err
		}
		scopes := append([]string{screenMark + board}, slices.DeleteFunc(slices.Clone(found.Scopes), func(scope string) bool {
			return strings.HasPrefix(scope, screenCodeMark)
		})...)
		id, err := tokens.CreateWithLifetimeScoped(ctx, sc, found.UserID, name, crypto.Hash([]byte(secret)), ends, scopes)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "screen.sign_in", id, map[string]any{"name": name, "dashboard_id": board, "user": found.UserID, "expires_at": ends})
	}); err != nil {
		return err
	}
	http.SetCookie(w, s.sessions.StrictCookie(screenCookie, secret, ends))
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func cmpErr(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// screenHost refuses a code of one customer at the address of another.
func (s *Server) screenHost(r *http.Request, tenantID string) error {
	if s.customerBranding == nil {
		return nil
	}
	tenant, err := s.customerBranding.TenantForHost(r.Context(), r.Host)
	if err != nil {
		return apierror.Unavailable("customer host routing is temporarily unavailable")
	}
	if tenant != "" && tenant != tenantID {
		return errScreenCode
	}
	return nil
}

// resolveScreen returns whom the credential of a screen belongs to, with the rights of the screen and no other.
func (s *Server) resolveScreen(r *http.Request) (*auth.Principal, error) {
	token := screenToken(r)
	if token == "" || s.pool == nil {
		return nil, nil
	}
	found, err := store.NewMCPTokens(s.pool).AuthenticateFull(r.Context(), crypto.Hash([]byte(token)))
	if err != nil {
		return nil, err
	}
	board := markOf(found.Scopes, screenMark)
	if board == "" { // some other token in the cookie of a screen
		return nil, store.ErrInvalidToken
	}
	p, err := s.principalOfToken(r, found)
	if err != nil {
		return nil, err
	}
	p.Screen, p.MFASatisfied = board, slices.Contains(found.Scopes, screenMFA)
	return p, nil
}
