// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	publicDataAuditAction = "public_data.switch"
	// PublicDataPoll is how soon another replica learns of a choice.
	PublicDataPoll = 15 * time.Second
)

// BuildPublicData returns the switches of the shared public data sources. A source that a
// server setting names is decided by that setting; the console decides the others, if the
// operator leaves it that choice.
func BuildPublicData(cfg *config.Config, pool *pgxpool.Pool, log *slog.Logger) *publicdata.Board {
	var choices func(context.Context) ([]publicdata.Choice, error)
	if pool != nil && publicDataConsole(cfg) {
		choices = store.NewPublicData(pool).List
	}
	return publicdata.NewBoard(cfg.PublicDataFixed, choices, log)
}

// publicDataConsole reports whether the console may turn a source on. A server that hosts
// more than one organization leaves that to its operator.
func publicDataConsole(cfg *config.Config) bool {
	return cfg.PublicDataConsole && (cfg.DeploymentProfile == "" || cfg.DeploymentProfile == "single")
}

// WithPublicData attaches the switches behind /v1/public-data.
func (s *Server) WithPublicData(board *publicdata.Board) *Server {
	s.publicData = board
	return s
}

// publicDataOn reports whether a source is on. A server built without the switches, as in a
// test, has on whatever it was given.
func (s *Server) publicDataOn(source publicdata.Source) bool {
	return s.publicData == nil || s.publicData.Switch(source).On()
}

type publicDataSource struct {
	Source      publicdata.Source `json:"source"`
	On          bool              `json:"on"`
	DecidedBy   string            `json:"decided_by"` // "server" when a server setting decides, else "console"
	ChangedBy   string            `json:"changed_by,omitempty"`
	ChangedAt   *time.Time        `json:"changed_at,omitempty"`
	Status      string            `json:"status,omitempty"` // "starting", "ok" or "failed"; only while it is on
	Detail      string            `json:"detail,omitempty"`
	Items       int64             `json:"items"`
	LastSuccess *time.Time        `json:"last_success,omitempty"`
	OwnFile     bool              `json:"own_file"` // the server reads a file of its operator, and fetches nothing
}

type publicDataList struct {
	Items []publicDataSource `json:"items"`
	// Changeable says whether the caller's organization may switch sources here. Reason says
	// why not.
	Changeable bool   `json:"changeable"`
	Reason     string `json:"reason,omitempty"`
}

func publicDataView(state publicdata.State) publicDataSource {
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	out := publicDataSource{Source: state.Source, On: state.On, DecidedBy: "console", ChangedBy: state.Choice.By, ChangedAt: at(state.Choice.Changed),
		Status: state.Health.Status, Detail: state.Health.Detail, Items: state.Health.Items, LastSuccess: at(state.Health.LastSuccess), OwnFile: state.Health.OwnFile}
	if state.Fixed {
		out.DecidedBy, out.ChangedBy, out.ChangedAt = "server", "", nil
	}
	return out
}

// publicDataLocked says why the console may not switch sources on this server, or nothing.
func (s *Server) publicDataLocked(ctx context.Context) (string, error) {
	if s.pool == nil || !s.cfg.PublicDataConsole {
		return "The operator of this server keeps public data off for the console (PROBECTL_PUBLIC_DATA_CONSOLE).", nil
	}
	one := publicDataConsole(s.cfg)
	if one {
		var err error
		if one, err = store.NewPublicData(s.pool).OneTenant(ctx); err != nil {
			return "", err
		}
	}
	if !one {
		return "This server hosts more than one organization, so its operator decides about shared data in the server's settings.", nil
	}
	return "", nil
}

func (s *Server) handleListPublicData(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.principalTenant(r); err != nil {
		return err
	}
	out := publicDataList{Items: []publicDataSource{}}
	var err error
	if out.Reason, err = s.publicDataLocked(r.Context()); err != nil {
		return err
	}
	out.Changeable = out.Reason == ""
	if s.publicData != nil {
		for _, state := range s.publicData.States() {
			out.Items = append(out.Items, publicDataView(state))
		}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// handleSwitchPublicData turns one shared public data source on or off. Turning one on lets
// the server fetch from outside, so it is an explicit act, by someone who may decide about
// the organization's data, and it leaves an audit record.
func (s *Server) handleSwitchPublicData(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	source := publicdata.Source(r.PathValue("source"))
	if !publicdata.Known(string(source)) {
		return apierror.NotFound("public data source not found")
	}
	var in struct {
		On *bool `json:"on"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.On == nil {
		return apierror.Validation("on is required: true to turn the source on, false to turn it off")
	}
	locked, err := s.publicDataLocked(r.Context())
	if err != nil {
		return err
	}
	switch {
	case locked != "":
		return apierror.Forbidden(locked)
	case s.publicData == nil:
		return apierror.Unavailable("public data is not available on this server")
	case s.publicData.Fixed(source):
		return apierror.Conflict("a setting on the server decides about this source")
	case *in.On && (source == publicdata.Routes || source == publicdata.RouteOrigins):
		if err := publicdata.RoomForFullTables(); err != nil {
			return apierror.Conflict(err.Error())
		}
	}
	actor := auditActor(r)
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := store.NewPublicData(s.pool).Set(ctx, sc, source, *in.On, actor); err != nil {
			return err
		}
		_, err := audit.TenantAppend(ctx, sc, actor, publicDataAuditAction, string(source), s.withRequestContext(r, map[string]any{"on": *in.On, "tenant_id": tenant}, "success"))
		return err
	}); err != nil {
		return err
	}
	if err := s.publicData.Apply(r.Context()); err != nil {
		return err
	}
	for _, state := range s.publicData.States() {
		if state.Source == source {
			writeJSON(w, http.StatusOK, publicDataView(state))
			return nil
		}
	}
	return apierror.NotFound("public data source not found")
}

// PublicNetworks turns the network lookups on and off with their switch: which network an
// address belongs to and what it is called, asked of Team Cymru by DNS.
func PublicNetworks(en *opendata.Enricher, sw *publicdata.Switch) (func(context.Context) error, func() publicdata.Health) {
	lookups := opendata.NewCymru(net.DefaultResolver)
	name := lookups.Descriptor().Name
	en.Register(lookups)
	en.SetEnabled(name, false)
	run := func(ctx context.Context) error {
		return sw.Loop(ctx, 24*time.Hour, func(context.Context) {
			if !en.Enabled(name) {
				en.SetEnabled(name, true)
			}
		}, func() { en.SetEnabled(name, false) })
	}
	return run, networksHealth(en, name, false)
}

// PublicNetworksHealth says how the source of the networks' names that a setting chose is getting on: the one that is
// asked over the internet, or a file of the operator.
func PublicNetworksHealth(cfg *config.Config, en *opendata.Enricher) func() publicdata.Health {
	if cfg.FlowEnrichASNFile != "" {
		return networksHealth(en, opendata.NewASNFile().Descriptor().Name, true)
	}
	return networksHealth(en, opendata.NewCymru(nil).Descriptor().Name, false)
}

func networksHealth(en *opendata.Enricher, name string, own bool) func() publicdata.Health {
	return func() publicdata.Health {
		for _, status := range en.Status() {
			if status.Descriptor.Name != name {
				continue
			}
			out := publicdata.Health{Status: "ok", LastSuccess: status.Health.LastSuccess, Items: int64(en.CachedEntries()), OwnFile: own}
			if status.Health.Status == "degraded" || status.Health.Status == "unavailable" {
				out.Status, out.Detail = "failed", status.Health.LastError
			}
			return out
		}
		return publicdata.Health{Status: "starting", OwnFile: own}
	}
}

// ValidatorFileHealth says the same of the export of the operator's own RPKI validator.
func ValidatorFileHealth(en *opendata.Enricher) func() publicdata.Health {
	return func() publicdata.Health {
		list := en.RPKI(time.Now())
		out := publicdata.Health{Status: "ok", LastSuccess: list.ObservedAt, Items: list.Records, OwnFile: true}
		switch {
		case list.Current:
		case !list.ObservedAt.IsZero():
			out.Status = "failed"
			out.Detail = "The list was made at " + list.ObservedAt.UTC().Format("2 January 2006, 15:04 MST") + ". That is too old, so nothing is compared until a newer one is there."
		default:
			out.Status, out.Detail = "failed", "The server cannot use this file. Its log says why."
		}
		return out
	}
}

// PublicRouteOrigins keeps a current list of the signed route origins while its switch is on.
func PublicRouteOrigins(cfg *config.Config, en *opendata.Enricher, sw *publicdata.Switch, log *slog.Logger) (func(context.Context) error, func() publicdata.Health, error) {
	list, err := opendata.NewRPKIList(cfg.RPKIListURL, filepath.Join(cfg.PublicDataDir, "route-origins"), int64(cfg.FlowEnrichRPKIMemoryBytes), int64(cfg.FlowEnrichRPKIWorkUnits), nil)
	if err != nil {
		return nil, nil, err
	}
	state := &publicDataProgress{}
	refresh := func(ctx context.Context) {
		if err := publicdata.RoomForFullTables(); err != nil {
			state.failed(err)
			return
		}
		fresh, err := list.Fetch(ctx, time.Now())
		if err != nil {
			if ctx.Err() == nil {
				state.failed(err)
				log.Warn("signed route origins could not be refreshed; the last list stays until it is too old", "error", err)
			}
			return
		}
		en.UseRPKI(fresh)
		state.done(fresh.Records())
		log.Info("signed route origins refreshed", "origins", fresh.Records())
	}
	run := func(ctx context.Context) error {
		return sw.Loop(ctx, cfg.RPKIListRefresh, refresh, func() { en.ForgetRPKIList(); state.reset() })
	}
	return run, state.health, nil
}
