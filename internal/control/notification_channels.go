// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The places a tenant wants to hear from probectl. A channel is set up and tried once, then
// chosen by name in rules, and it can hear about incidents that no rule raised: a hijacked
// prefix, an outage at a provider, a detection.

const maxChannelRecipients = 50

// notificationChannelView is a channel as people see it. Its address can hold a secret, so the
// answer only says which host it is at.
type notificationChannelView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	To         string   `json:"to"`
	Recipients []string `json:"recipients"`
	HasSecret  bool     `json:"has_secret"`
	Incidents  string   `json:"incidents"`
	// Summary is how often the channel gets a summary of the network, at SummaryHour o'clock
	// in SummaryTimeZone.
	Summary         string     `json:"summary"`
	SummaryHour     int        `json:"summary_hour"`
	SummaryTimeZone string     `json:"summary_time_zone"`
	SummaryNextAt   *time.Time `json:"summary_next_at,omitempty"`
	SummarySentAt   *time.Time `json:"summary_sent_at,omitempty"`
	UsedBy          []string   `json:"used_by"`
	LastSentAt      *time.Time `json:"last_sent_at,omitempty"`
	FailedAt        *time.Time `json:"failed_at,omitempty"`
	Problem         string     `json:"problem,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

func viewNotificationChannel(c store.NotificationChannel) notificationChannelView {
	view := notificationChannelView{ID: c.ID, Name: c.Name, Type: c.Spec.Type, Recipients: append([]string{}, c.Spec.Recipients...),
		Summary: c.Summary, SummaryHour: c.SummaryHour, SummaryTimeZone: c.SummaryZone, SummaryNextAt: c.SummaryNextAt, SummarySentAt: c.SummarySentAt,
		HasSecret: c.Spec.Secret != "", Incidents: c.Incidents, UsedBy: append([]string{}, c.UsedBy...), LastSentAt: c.LastSentAt,
		FailedAt: c.FailedAt, Problem: c.Problem, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
	switch target, err := url.Parse(c.Spec.URL); {
	case len(c.Spec.Recipients) > 0:
		view.To = strings.Join(c.Spec.Recipients, ", ")
	case c.Spec.URL != "" && err == nil:
		view.To = target.Host
	}
	return view
}

type notificationChannelRequest struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// URL and Secret may be left out in a change: the stored ones stay.
	URL        string   `json:"url"`
	Secret     string   `json:"secret"`
	Recipients []string `json:"recipients"`
	Incidents  string   `json:"incidents"`
	// Summary is none, daily, weekly or monthly.
	Summary string `json:"summary"`
	// SummaryHour is 8 when it is left out.
	SummaryHour     *int   `json:"summary_hour"`
	SummaryTimeZone string `json:"summary_time_zone"`
}

// summary puts what the request says about summaries into c. The person who saves the
// channel is the one whose rights the summary is read with.
func (req notificationChannelRequest) summary(c *store.NotificationChannel, known store.NotificationChannel, by string, now time.Time) error {
	c.Summary, c.SummaryZone = cmp.Or(req.Summary, "none"), cmp.Or(strings.TrimSpace(req.SummaryTimeZone), "UTC")
	if c.SummaryHour = summaryHour; req.SummaryHour != nil {
		c.SummaryHour = *req.SummaryHour
	}
	if c.SummaryHour < 0 || c.SummaryHour > 23 {
		return apierror.Validation("summary_hour must be from 0 (midnight) to 23")
	}
	switch c.Summary {
	case "none":
		return nil
	case "daily", "weekly", "monthly":
	default:
		return apierror.Validation("summary must be none, daily, weekly or monthly")
	}
	if c.Spec.Type == alert.ChannelPagerDuty || c.Spec.Type == alert.ChannelOpsgenie {
		return apierror.Validation("a pager takes alerts, not summaries; choose another channel for the summary")
	}
	zone, err := time.LoadLocation(c.SummaryZone)
	if err != nil || c.SummaryZone == "Local" || len(c.SummaryZone) > 64 {
		return apierror.Validation("summary_time_zone must be a time zone such as Europe/Berlin")
	}
	if !uuidRe.MatchString(by) {
		return apierror.Validation("a summary is read with the rights of the person who asks for it; sign in as a user of this tenant")
	}
	c.SummaryBy = by
	if known.Summary == c.Summary && known.SummaryHour == c.SummaryHour && known.SummaryZone == c.SummaryZone && known.SummaryNextAt != nil {
		c.SummaryNextAt = known.SummaryNextAt
		return nil
	}
	next := nextSummary(c.Summary, c.SummaryHour, zone, now)
	c.SummaryNextAt = &next
	return nil
}

// mayGive refuses to give a channel what the credential that saves it may not read. A channel hears of incidents without
// anybody asking again, and its summary is read with the rights of the person behind the credential. A token often may
// less than its owner, and whoever had one that only writes alerts could have had the whole network sent to an address
// of their own. It counts for every change, because a change can also lead a summary elsewhere.
func (s *Server) mayGive(ctx context.Context, sc tenancy.Scope, c store.NotificationChannel) error {
	p := auth.PrincipalFrom(ctx)
	if c.Incidents != "none" && !s.permitted(ctx, p, permIncidentRead) {
		return apierror.Forbidden("a channel that hears of incidents tells what they are, so whoever saves it needs " + permIncidentRead)
	}
	if c.Summary == "none" {
		return nil
	}
	owner, err := readCurrentUserAuthorityScope(ctx, sc, c.SummaryBy)
	if err != nil {
		return err
	}
	var missing []string
	for _, permission := range summaryPermissions {
		if owner.principal.HasAny(permission) && !p.Has(permission) {
			missing = append(missing, permission)
		}
	}
	if len(missing) > 0 {
		return apierror.Forbidden("a summary is read with the rights of its owner, and this token may not read all of that. It lacks " +
			strings.Join(missing, ", ") + ". Use a token that has them, or save the channel in the console")
	}
	return nil
}

func (req notificationChannelRequest) channel(id string, known alert.ChannelSpec) (store.NotificationChannel, error) {
	c := store.NotificationChannel{ID: id, Name: strings.TrimSpace(req.Name), Incidents: req.Incidents,
		Spec: alert.ChannelSpec{Type: req.Type, URL: strings.TrimSpace(req.URL), Secret: strings.TrimSpace(req.Secret), Recipients: []string{}}}
	if c.Name == "" || utf8.RuneCountInString(c.Name) > 120 {
		return c, apierror.Validation("give the channel a name of at most 120 characters")
	}
	switch c.Incidents {
	case "":
		c.Incidents = "none"
	case "none", "critical", "warning", "info":
	default:
		return c, apierror.Validation("incidents must be none, critical, warning or info")
	}
	if known.Type == req.Type {
		if c.Spec.URL == "" {
			c.Spec.URL = known.URL
		}
		if c.Spec.Secret == "" && c.Spec.URL == known.URL {
			// Never send a stored secret to an address it was not given for.
			c.Spec.Secret = known.Secret
		}
	}
	if req.Type == "email" {
		c.Spec.URL, c.Spec.Secret = "", ""
		for _, raw := range req.Recipients {
			address, err := mail.ParseAddress(strings.TrimSpace(raw))
			if err != nil {
				return c, apierror.Validation("give whole mail addresses, such as noc@example.com")
			}
			c.Spec.Recipients = append(c.Spec.Recipients, address.Address)
		}
		if len(c.Spec.Recipients) > maxChannelRecipients {
			return c, apierror.Validation("one channel can write to at most 50 addresses")
		}
	}
	if c.Spec.Type == alert.ChannelSaved {
		return c, apierror.Validation("type must be webhook, email, slack, teams, pagerduty or opsgenie")
	}
	if err := c.Spec.Validate(); err != nil {
		return c, apierror.Validation("the channel " + err.Error())
	}
	return c, nil
}

func notificationChannelID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if !reportRequirementUUID(id) {
		return "", apierror.NotFound("notification channel not found")
	}
	return id, nil
}

func (s *Server) handleListNotificationChannels(w http.ResponseWriter, r *http.Request) error {
	items := []notificationChannelView{}
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			found, err := (store.NotificationChannels{}).List(ctx, sc)
			for _, c := range found {
				items = append(items, viewNotificationChannel(c))
			}
			return err
		}); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "email_ready": s.alertChannelDeps.Mail != nil})
	return nil
}

func (s *Server) handleCreateNotificationChannel(w http.ResponseWriter, r *http.Request) error {
	return s.saveNotificationChannel(w, r, "", http.StatusCreated, "notification.channel_create")
}

func (s *Server) handleUpdateNotificationChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := notificationChannelID(r)
	if err != nil {
		return err
	}
	return s.saveNotificationChannel(w, r, id, http.StatusOK, "notification.channel_update")
}

func (s *Server) saveNotificationChannel(w http.ResponseWriter, r *http.Request, id string, status int, action string) error {
	if s.pool == nil {
		return apierror.Unavailable("notification channels need the database")
	}
	var req notificationChannelRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	approved, err := s.internalDestinationsFor(r.Context())
	if err != nil {
		return err
	}
	var saved store.NotificationChannel
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var known store.NotificationChannel
		if id != "" {
			var err error
			if known, err = (store.NotificationChannels{}).Get(ctx, sc, id); err != nil {
				return err
			}
		}
		channel, err := req.channel(id, known.Spec)
		if err != nil {
			return err
		}
		by := ""
		if principal := auth.PrincipalFrom(ctx); principal != nil {
			by = principal.UserID
		}
		if err := req.summary(&channel, known, by, time.Now()); err != nil {
			return err
		}
		if err := s.mayGive(ctx, sc, channel); err != nil {
			return err
		}
		if err := guardAlertChannels([]alert.ChannelSpec{channel.Spec}, approved); err != nil {
			return err
		}
		if saved, err = (store.NotificationChannels{}).Save(ctx, sc, channel); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, action, saved.ID, map[string]any{"name": saved.Name, "type": saved.Spec.Type, "incidents": saved.Incidents, "summary": saved.Summary})
	}); err != nil {
		return err
	}
	if status == http.StatusCreated {
		w.Header().Set("Location", "/v1/notification-channels/"+saved.ID)
	}
	writeJSON(w, status, viewNotificationChannel(saved))
	return nil
}

func (s *Server) handleDeleteNotificationChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := notificationChannelID(r)
	if err != nil {
		return err
	}
	if s.pool == nil {
		return apierror.Unavailable("notification channels need the database")
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		gone, err := (store.NotificationChannels{}).Delete(ctx, sc, id)
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "notification.channel_delete", gone.ID, map[string]any{"name": gone.Name, "type": gone.Spec.Type})
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// notificationChannelTest says what to send: a word that the channel works, or the summary
// that it gets, up to this moment.
type notificationChannelTest struct {
	Message string `json:"message"`
}

// handleTestNotificationChannel sends one message to a channel and says whether it arrived.
func (s *Server) handleTestNotificationChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := notificationChannelID(r)
	if err != nil {
		return err
	}
	if s.pool == nil {
		return apierror.Unavailable("notification channels need the database")
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	req := notificationChannelTest{Message: "test"}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	if req.Message != "test" && req.Message != "summary" {
		return apierror.Validation("message must be test or summary")
	}
	var channel store.NotificationChannel
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if channel, err = (store.NotificationChannels{}).Get(ctx, sc, id); err != nil {
			return err
		}
		if req.Message == "summary" && channel.Summary == "none" {
			return apierror.Validation("this channel gets no summary; choose how often it should get one first")
		}
		return s.recordAudit(ctx, sc, r, "notification.channel_test", channel.ID, map[string]any{"name": channel.Name, "type": channel.Spec.Type, "message": req.Message})
	}); err != nil {
		return err
	}
	notifier, now := alert.NewNotifier(s.alertChannelDeps, s.log), time.Now().UTC()
	var failed error
	if req.Message == "summary" {
		from, to := summarySlot(channel.Summary, channel.SummaryHour, time.UTC, now)
		failed = s.sendSummary(r.Context(), notifier, tenant, channel, now.Add(from.Sub(to)), now)
	} else {
		failed = notifier.Send(r.Context(), tenant, channel.Spec, alert.Alert{RuleID: "test-" + channel.ID,
			RuleName: "Test message to " + channel.Name, TenantID: tenant, State: alert.StateFiring, Severity: alert.SeverityInfo,
			Reason: "This channel works. Nothing is wrong.", At: now})
	}
	problem := ""
	if failed != nil {
		problem = summaryProblem(failed)
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.NotificationChannels{}).Delivered(ctx, sc, id, problem)
	}); err != nil {
		return err
	}
	if failed != nil {
		return apierror.Unavailable("the message did not arrive: " + problem).Wrap(failed)
	}
	writeJSON(w, http.StatusAccepted, alertChannelTestResponse{Accepted: true, Type: channel.Spec.Type})
	return nil
}
