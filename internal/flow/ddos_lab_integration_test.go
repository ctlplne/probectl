// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flow_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/remediation"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// labRouterImage is the receiver test/flowspec/receiver.py starts. It creates
// its containers without pulling, on an internal network.
const labRouterImage = "quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2"

// labStep is one moment of the DDoS lab's timeline. Source names the clock it
// was read from: the product's own record where it keeps one, else the lab's.
type labStep struct {
	Step   string    `json:"step"`
	At     time.Time `json:"at"`
	Source string    `json:"source"`
}

type labTimeline struct {
	Steps []labStep `json:"steps"`
	// Detected indexes the step the incident opened at. Later steps are also
	// timed from it, because detection to proposal is the measurement asked for.
	Detected int `json:"-"`
}

func (tl *labTimeline) add(step string, at time.Time, source string) {
	tl.Steps = append(tl.Steps, labStep{Step: step, At: at.UTC(), Source: source})
}

func (tl labTimeline) markdown() string {
	var b strings.Builder
	b.WriteString("| Step | Time (UTC) | Took | Since the incident opened | Clock |\n| --- | --- | --- | --- | --- |\n")
	for i, s := range tl.Steps {
		took, since := "", ""
		if i > 0 {
			took = s.At.Sub(tl.Steps[i-1].At).Round(time.Millisecond).String()
		}
		if i >= tl.Detected {
			since = s.At.Sub(tl.Steps[tl.Detected].At).Round(time.Millisecond).String()
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", s.Step, s.At.Format("15:04:05.000"), took, since, s.Source)
	}
	return b.String()
}

// TestDDoSLabTimeline (FX-45) replays a DDoS attack through the shipped stack
// and times each step from the exporter to the router.
//
// A lab exporter sends IPFIX, with the attack's reference week first, to the
// shipped collector. The scheduled detector opens one incident. The owner
// measures a FlowSpec rule against the stored flows and files it, with the
// known-benign traffic it would also drop. An independent reviewer checks it
// against the FRRouting profile and approves it with a 30-second handoff.
// The operator's change process (a pinned FRRouting receiver here) reads the
// handoff, announces the rule, sees it in the RIB and withdraws it when the
// approval expires. probectl itself sends nothing to the router.
//
// Steps the product records are timed by its own clock. The lab scripts the
// people, so the steps between detection and approval show machine time only.
// Run it with `make ddos-lab`; PROBECTL_DDOS_LAB_OUT keeps the timeline and
// PROBECTL_DDOS_LAB_HOLD pauses the lab twice for a UI walkthrough: once while
// the proposal waits for review, and once at the end.
func TestDDoSLabTimeline(t *testing.T) {
	var tl labTimeline
	steps := map[string]string{
		"exported 0": "Attack exported over IPFIX to the attacked tenant's agent, after its reference week",
		"stored 0":   "Attacked tenant's flows queryable in all four windows (a cold stack: the bus and store start on first use)",
		"exported 1": "Sibling tenant's traffic exported: one burst, no attack",
		"stored 1":   "Sibling tenant's flows queryable in all four windows (the stack is now warm)",
	}
	mark := func(step string, at time.Time) { tl.add(steps[step], at, "lab") }
	stack, owner, reviewer, _, scoped, end, _ := prepareTimedRoutingReceipt(t, true, mark)

	var rule alert.Rule
	owner.do(t, stack, http.MethodGet, "/v1/alerts/"+scoped.RuleID, nil, &rule, http.StatusOK)
	tl.add("Detector rule saved (the lab saves it after the replayed week)", rule.CreatedAt, "rule created_at")
	var receipt alert.DDoSEvaluationEvidence
	owner.do(t, stack, http.MethodGet, "/v1/alerts/rules/"+scoped.RuleID+"/ddos-receipt?fingerprint="+scoped.ReceiptFingerprint,
		nil, &receipt, http.StatusOK)
	tl.Detected = len(tl.Steps)
	tl.add("Incident opened by the detector", incidentCreatedAt(t, stack, receipt.IncidentID), "incidents.created_at")

	appendBenignLabRecord(t, stack, owner, end)
	tl.add("A benign record in the same prefix is queryable (the lab adds it; the rule must leave it alone)", time.Now(), "lab")
	started := time.Now()
	input, preview := measureLabRule(t, stack, owner, scoped)
	tl.add(fmt.Sprintf("FlowSpec rule measured against stored flows in %s: %s bytes matched, %s known-benign packets",
		time.Since(started).Round(time.Millisecond), preview.Matching.Matched.Bytes, preview.Matching.KnownBenign.Packets), time.Now(), "lab")
	file := remediation.FlowSpecProposalInput{Preview: input, ObservedTo: preview.Matching.To,
		PreviewFingerprint: preview.Fingerprint, MaxKnownBenignPackets: preview.Matching.KnownBenign.Packets}
	var proposal remediation.Proposal
	owner.do(t, stack, http.MethodPost, "/v1/remediation/flowspec-proposals", file, &proposal, http.StatusCreated)
	tl.add("Proposal filed with its measured collateral", proposal.CreatedAt, "proposal created_at")
	if paused := holdForWalkthrough(t, stack, reviewer, "review", receipt.IncidentID, proposal.ID); paused > 0 {
		tl.add(fmt.Sprintf("Paused %s for a walkthrough of the pending review", paused.Round(time.Second)), time.Now(), "lab")
	}

	base := "/v1/remediation/proposals/" + proposal.ID
	handoff := approveLabRule(t, stack, reviewer, base, &proposal)
	tl.add("Approved by an independent reviewer, with a 30-second handoff", *proposal.DecidedAt, "proposal decided_at")
	inRIB, gone := announceLabRule(t, stack.Root, handoff)
	tl.add("Rule in the router's RIB, announced by the operator's change process", inRIB, "lab, FRRouting 10.7.1 RIB")
	tl.add("Approval expired", handoff.ExpiresAt, "handoff expires_at")
	tl.add("Rule withdrawn from the router's RIB", gone, "lab, FRRouting 10.7.1 RIB")
	var after remediation.FlowSpecHandoffStatus
	reviewer.do(t, stack, http.MethodGet, base+"/flowspec-handoff", nil, &after, http.StatusOK)
	if after.State != remediation.FlowSpecExpired || gone.Before(handoff.ExpiresAt) {
		t.Fatalf("the rule outlived or left before its approval: %s, withdrawn %s, expired %s", after.State, gone, handoff.ExpiresAt)
	}

	t.Logf("DDoS lab timeline:\n%s", tl.markdown())
	if out := os.Getenv("PROBECTL_DDOS_LAB_OUT"); out != "" {
		data, err := json.MarshalIndent(tl, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string][]byte{"timeline.json": data, "timeline.md": []byte(tl.markdown())} {
			if err := os.WriteFile(filepath.Join(out, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	holdForWalkthrough(t, stack, reviewer, "end", receipt.IncidentID, proposal.ID)
}

// holdForWalkthrough pauses the lab when PROBECTL_DDOS_LAB_HOLD names a file.
// It writes the stage ("review" or "end") and what a browser needs to sign in
// as the reviewer there (0600; the session is the lab's own), then waits until
// the file is removed, for at most 30 minutes. It returns how long it paused.
func holdForWalkthrough(t *testing.T, stack *shipped.Stack, reviewer *nativeLane, stage, incidentID, proposalID string) time.Duration {
	t.Helper()
	path := os.Getenv("PROBECTL_DDOS_LAB_HOLD")
	if path == "" {
		return 0
	}
	data, err := json.Marshal(map[string]any{
		"stage": stage, "base_url": stack.BaseURL, "trust_cert_files": stack.TrustCerts(),
		"reviewer_cookie": reviewer.cookie, "incident_id": incidentID, "proposal_id": proposalID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("the lab is paused (%s) at %s until %s is removed", stage, stack.BaseURL, path)
	started := time.Now()
	for deadline := started.Add(30 * time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return time.Since(started)
		}
	}
	_ = os.Remove(path)
	return time.Since(started)
}

// incidentCreatedAt reads when the incident row was written. The API's
// started_at is the observation's time, which the lab backdates.
func incidentCreatedAt(t *testing.T, stack *shipped.Stack, id string) time.Time {
	t.Helper()
	if id == "" {
		t.Fatal("the detector's receipt names no incident")
	}
	db, err := pgxpool.New(t.Context(), stack.AdminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var at time.Time
	if err := db.QueryRow(t.Context(), `SELECT created_at FROM public.incidents WHERE id=$1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// appendBenignLabRecord sends one benign UDP record into the protected prefix
// and waits until the prefix's totals include it.
func appendBenignLabRecord(t *testing.T, stack *shipped.Stack, owner *nativeLane, end time.Time) {
	t.Helper()
	appendFlowSpecControlObservation(t, owner, end)
	scope := fmt.Sprintf("10.%d.1.0/24", owner.octet)
	shipped.Await(t, "the benign record in the protected prefix", 30*time.Second, func() bool {
		plan := nativeGoldenPlan(owner.octet, end, []string{"dst_addr"})
		plan.From, plan.To, plan.DataSeries = end.Add(-5*time.Minute), end, "raw"
		plan.Filter.Conditions = append(plan.Filter.Conditions, flow.QueryPredicate{Field: "dst_addr", Op: flow.QueryCIDR, Values: []string{scope}})
		return owner.query(t, stack, plan).Totals["bytes:total"] == "301250"
	})
}

// measureLabRule previews a FlowSpec rule for the attack's source port.
func measureLabRule(t *testing.T, stack *shipped.Stack, owner *nativeLane, scoped remediation.RTBHPreviewInput) (remediation.FlowSpecPreviewInput, remediation.FlowSpecPreview) {
	t.Helper()
	scope := fmt.Sprintf("10.%d.1.0/24", owner.octet)
	// FRRouting 10.7.1 cannot match a source and a destination port together,
	// so the lab's rule keys on the attack's source port alone.
	port := uint16(42001)
	input := remediation.FlowSpecPreviewInput{PrefixImpactInput: scoped.PrefixImpactInput, RoutingPolicyAgreed: true,
		Transport: remediation.FlowSpecTransport{Protocol: "tcp", SourcePort: &port}}
	var preview remediation.FlowSpecPreview
	owner.do(t, stack, http.MethodPost, "/v1/remediation/flowspec-preview", input, &preview, http.StatusOK)
	if preview.Candidate.Destination != scope || preview.Matching.Matched.Bytes != "300000" || preview.WholeScope.Matched.Bytes != "301250" {
		t.Fatalf("the lab rule did not measure the attack apart from the benign record: %+v", preview)
	}
	return input, preview
}

// approveLabRule is the independent reviewer: qualify the rule against the
// FRRouting profile, approve it through the CLI with a 30-second handoff and
// read the handoff the operator's change process will apply.
func approveLabRule(t *testing.T, stack *shipped.Stack, reviewer *nativeLane, base string, proposal *remediation.Proposal) remediation.FlowSpecHandoffStatus {
	t.Helper()
	var review remediation.FlowSpecReview
	reviewer.do(t, stack, http.MethodGet, base+"/flowspec-review", nil, &review, http.StatusOK)
	one := uint32(1)
	qualify := remediation.FlowSpecQualificationInput{Profile: remediation.FlowSpecFRR1071, RoutingTable: "default", AvailableEntries: &one}
	var qualification remediation.FlowSpecQualification
	reviewer.do(t, stack, http.MethodPost, base+"/flowspec-qualification", qualify, &qualification, http.StatusOK)
	if !qualification.SyntaxCompatible || qualification.Template == nil || len(qualification.Template.Components) != 3 {
		t.Fatalf("the lab rule does not qualify for FRRouting: %+v", qualification)
	}
	approved := remediation.FlowSpecApprovalInput{Fingerprint: review.Fingerprint, Handoff: &remediation.FlowSpecHandoffInput{
		Qualification: qualify, QualificationFingerprint: qualification.QualificationFingerprint, DurationSeconds: 30,
	}}
	session := filepath.Join(t.TempDir(), "reviewer-session")
	if err := os.WriteFile(session, []byte(reviewer.cookie), 0o600); err != nil {
		t.Fatal(err)
	}
	stack.MustCLI(t, nil, proposal, "remediation", "flowspec-approve", proposal.ID,
		"--session-cookie-file", session, "--body-file", stack.SecretFile(t, approved))
	if proposal.State != remediation.StateApproved || proposal.DecidedAt == nil {
		t.Fatalf("the independent approval was not recorded: %+v", proposal)
	}
	var handoff remediation.FlowSpecHandoffStatus
	reviewer.do(t, stack, http.MethodGet, base+"/flowspec-handoff", nil, &handoff, http.StatusOK)
	if handoff.State != remediation.FlowSpecAuthorized || handoff.Qualification.Template == nil {
		t.Fatalf("the approved handoff is not authorized: %+v", handoff)
	}
	return handoff
}

// announceLabRule is the operator's change process: the pinned receiver
// announces the handoff's template to FRRouting, confirms it in the RIB and
// withdraws it when the approval expires. It returns when the RIB showed the
// rule and when the rule was gone.
func announceLabRule(t *testing.T, root string, handoff remediation.FlowSpecHandoffStatus) (time.Time, time.Time) {
	t.Helper()
	for _, tool := range []string{"docker", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			testsupport.SkipOrFatal(t, "the lab's router step needs %s", tool)
		}
	}
	if output, err := exec.CommandContext(t.Context(), "docker", "image", "inspect", labRouterImage).CombinedOutput(); err != nil {
		if !testsupport.RequireServices() {
			testsupport.SkipOrFatal(t, "the pinned FRRouting image is not present: %v %s", err, output)
		}
		if output, err := exec.CommandContext(t.Context(), "docker", "pull", labRouterImage).CombinedOutput(); err != nil {
			t.Fatalf("pull the pinned FRRouting image: %v %s", err, output)
		}
	}
	input, err := json.Marshal(struct {
		Template  *remediation.FlowSpecRuleTemplate `json:"template"`
		ExpiresAt time.Time                         `json:"expires_at"`
	}{handoff.Qualification.Template, handoff.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "python3", filepath.Join(root, "test", "flowspec", "receiver.py"))
	command.Stdin = bytes.NewReader(input)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	var inRIB, gone time.Time
	for lines := bufio.NewScanner(stdout); lines.Scan(); {
		switch line := lines.Text(); {
		case strings.HasPrefix(line, "Displayed 1 flowspec entries") && inRIB.IsZero():
			inRIB = time.Now()
		case strings.HasPrefix(line, "FRRouting accepted and withdrew"):
			gone = time.Now()
		}
	}
	if err := command.Wait(); err != nil || inRIB.IsZero() || gone.IsZero() {
		t.Fatalf("the router step did not complete: %v\n%s", err, stderr.String())
	}
	return inRIB, gone
}
