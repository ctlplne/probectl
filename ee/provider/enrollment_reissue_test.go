// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package provider

import (
	"net/http"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/license"
)

func (f *fixture) expireEnrollment(t *testing.T, email string) {
	t.Helper()
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	for _, x := range f.store.operators {
		if x.op.Email == email {
			x.enrollExpires = time.Now().Add(-time.Minute)
			return
		}
	}
	t.Fatalf("no operator %s", email)
}

func (f *fixture) post(t *testing.T, session, path string, body any, want int) (id, enroll string) {
	t.Helper()
	rec := f.doAuthed(t, session, http.MethodPost, path, body)
	if rec.Code != want {
		t.Fatalf("POST %s = %d %s, want %d", path, rec.Code, rec.Body.String(), want)
	}
	if want != http.StatusCreated {
		return "", ""
	}
	var out struct {
		Operator    Operator `json:"operator"`
		EnrollToken string   `json:"enroll_token"`
	}
	mustDecode(t, rec, &out)
	return out.Operator.ID, out.EnrollToken
}

// An operator whose token ran out had no way back: the token was dead, the
// email was taken, and there was no route to issue another.
func TestAnOperatorWhoMissedEnrollmentGetsANewToken(t *testing.T) {
	f := newFixture(t, licenseManager(t, license.TierMSP, 0, 90*24*time.Hour))
	admin := f.bootstrapAndLogin(t)
	const operators = "/provider/v1/operators"
	id, first := f.post(t, admin, operators, map[string]string{"email": "late@msp.example", "name": "Late", "role": "operator"}, http.StatusCreated)

	// The old token already bound an authenticator, then ran out.
	f.post(t, "", "/provider/v1/auth/enroll/start", map[string]string{"token": first}, http.StatusOK)
	f.expireEnrollment(t, "late@msp.example")
	f.post(t, "", "/provider/v1/auth/enroll/start", map[string]string{"token": first}, http.StatusForbidden)

	_, second := f.post(t, admin, operators+"/"+id+"/enrollment", nil, http.StatusCreated)
	if second == "" || second == first {
		t.Fatal("the reissue returned no new token")
	}
	f.post(t, "", "/provider/v1/auth/enroll/start", map[string]string{"token": first}, http.StatusForbidden)
	operator := f.enrollAndLogin(t, second, "late@msp.example", "a-long-operator-pw")
	if f.audit.count("provider.operator_enrollment_reissue") != 1 {
		t.Fatal("the reissue is not on the provider's audit stream")
	}

	// An enrolled operator keeps their authenticator, and only an admin may ask.
	f.post(t, admin, operators+"/"+id+"/enrollment", nil, http.StatusConflict)
	f.post(t, operator, operators+"/"+id+"/enrollment", nil, http.StatusForbidden)
	f.post(t, admin, operators+"/op-none/enrollment", nil, http.StatusNotFound)
}

// The first admin has nobody to ask, so the deployment's bootstrap token works
// again once their token has run out. While it is live, and after anybody has
// enrolled, bootstrap stays closed.
func TestBootstrapReopensWhenTheFirstAdminNeverEnrolled(t *testing.T) {
	f := newFixture(t, licenseManager(t, license.TierMSP, 0, 90*24*time.Hour))
	const bootstrap = "/provider/v1/auth/bootstrap"
	first := map[string]string{"token": bootToken, "email": "first@msp.example", "name": "First"}
	_, stale := f.post(t, "", bootstrap, first, http.StatusCreated)
	f.post(t, "", bootstrap, first, http.StatusForbidden)
	f.expireEnrollment(t, "first@msp.example")

	_, enroll := f.post(t, "", bootstrap, first, http.StatusCreated)
	f.post(t, "", "/provider/v1/auth/enroll/start", map[string]string{"token": stale}, http.StatusForbidden)
	f.enrollAndLogin(t, enroll, "first@msp.example", "a-long-operator-pw")
	roster, err := f.store.ListOperators(t.Context())
	if err != nil || len(roster) != 1 {
		t.Fatalf("roster = %+v, %v; want one operator", roster, err)
	}
	f.expireEnrollment(t, "first@msp.example")
	f.post(t, "", bootstrap, first, http.StatusForbidden)
}
