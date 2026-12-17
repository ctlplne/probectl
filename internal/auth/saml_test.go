// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package auth

import (
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/ctlplne/probectl/internal/testsupport/samlidp"
)

func mustURL(t *testing.T, raw string) url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return *u
}

type memReplay struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (m *memReplay) Consume(id string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen[id] {
		return saml.ErrAssertionReplayed
	}
	m.seen[id] = true
	return nil
}

func newTestSP(t *testing.T, ti *samlidp.IDP, tenant string) *SAMLServiceProvider {
	t.Helper()
	sp, err := NewSAMLServiceProvider(SAMLConfig{
		EntityID:       "https://probectl.test/auth/saml/" + tenant + "/metadata",
		ACSURL:         mustURL(t, "https://probectl.test/auth/saml/"+tenant+"/acs"),
		IDPMetadataXML: ti.Metadata,
		ReplayCache:    &memReplay{seen: map[string]bool{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	register(t, ti, sp)
	return sp
}

func register(t *testing.T, ti *samlidp.IDP, sp *SAMLServiceProvider) {
	t.Helper()
	md, err := sp.metadata()
	if err != nil {
		t.Fatal(err)
	}
	ti.Register(t, md)
}

func TestSAMLSignInReturnsTheSignedIdentity(t *testing.T) {
	ti := samlidp.New(t)
	sp := newTestSP(t, ti, "tenant-a")
	redirect, requestID, err := sp.AuthnRequest("")
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Host != "idp.test" || redirect.Query().Get("SAMLRequest") == "" {
		t.Fatalf("redirect = %s, want the IdP's SSO URL with a SAMLRequest", redirect)
	}
	id, err := sp.ParseResponse(ti.SignIn(t, redirect.String()), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "ada@corp.example" || id.Subject != "ada@corp.example" || id.Issuer != "https://idp.test/metadata" ||
		id.DisplayName != "Ada Lovelace" || id.EmailVerified == nil || !*id.EmailVerified || id.MFASatisfied {
		t.Fatalf("identity = %+v", id)
	}
}

// mutate decodes a response, applies f to its XML and re-encodes it.
func mutate(t *testing.T, encoded string, f func(doc *etree.Document)) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	f(doc)
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}

func TestSAMLRefusesEveryResponseItShouldNot(t *testing.T) {
	ti := samlidp.New(t)
	spA := newTestSP(t, ti, "tenant-a")
	spB := newTestSP(t, ti, "tenant-b")
	signIn := func() (string, string) {
		redirect, requestID, err := spA.AuthnRequest("")
		if err != nil {
			t.Fatal(err)
		}
		return ti.SignIn(t, redirect.String()), requestID
	}

	cases := map[string]func() (string, error){
		"no sign-in started": func() (string, error) {
			resp, _ := signIn()
			_, err := spA.ParseResponse(resp, "")
			return "no SAML sign-in", err
		},
		"another request": func() (string, error) {
			resp, _ := signIn()
			_, err := spA.ParseResponse(resp, "id-someone-else")
			return "refused", err
		},
		"another tenant's service provider": func() (string, error) {
			resp, requestID := signIn()
			_, err := spB.ParseResponse(resp, requestID)
			return "refused", err
		},
		"a changed email": func() (string, error) {
			resp, requestID := signIn()
			resp = mutate(t, resp, func(doc *etree.Document) {
				for _, v := range doc.FindElements("//AttributeValue") {
					if strings.Contains(v.Text(), "@") {
						v.SetText("mallory@corp.example")
					}
				}
			})
			_, err := spA.ParseResponse(resp, requestID)
			return "refused", err
		},
		"an unsigned assertion": func() (string, error) {
			resp, requestID := signIn()
			resp = mutate(t, resp, func(doc *etree.Document) {
				a := doc.FindElement("//Assertion")
				for _, c := range a.ChildElements() {
					if c.Tag == "Signature" {
						a.RemoveChild(c)
					}
				}
			})
			_, err := spA.ParseResponse(resp, requestID)
			return "not signed", err
		},
		"a second assertion": func() (string, error) {
			resp, requestID := signIn()
			resp = mutate(t, resp, func(doc *etree.Document) {
				a := doc.FindElement("//Assertion")
				doc.Root().AddChild(a.Copy())
			})
			_, err := spA.ParseResponse(resp, requestID)
			return "exactly one assertion", err
		},
		"a replay": func() (string, error) {
			resp, requestID := signIn()
			if _, err := spA.ParseResponse(resp, requestID); err != nil {
				t.Fatalf("first use refused: %v", err)
			}
			_, err := spA.ParseResponse(resp, requestID)
			return "refused", err
		},
		"not base64": func() (string, error) {
			_, err := spA.ParseResponse("%%%", "id-1")
			return "base64", err
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			want, err := run()
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want a refusal containing %q", err, want)
			}
		})
	}
}

// TestSAMLRequiresTheAssertionItselfSigned (G2 decision): a validly signed
// Response around an unsigned assertion is what the underlying library
// accepts on its own; this service provider refuses it.
func TestSAMLRequiresTheAssertionItselfSigned(t *testing.T) {
	ti := samlidp.New(t)
	sp := newTestSP(t, ti, "t")
	redirect, requestID, err := sp.AuthnRequest("")
	if err != nil {
		t.Fatal(err)
	}
	responseOnly := ti.ResignResponseOnly(t, ti.SignIn(t, redirect.String()))
	raw, err := base64.StdEncoding.DecodeString(responseOnly)
	if err != nil {
		t.Fatal(err)
	}
	// The library alone accepts it (so the stricter check below is load-bearing).
	library := *sp.sp
	library.ReplayCache = &memReplay{seen: map[string]bool{}}
	if _, err := library.ParseXMLResponse(raw, []string{requestID}, sp.sp.AcsURL); err != nil {
		var refused *saml.InvalidResponseError
		if errors.As(err, &refused) {
			err = refused.PrivateErr
		}
		t.Fatalf("the library refused a signed response (test premise broken): %v", err)
	}
	if _, err := sp.ParseResponse(responseOnly, requestID); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("signed response with an unsigned assertion = %v, want a refusal", err)
	}
}

func TestSAMLRefusesAnExpiredAssertion(t *testing.T) {
	ti := samlidp.New(t)
	now := newTestSP(t, ti, "t")
	later, err := NewSAMLServiceProvider(SAMLConfig{
		EntityID: "https://probectl.test/auth/saml/t/metadata", ACSURL: mustURL(t, "https://probectl.test/auth/saml/t/acs"),
		IDPMetadataXML: ti.Metadata, ReplayCache: &memReplay{seen: map[string]bool{}},
		Clock: dsig.NewFakeClockAt(time.Now().Add(2 * time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	redirect, requestID, err := now.AuthnRequest("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := later.ParseResponse(ti.SignIn(t, redirect.String()), requestID); err == nil {
		t.Fatal("an assertion two hours old was accepted")
	}
}

func TestSAMLMetadataIsValidated(t *testing.T) {
	ti := samlidp.New(t)
	if _, err := ParseIDPMetadata(ti.Metadata); err != nil {
		t.Fatalf("good metadata refused: %v", err)
	}
	insecure := strings.ReplaceAll(string(ti.Metadata), "https://idp.test/sso", "http://idp.test/sso")
	for name, raw := range map[string]string{
		"empty":          "",
		"not saml":       "<html/>",
		"plain http":     insecure,
		"no certificate": regexp.MustCompile(`(?s)<(\w+:)?KeyDescriptor.*?</(\w+:)?KeyDescriptor>`).ReplaceAllString(string(ti.Metadata), ""),
	} {
		if _, err := ParseIDPMetadata([]byte(raw)); err == nil {
			t.Errorf("%s metadata accepted", name)
		}
	}
}

func TestSAMLRefusesATransientSubjectAndMapsMFA(t *testing.T) {
	ti := samlidp.New(t)
	sp := newTestSP(t, ti, "t")
	base := func() *saml.Assertion {
		return &saml.Assertion{
			Issuer:  saml.Issuer{Value: "https://idp.test/metadata"},
			Subject: &saml.Subject{NameID: &saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "abc123"}},
			AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{
				{Name: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", Values: []saml.AttributeValue{{Value: "grace@corp.example"}}},
			}}},
		}
	}
	a := base()
	a.Subject.NameID.Format = string(saml.TransientNameIDFormat)
	if _, err := sp.identity(a); err == nil || !strings.Contains(err.Error(), "transient") {
		t.Fatalf("transient NameID: %v", err)
	}
	a = base()
	a.AuthnStatements = []saml.AuthnStatement{{AuthnContext: saml.AuthnContext{
		AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "http://schemas.microsoft.com/claims/multipleauthn"}}}}
	id, err := sp.identity(a)
	if err != nil || !id.MFASatisfied || id.Email != "grace@corp.example" || id.Subject != "abc123" {
		t.Fatalf("persistent + MFA = %+v, %v", id, err)
	}
	a = base()
	a.Issuer.Value = "https://other-idp.test"
	if _, err := sp.identity(a); err == nil {
		t.Fatal("an assertion from another IdP was accepted")
	}
	a = base()
	a.AttributeStatements = nil
	if _, err := sp.identity(a); err == nil || !strings.Contains(err.Error(), "email") {
		t.Fatalf("no email: %v", err)
	}
}
