// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package auth

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAML 2.0 sign-in (blind test G2): SP-initiated, HTTP-Redirect to the IdP,
// HTTP-POST back. Every assertion must carry its own valid signature from a
// certificate in the tenant's IdP metadata, be addressed to this tenant's
// service provider, answer the request this browser started and be used once.
// The resulting Identity goes through the same account binding as OIDC.

const (
	samlProtocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	xmlDSigNS       = "http://www.w3.org/2000/09/xmldsig#"

	// MaxSAMLResponseBytes bounds a posted SAMLResponse before decoding.
	MaxSAMLResponseBytes = 256 << 10
	// MaxSAMLMetadataBytes bounds pasted IdP metadata.
	MaxSAMLMetadataBytes = 256 << 10
)

// emailAttributeNames are tried, in order, when the tenant names no email
// attribute: the common Microsoft, Okta, Google and OID forms.
var emailAttributeNames = []string{
	"email", "mail", "emailaddress", "urn:oid:0.9.2342.19200300.100.1.3",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
}

var nameAttributeNames = []string{
	"displayname", "name", "cn", "urn:oid:2.16.840.1.113730.3.1.241", "urn:oid:2.5.4.3",
	"http://schemas.microsoft.com/identity/claims/displayname",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
}

// mfaContextClasses are AuthnContextClassRef values that mean a second factor
// was used (SEC-005 for SAML).
var mfaContextClasses = map[string]bool{
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract":     true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered": true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken":               true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard":                   true,
	"urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI":                true,
	"http://schemas.microsoft.com/claims/multipleauthn":                  true,
	"https://refeds.org/profile/mfa":                                     true,
}

// SAMLPolicyError is a refusal the tenant's administrator can act on (an
// unsigned or encrypted assertion, a transient subject, no email). Anything
// else, such as a signature or audience mismatch, stays in the server log.
type SAMLPolicyError struct{ msg string }

func (e *SAMLPolicyError) Error() string { return e.msg }

// SAMLServiceProviderMetadata is a service provider's metadata before any
// IdP is configured, so the IdP admin can register it first.
func SAMLServiceProviderMetadata(entityID string, acs url.URL) ([]byte, error) {
	metadataURL, err := url.Parse(entityID)
	if err != nil || metadataURL.Scheme != "https" {
		return nil, errors.New("SAML service provider entity ID must be an HTTPS URL")
	}
	sp := &saml.ServiceProvider{EntityID: entityID, MetadataURL: *metadataURL, AcsURL: acs}
	out, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}

// SAMLConfig is one tenant's service provider and the IdP it trusts.
type SAMLConfig struct {
	// EntityID is this tenant's SP entity ID (its metadata URL).
	EntityID string
	ACSURL   url.URL
	// IDPMetadataXML is the tenant admin's IdP metadata.
	IDPMetadataXML []byte
	EmailAttribute string
	NameAttribute  string
	// ReplayCache records each accepted assertion so it is used once.
	ReplayCache saml.AssertionReplayCache
	// Clock overrides the time for tests; nil is the real clock.
	Clock *dsig.Clock
}

// SAMLServiceProvider is one tenant's SAML service provider.
type SAMLServiceProvider struct {
	sp  *saml.ServiceProvider
	cfg SAMLConfig
}

// ParseIDPMetadata reads IdP metadata (an EntityDescriptor, or an
// EntitiesDescriptor holding exactly one IdP) and returns its entity ID. It
// refuses metadata without an HTTP-Redirect single sign-on endpoint on HTTPS
// or without a signing certificate.
func ParseIDPMetadata(raw []byte) (*saml.EntityDescriptor, error) {
	if len(raw) == 0 || len(raw) > MaxSAMLMetadataBytes {
		return nil, errors.New("IdP metadata must be between 1 byte and 256 KiB")
	}
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &ed); err != nil || ed.EntityID == "" {
		var set saml.EntitiesDescriptor
		if err2 := xml.Unmarshal(raw, &set); err2 != nil {
			return nil, errors.New("IdP metadata is not a SAML EntityDescriptor")
		}
		var idps []saml.EntityDescriptor
		for _, candidate := range set.EntityDescriptors {
			if len(candidate.IDPSSODescriptors) > 0 {
				idps = append(idps, candidate)
			}
		}
		if len(idps) != 1 {
			return nil, errors.New("IdP metadata must describe exactly one identity provider")
		}
		ed = idps[0]
	}
	if len(ed.IDPSSODescriptors) == 0 {
		return nil, errors.New("IdP metadata has no IDPSSODescriptor")
	}
	sso, signing := "", false
	for _, d := range ed.IDPSSODescriptors {
		for _, s := range d.SingleSignOnServices {
			if s.Binding == saml.HTTPRedirectBinding && sso == "" {
				sso = s.Location
			}
		}
		for _, kd := range d.KeyDescriptors {
			if (kd.Use == "" || kd.Use == "signing") && len(kd.KeyInfo.X509Data.X509Certificates) > 0 {
				signing = true
			}
		}
	}
	if u, err := url.Parse(sso); sso == "" || err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("IdP metadata needs an HTTPS single sign-on service with the HTTP-Redirect binding")
	}
	if !signing {
		return nil, errors.New("IdP metadata has no signing certificate")
	}
	return &ed, nil
}

// NewSAMLServiceProvider builds a tenant's service provider.
func NewSAMLServiceProvider(cfg SAMLConfig) (*SAMLServiceProvider, error) {
	idp, err := ParseIDPMetadata(cfg.IDPMetadataXML)
	if err != nil {
		return nil, err
	}
	metadataURL, err := url.Parse(cfg.EntityID)
	if err != nil || metadataURL.Scheme != "https" {
		return nil, errors.New("SAML service provider entity ID must be an HTTPS URL")
	}
	if cfg.ReplayCache == nil {
		return nil, errors.New("SAML service provider needs a replay cache")
	}
	sp := &saml.ServiceProvider{
		EntityID:    cfg.EntityID,
		MetadataURL: *metadataURL,
		AcsURL:      cfg.ACSURL,
		IDPMetadata: idp,
		// Leave the NameID format to the IdP (persistent or email); a
		// transient NameID is refused below because it cannot key an account.
		AuthnNameIDFormat:    saml.UnspecifiedNameIDFormat,
		RejectSHA1Signatures: true,
		ReplayCache:          cfg.ReplayCache,
		Clock:                cfg.Clock,
	}
	return &SAMLServiceProvider{sp: sp, cfg: cfg}, nil
}

// IDPEntityID is the trusted IdP's entity ID.
func (p *SAMLServiceProvider) IDPEntityID() string { return p.sp.IDPMetadata.EntityID }

// Metadata returns this service provider's metadata XML for the IdP admin.
func (p *SAMLServiceProvider) Metadata() ([]byte, error) {
	out, err := xml.MarshalIndent(p.sp.Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}

// AuthnRequest starts SP-initiated sign-in: the IdP URL to redirect to, and
// the request ID the response must answer.
func (p *SAMLServiceProvider) AuthnRequest(relayState string) (*url.URL, string, error) {
	req, err := p.sp.MakeAuthenticationRequest(p.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding),
		saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, "", err
	}
	redirect, err := req.Redirect(relayState, p.sp)
	if err != nil {
		return nil, "", err
	}
	return redirect, req.ID, nil
}

// ParseResponse validates a posted SAMLResponse that must answer requestID
// and returns the signed-in identity.
func (p *SAMLServiceProvider) ParseResponse(encoded, requestID string) (*Identity, error) {
	if requestID == "" {
		return nil, &SAMLPolicyError{msg: "no SAML sign-in was started in this browser"}
	}
	if len(encoded) == 0 || len(encoded) > MaxSAMLResponseBytes {
		return nil, errors.New("SAMLResponse is missing or too large")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, errors.New("SAMLResponse is not base64")
	}
	if err := requireSignedAssertion(raw); err != nil {
		return nil, err
	}
	assertion, err := p.sp.ParseXMLResponse(raw, []string{requestID}, p.sp.AcsURL)
	if err != nil {
		var refused *saml.InvalidResponseError
		if errors.As(err, &refused) && refused.PrivateErr != nil {
			err = refused.PrivateErr
		}
		return nil, fmt.Errorf("SAML response refused: %w", err)
	}
	return p.identity(assertion)
}

// requireSignedAssertion refuses a response unless it holds exactly one
// plain Assertion carrying its own XML signature. A signed Response around
// an unsigned assertion is not enough (blind test G2 decision: signed
// assertions required); encrypted assertions are not accepted.
func requireSignedAssertion(raw []byte) error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return errors.New("SAMLResponse is not XML")
	}
	root := doc.Root()
	if root == nil || root.Tag != "Response" || root.NamespaceURI() != samlProtocolNS {
		return errors.New("SAMLResponse is not a SAML Response")
	}
	var assertions []*etree.Element
	for _, child := range root.ChildElements() {
		switch {
		case child.Tag == "EncryptedAssertion":
			return &SAMLPolicyError{msg: "encrypted assertions are not accepted"}
		case child.Tag == "Assertion" && child.NamespaceURI() == samlAssertionNS:
			assertions = append(assertions, child)
		}
	}
	if len(assertions) != 1 {
		return &SAMLPolicyError{msg: fmt.Sprintf("SAML response must hold exactly one assertion, not %d", len(assertions))}
	}
	for _, child := range assertions[0].ChildElements() {
		if child.Tag == "Signature" && child.NamespaceURI() == xmlDSigNS {
			return nil
		}
	}
	return &SAMLPolicyError{msg: "the assertion is not signed; configure the IdP to sign assertions"}
}

func (p *SAMLServiceProvider) identity(a *saml.Assertion) (*Identity, error) {
	if a.Subject == nil || a.Subject.NameID == nil || strings.TrimSpace(a.Subject.NameID.Value) == "" {
		return nil, &SAMLPolicyError{msg: "the assertion names no subject"}
	}
	if a.Subject.NameID.Format == string(saml.TransientNameIDFormat) {
		return nil, &SAMLPolicyError{msg: "the IdP sent a transient NameID; configure it to send a persistent or email NameID"}
	}
	if a.Issuer.Value != p.sp.IDPMetadata.EntityID {
		return nil, &SAMLPolicyError{msg: "the assertion was issued by another identity provider"}
	}
	verified := true // the tenant admin chose to trust this IdP's attributes
	id := &Identity{
		Subject:       strings.TrimSpace(a.Subject.NameID.Value),
		Issuer:        a.Issuer.Value,
		EmailVerified: &verified,
	}
	id.Email = attributeValue(a, p.cfg.EmailAttribute, emailAttributeNames)
	if id.Email == "" && a.Subject.NameID.Format == string(saml.EmailAddressNameIDFormat) {
		id.Email = id.Subject
	}
	id.Email = strings.ToLower(strings.TrimSpace(id.Email))
	if !strings.Contains(id.Email, "@") {
		return nil, &SAMLPolicyError{msg: "the assertion carries no email address; map an email attribute"}
	}
	id.DisplayName = attributeValue(a, p.cfg.NameAttribute, nameAttributeNames)
	for _, st := range a.AuthnStatements {
		if ref := st.AuthnContext.AuthnContextClassRef; ref != nil && mfaContextClasses[strings.TrimSpace(ref.Value)] {
			id.MFASatisfied = true
		}
	}
	return id, nil
}

// attributeValue returns the first value of the named attribute (matched on
// Name or FriendlyName, case-insensitively), else of the first known name.
func attributeValue(a *saml.Assertion, configured string, fallbacks []string) string {
	names := fallbacks
	if strings.TrimSpace(configured) != "" {
		names = []string{configured}
	}
	for _, want := range names {
		for _, st := range a.AttributeStatements {
			for _, attr := range st.Attributes {
				if !strings.EqualFold(attr.Name, want) && !strings.EqualFold(attr.FriendlyName, want) {
					continue
				}
				for _, v := range attr.Values {
					if s := strings.TrimSpace(v.Value); s != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}
