// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package samlidp is a real SAML 2.0 identity provider (crewjam/saml) for
// tests: it signs assertions with an RSA-SHA256 key, trusts the service
// providers registered with it, and answers SP-initiated sign-in requests
// the way a browser would see them (blind test G2).
package samlidp

import (
	gocrypto "crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/logger"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/ctlplne/probectl/internal/crypto"
)

// randReader draws randomness from internal/crypto (the crypto-import gate).
type randReader struct{}

func (randReader) Read(p []byte) (int, error) {
	b, err := crypto.Random(len(p))
	if err != nil {
		return 0, err
	}
	return copy(p, b), nil
}

// User is who the IdP signs in.
type User struct {
	NameID, NameIDFormat, Email, Name string
}

// IDP is one test identity provider.
type IDP struct {
	Provider *saml.IdentityProvider
	Metadata []byte

	signer gocrypto.Signer
	cert   *x509.Certificate

	mu   sync.Mutex
	user User
	sps  map[string]*saml.EntityDescriptor
}

// New starts an IdP at https://idp.test that signs in ada@corp.example.
func New(t testing.TB) *IDP {
	t.Helper()
	keyPEM, err := crypto.GenerateRSAKeyPEM(2048)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := parsed.(gocrypto.Signer)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test-idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(randReader{}, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	idp := &IDP{sps: map[string]*saml.EntityDescriptor{}, signer: signer, cert: cert, user: User{
		NameID: "ada@corp.example", NameIDFormat: string(saml.EmailAddressNameIDFormat),
		Email: "Ada@corp.example", Name: "Ada Lovelace",
	}}
	metadataURL, _ := url.Parse("https://idp.test/metadata")
	ssoURL, _ := url.Parse("https://idp.test/sso")
	idp.Provider = &saml.IdentityProvider{
		Key: signer, Certificate: cert, SignatureMethod: dsig.RSASHA256SignatureMethod, Logger: logger.DefaultLogger,
		MetadataURL: *metadataURL, SSOURL: *ssoURL, ServiceProviderProvider: idp, SessionProvider: idp,
	}
	md, err := xml.Marshal(idp.Provider.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	idp.Metadata = md
	return idp
}

// SetUser changes who the next sign-in is for.
func (i *IDP) SetUser(u User) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.user = u
}

// GetServiceProvider implements saml.ServiceProviderProvider.
func (i *IDP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if ed, ok := i.sps[id]; ok {
		return ed, nil
	}
	return nil, os.ErrNotExist
}

// GetSession implements saml.SessionProvider: the user is always signed in.
func (i *IDP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	i.mu.Lock()
	defer i.mu.Unlock()
	return &saml.Session{
		ID: "s1", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), Index: "1",
		NameID: i.user.NameID, NameIDFormat: i.user.NameIDFormat,
		UserEmail: i.user.Email, UserCommonName: i.user.Name,
	}
}

// Register trusts a service provider's metadata, as an IdP admin would.
func (i *IDP) Register(t testing.TB, spMetadata []byte) {
	t.Helper()
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(spMetadata, &ed); err != nil {
		t.Fatal(err)
	}
	i.mu.Lock()
	i.sps[ed.EntityID] = &ed
	i.mu.Unlock()
}

var responseField = regexp.MustCompile(`name="SAMLResponse" value="([^"]+)"`)

// SignIn follows the redirect to the IdP and returns the SAMLResponse its
// form would post back to the service provider.
func (i *IDP) SignIn(t testing.TB, redirect string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	i.Provider.ServeSSO(rec, httptest.NewRequest(http.MethodGet, redirect, nil))
	m := responseField.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("the IdP did not post a SAMLResponse: %d %s", rec.Code, rec.Body)
	}
	return html.UnescapeString(m[1])
}

// ResignResponseOnly moves the signature from the assertion to the Response:
// a validly signed Response around an unsigned assertion, which a service
// provider that requires signed assertions must refuse.
func (i *IDP) ResignResponseOnly(t testing.TB, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	for _, sig := range doc.FindElements("//Signature") {
		sig.Parent().RemoveChild(sig)
	}
	stripped, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	fresh := etree.NewDocument()
	if err := fresh.ReadFromBytes(stripped); err != nil {
		t.Fatal(err)
	}
	ctx, err := dsig.NewSigningContext(i.signer, [][]byte{i.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ctx.SignEnveloped(fresh.Root())
	if err != nil {
		t.Fatal(err)
	}
	out := etree.NewDocument()
	out.SetRoot(signed)
	b, err := out.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}
