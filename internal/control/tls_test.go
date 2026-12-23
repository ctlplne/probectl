// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/base64"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/threat"
)

// The TLS posture consumer analyzes an HTTPS result's CAPTURED TLS into a
// threat-plane signal — an expired cert becomes a critical signal carrying a
// trustctl handoff — and ignores non-HTTPS results.
func TestTLSPostureConsumerSignals(t *testing.T) {
	_, der, err := crypto.GenerateTestCert(crypto.TestCertOptions{
		CommonName: "old.example", DNSNames: []string{"old.example"}, NotAfter: time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	cs := NewTLSPostureConsumer(nil, nil,
		buildTLSAnalyzer(&config.Config{TrustctlURL: "https://trustctl.example", TLSExpiryWarning: 21 * 24 * time.Hour}), nil)

	r := &resultv1.Result{
		TenantId:          "t",
		CanaryType:        "http",
		ServerAddress:     "old.example",
		StartTimeUnixNano: time.Now().UnixNano(),
		Attributes: map[string]string{
			"tls.protocol.version":         "1.3",
			"tls.cipher.suite":             "TLS_AES_128_GCM_SHA256", // ARCH-001: OTel standard name
			"probectl.tls.server.verified": "true",
			"probectl.tls.server.cert":     base64.StdEncoding.EncodeToString(der),
		},
	}
	sigs := cs.analyzeAndRecord(context.Background(), r)

	var expired *incident.Signal
	for i := range sigs {
		if sigs[i].Kind == "tls.cert_expired" {
			expired = &sigs[i]
		}
	}
	if expired == nil {
		t.Fatalf("expected a tls.cert_expired signal, got %+v", sigs)
	}
	if expired.Plane != "threat" || expired.Severity != incident.SeverityCritical {
		t.Errorf("expired posture signal = %+v", expired)
	}
	if expired.Attributes["trustctl.handoff_url"] == "" {
		t.Error("an expired-cert signal should carry a trustctl handoff URL")
	}

	if cs.analyzeAndRecord(context.Background(), &resultv1.Result{CanaryType: "icmp"}) != nil {
		t.Error("a non-HTTP result should yield no posture signals")
	}

	// A phone server reached over TLS has a certificate that runs out, too.
	r.CanaryType, r.ServerAddress = "sip", "pbx.example"
	r.Attributes["network.protocol.name"] = "sip"
	cs.postures = threat.NewPostureStore(0)
	sigs = cs.analyzeAndRecord(context.Background(), r)
	if !slices.ContainsFunc(sigs, func(s incident.Signal) bool {
		return s.Kind == "tls.cert_expired" && s.Target == "pbx.example"
	}) {
		t.Errorf("a phone server's expired certificate raised %+v", sigs)
	}
	if kept := cs.postures.List("t"); len(kept) != 1 || kept[0].Source != "sip" {
		t.Errorf("the inventory holds %+v", kept)
	}
}
