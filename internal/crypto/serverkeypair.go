// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// serverKeyPairCheck is how long a listener goes on with the certificate it has
// before it looks at the files again.
const serverKeyPairCheck = 30 * time.Second

// serverKeyPair is a listener's certificate as the files hold it now. Certificates
// are renewed while a server runs (by certbot, a company's authority, or gen-cert):
// the next connection after that gets the new one, without a restart. Files that do
// not make a pair, such as half of a renewal, change nothing. The certificate from
// before stays in use, the log names the reason, and the files are read again.
type serverKeyPair struct {
	certFile, keyFile string

	mu      sync.Mutex
	pair    *tls.Certificate
	seen    [2]fileVersion // of the files that made pair
	refused [2]fileVersion // of the files that did not, so that the log says it once
	checked time.Time
	now     func() time.Time
}

type fileVersion struct {
	changed time.Time
	size    int64
}

func newServerKeyPair(certFile, keyFile string) (*serverKeyPair, error) {
	k := &serverKeyPair{certFile: certFile, keyFile: keyFile, now: time.Now}
	k.checked, k.seen = k.now(), k.versions()
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("crypto: load server keypair: %w", err)
	}
	k.pair = &pair
	return k, nil
}

// versions says when each file last changed. A file that is not there has none.
func (k *serverKeyPair) versions() (v [2]fileVersion) {
	for i, name := range []string{k.certFile, k.keyFile} {
		if info, err := os.Stat(name); err == nil {
			v[i] = fileVersion{changed: info.ModTime(), size: info.Size()}
		}
	}
	return v
}

// GetCertificate is the tls.Config hook of the listener.
func (k *serverKeyPair) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	if now.Sub(k.checked) < serverKeyPairCheck {
		return k.pair, nil
	}
	k.checked = now
	found := k.versions()
	if found == k.seen {
		return k.pair, nil
	}
	pair, err := tls.LoadX509KeyPair(k.certFile, k.keyFile)
	if err != nil {
		if found != k.refused {
			k.refused = found
			slog.Warn("the TLS certificate on disk changed and cannot be used: the one from before stays in use", "file", k.certFile, "error", err.Error())
		}
		return k.pair, nil
	}
	k.pair, k.seen = &pair, found
	if leaf, perr := x509.ParseCertificate(pair.Certificate[0]); perr == nil {
		slog.Info("the renewed TLS certificate is in use", "file", k.certFile, "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return k.pair, nil
}

// AddServerCertificate lets a listener serve a second certificate to whoever asks for
// one of its names. The parts of a deployment reach the control plane under a name of
// their own, which a company's certificate does not carry, and check it like anybody.
func AddServerCertificate(cfg *tls.Config, certFile, keyFile string) error {
	second, err := newServerKeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	first := cfg.GetCertificate
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName != "" {
			if cert, err := second.GetCertificate(hello); err == nil && cert.Leaf != nil && cert.Leaf.VerifyHostname(hello.ServerName) == nil {
				return cert, nil
			}
		}
		return first(hello)
	}
	return nil
}
