// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// genCert writes a self-signed TLS server certificate (tls.crt + tls.key) and its
// CA (ca.crt) to a directory, for the HTTPS-by-default quickstart deploys. All
// crypto routes through internal/crypto (FIPS enabler). It is a convenience for
// getting an HTTPS listener up immediately; production operators bring their own
// CA-issued certificate.
//
//	probectl-control gen-cert [--if-missing] [dir] # default dir: current directory
//	probectl-control gen-cert --renew [dir]        # makes it if missing, renews it when it is time
//	probectl-control gen-cert --renew --every 12h  # stays, and looks that often
//	probectl-control gen-cert --renew --ca-key F   # where the authority's key is (default: ca.key in dir)
//	PROBECTL_CERT_HOSTS=host1,host2 ...            # SANs (default: localhost,127.0.0.1)
//	PROBECTL_CERT_DAYS=3650                        # how long it is valid (default: 365)
//
// With --renew the authority's key stays too (0600), so that a new certificate comes
// from the same authority and everybody who trusts ca.crt goes on trusting the server.
// Give it a place that the server itself cannot read. The authority may sign for these
// hosts only. A certificate that somebody else issued has no such key, and is left alone.
//
// tls.crt holds the certificate and after it that of the authority, because an agent
// that joins by a fingerprint goes on trusting the last one that the server sends.
func genCert(args []string) error {
	fs := flag.NewFlagSet("gen-cert", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ifMissing := fs.Bool("if-missing", false, "")
	renew := fs.Bool("renew", false, "")
	every := fs.Duration("every", 0, "")
	caKey := fs.String("ca-key", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 || *every < 0 || ((*every > 0 || *caKey != "") && !*renew) {
		return fmt.Errorf("usage: probectl-control gen-cert [--if-missing | --renew [--every 12h] [--ca-key file]] [dir]")
	}
	dir := "."
	if fs.Arg(0) != "" {
		dir = fs.Arg(0)
	}
	hosts := []string{"localhost", "127.0.0.1"}
	if env := strings.TrimSpace(os.Getenv("PROBECTL_CERT_HOSTS")); env != "" {
		hosts = splitTrim(env)
	}
	if *renew {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		return keepCertRenewed(ctx, ownBundle{dir: dir, caKey: cmp.Or(*caKey, filepath.Join(dir, certAuthorityKey)), hosts: hosts}, *every, os.Stdout)
	}
	days := 365
	if env := strings.TrimSpace(os.Getenv("PROBECTL_CERT_DAYS")); env != "" {
		n, err := strconv.Atoi(env)
		if err != nil || n < 1 || n > 3650 {
			return fmt.Errorf("PROBECTL_CERT_DAYS must be a number of days from 1 to 3650, not %q", env)
		}
		days = n
	}

	complete, err := certBundleComplete(dir)
	if err != nil {
		return err
	}
	if complete {
		if *ifMissing {
			fmt.Fprintf(os.Stdout, "kept existing tls.crt, tls.key, ca.crt in %s\n", dir)
			return sendAuthorityAlong(dir, os.Stdout)
		}
		return fmt.Errorf("certificate bundle in %s already exists; move it to a new directory for deliberate rotation", dir)
	}

	ttl := time.Duration(days) * 24 * time.Hour
	ca, err := crypto.GenerateCA("probectl quickstart CA", ttl)
	if err != nil {
		return fmt.Errorf("generate CA: %w", err)
	}
	if err := writeCertBundle(dir, ca, hosts, ttl); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "wrote tls.crt, tls.key, ca.crt to %s (SANs: %s; valid %dd)\n", dir, strings.Join(hosts, ","), days)
	return nil
}

// writeCertBundle issues a server certificate and writes it with its authority into a directory that has none.
func writeCertBundle(dir string, ca *crypto.CA, hosts []string, ttl time.Duration) error {
	certPEM, keyPEM, err := ca.IssueServerCert("probectl", hosts, ttl)
	if err != nil {
		return fmt.Errorf("issue server cert: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	for _, f := range []certFile{{"tls.crt", append(certPEM, ca.CertPEM()...), 0o644}, {"tls.key", keyPEM, 0o600}, {"ca.crt", ca.CertPEM(), 0o644}} {
		if err := writeNewCertFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return fmt.Errorf("write %s: %w", f.name, err)
		}
	}
	return nil
}

type certFile struct {
	name string
	data []byte
	mode os.FileMode
}

// replaceCertFile puts a file in the place of another one at once, so that nobody reads half of it.
func replaceCertFile(path string, data []byte, mode os.FileMode) error {
	_ = os.Remove(path + ".new") // of a renewal that was cut off
	if err := writeNewCertFile(path+".new", data, mode); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	return os.Rename(path+".new", path)
}

// sendAuthorityAlong completes a tls.crt from before the authority was sent with it. The certificate itself
// stays, which gives the agents that trust nothing but it the time to learn whom to trust after it (DPR-1351).
func sendAuthorityAlong(dir string, out io.Writer) error {
	leaf, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return err
	}
	if bytes.Count(leaf, []byte("-----BEGIN CERTIFICATE-----")) != 1 || crypto.VerifyPublicCertificateIssuedByPEM(leaf, ca) != nil {
		return nil // it has a chain already, or somebody else issued it
	}
	if err := replaceCertFile(filepath.Join(dir, "tls.crt"), append(append(bytes.TrimRight(leaf, "\n"), '\n'), ca...), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "the server in %s now sends the certificate of its authority along\n", dir)
	return nil
}

const (
	certAuthorityKey = "ca.key"
	// Apple's systems refuse a server certificate that is valid for more than 825 days,
	// also from an authority that the user trusts.
	renewedCertTTL = 397 * 24 * time.Hour
	renewedCATTL   = 10 * 365 * 24 * time.Hour
)

// ownBundle is a certificate that the server makes for itself and renews.
type ownBundle struct {
	dir   string
	caKey string // the file with the key of its authority
	hosts []string
}

// keepCertRenewed makes the bundle if there is none. If the certificate is in the last
// third of its life or lacks one of hosts, it issues a new one from the same authority,
// which the listeners take up by themselves. With every it stays and looks again.
func keepCertRenewed(ctx context.Context, b ownBundle, every time.Duration, out io.Writer) error {
	for {
		if err := b.renew(time.Now(), out); err != nil || every == 0 {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

func (b ownBundle) renew(now time.Time, out io.Writer) error {
	complete, err := certBundleComplete(b.dir)
	if err != nil {
		return err
	}
	if !complete {
		ca, err := b.newAuthority()
		if err != nil {
			return err
		}
		if err := writeCertBundle(b.dir, ca, b.hosts, renewedCertTTL); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote a certificate for %s and its authority to %s\n", strings.Join(b.hosts, ", "), b.dir)
		return nil
	}
	caKey, err := os.ReadFile(b.caKey)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "the certificate in %s comes from another authority, which renews it\n", b.dir)
		return nil
	}
	if err != nil {
		return err
	}
	if err := sendAuthorityAlong(b.dir, out); err != nil {
		return err
	}
	caPEM, err := os.ReadFile(filepath.Join(b.dir, "ca.crt"))
	if err != nil {
		return err
	}
	leafPEM, err := os.ReadFile(filepath.Join(b.dir, "tls.crt"))
	if err != nil {
		return err
	}
	due, err := certRenewalDue(leafPEM, b.hosts, now)
	if err != nil || !due {
		return err
	}
	ca, err := crypto.LoadCA(caPEM, caKey)
	if err != nil {
		return err
	}
	if !ca.MaySignFor(b.hosts) {
		if ca, err = b.newAuthority(); err != nil {
			return err
		}
		fmt.Fprintf(out, "the server has another name now, and a new authority: whoever trusted the old one has to trust it anew\n")
	}
	certPEM, keyPEM, err := ca.IssueServerCert("probectl", b.hosts, renewedCertTTL)
	if err != nil {
		return fmt.Errorf("issue server cert: %w", err)
	}
	// The listeners go on with the old pair until both files are there.
	for _, f := range []certFile{{"ca.crt", ca.CertPEM(), 0o644}, {"tls.key", keyPEM, 0o600}, {"tls.crt", append(certPEM, ca.CertPEM()...), 0o644}} {
		if err := replaceCertFile(filepath.Join(b.dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "renewed the certificate for %s\n", strings.Join(b.hosts, ", "))
	return nil
}

func (b ownBundle) newAuthority() (*crypto.CA, error) {
	ca, err := crypto.GenerateCAFor("probectl on "+b.hosts[0], b.hosts, renewedCATTL)
	if err != nil {
		return nil, fmt.Errorf("generate CA: %w", err)
	}
	key, err := ca.KeyPEM()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(b.caKey), 0o755); err != nil {
		return nil, err
	}
	return ca, replaceCertFile(b.caKey, key, 0o600)
}

// certRenewalDue says whether a certificate has used two thirds of its life, or is not for one of hosts.
func certRenewalDue(leafPEM []byte, hosts []string, now time.Time) (bool, error) {
	block, _ := pem.Decode(leafPEM)
	if block == nil {
		return false, errors.New("tls.crt holds no certificate")
	}
	leaf, err := crypto.ParseCertificate(block.Bytes)
	if err != nil {
		return false, err
	}
	for _, host := range hosts {
		if leaf.VerifyHostname(host) != nil {
			return true, nil
		}
	}
	return leaf.NotAfter.Sub(now) < leaf.NotAfter.Sub(leaf.NotBefore)/3, nil
}

// O_EXCL is the final fence after the bundle preflight: a concurrent creator
// cannot make a symlink or other entry at one of these paths and have it
// followed or truncated by the certificate writer.
func writeNewCertFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	n, writeErr := f.Write(data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func certBundleComplete(dir string) (bool, error) {
	names := []string{"tls.crt", "tls.key", "ca.crt"}
	present := 0
	for _, name := range names {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return false, fmt.Errorf("inspect existing certificate bundle %s: %w", path, err)
		case !info.Mode().IsRegular():
			return false, fmt.Errorf("incomplete certificate bundle in %s: %s is not a regular file; refusing to replace any existing certificate material", dir, name)
		case info.Size() == 0:
			return false, fmt.Errorf("incomplete certificate bundle in %s: %s is empty; refusing to replace any existing certificate material", dir, name)
		default:
			present++
		}
	}
	if present == len(names) {
		return true, nil
	}
	if present != 0 {
		return false, fmt.Errorf("incomplete certificate bundle in %s: found %d of %d required files; repair it or remove all three before retrying", dir, present, len(names))
	}
	return false, nil
}

func splitTrim(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
