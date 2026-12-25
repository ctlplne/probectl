// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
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
//	PROBECTL_CERT_HOSTS=host1,host2 ...            # SANs (default: localhost,127.0.0.1)
//	PROBECTL_CERT_DAYS=3650                        # how long it is valid (default: 365)
//
// With --renew the authority's key stays in the directory too (ca.key, 0600), so
// that a new certificate comes from the same authority and everybody who trusts
// ca.crt goes on trusting the server. A certificate that somebody else issued has
// no ca.key beside it, and is left alone.
func genCert(args []string) error {
	fs := flag.NewFlagSet("gen-cert", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ifMissing := fs.Bool("if-missing", false, "")
	renew := fs.Bool("renew", false, "")
	every := fs.Duration("every", 0, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 || *every < 0 || (*every > 0 && !*renew) {
		return fmt.Errorf("usage: probectl-control gen-cert [--if-missing | --renew [--every 12h]] [dir]")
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
		return keepCertRenewed(ctx, dir, hosts, *every, os.Stdout)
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
			return nil
		}
		return fmt.Errorf("certificate bundle in %s already exists; move it to a new directory for deliberate rotation", dir)
	}

	ttl := time.Duration(days) * 24 * time.Hour
	ca, err := crypto.GenerateCA("probectl quickstart CA", ttl)
	if err != nil {
		return fmt.Errorf("generate CA: %w", err)
	}
	if err := writeCertBundle(dir, ca, hosts, ttl, false); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "wrote tls.crt, tls.key, ca.crt to %s (SANs: %s; valid %dd)\n", dir, strings.Join(hosts, ","), days)
	return nil
}

// writeCertBundle issues a server certificate and writes it with its authority into
// a directory that has none, and with keepKey the authority's key too.
func writeCertBundle(dir string, ca *crypto.CA, hosts []string, ttl time.Duration, keepKey bool) error {
	certPEM, keyPEM, err := ca.IssueServerCert("probectl", hosts, ttl)
	if err != nil {
		return fmt.Errorf("issue server cert: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	type certFile struct {
		name string
		data []byte
		mode os.FileMode
	}
	files := []certFile{{"tls.crt", certPEM, 0o644}, {"tls.key", keyPEM, 0o600}, {"ca.crt", ca.CertPEM(), 0o644}}
	if keepKey {
		caKey, err := ca.KeyPEM()
		if err != nil {
			return err
		}
		files = append([]certFile{{certAuthorityKey, caKey, 0o600}}, files...)
	}
	for _, f := range files {
		if err := writeNewCertFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return fmt.Errorf("write %s: %w", f.name, err)
		}
	}
	return nil
}

const (
	certAuthorityKey = "ca.key"
	// Apple's systems refuse a server certificate that is valid for more than 825 days,
	// also from an authority that the user trusts.
	renewedCertTTL = 397 * 24 * time.Hour
	renewedCATTL   = 10 * 365 * 24 * time.Hour
)

// keepCertRenewed makes the bundle if there is none. If the certificate is in the last
// third of its life or lacks one of hosts, it issues a new one from the same authority,
// which the listeners take up by themselves. With every it stays and looks again.
func keepCertRenewed(ctx context.Context, dir string, hosts []string, every time.Duration, out io.Writer) error {
	for {
		if err := renewCert(dir, hosts, time.Now(), out); err != nil || every == 0 {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

func renewCert(dir string, hosts []string, now time.Time, out io.Writer) error {
	complete, err := certBundleComplete(dir)
	if err != nil {
		return err
	}
	if !complete {
		ca, err := crypto.GenerateCA("probectl on "+hosts[0], renewedCATTL)
		if err != nil {
			return fmt.Errorf("generate CA: %w", err)
		}
		if err := writeCertBundle(dir, ca, hosts, renewedCertTTL, true); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote a certificate for %s and its authority to %s\n", strings.Join(hosts, ", "), dir)
		return nil
	}
	caKey, err := os.ReadFile(filepath.Join(dir, certAuthorityKey))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "the certificate in %s comes from another authority, which renews it\n", dir)
		return nil
	}
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return err
	}
	leafPEM, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	if err != nil {
		return err
	}
	due, err := certRenewalDue(leafPEM, hosts, now)
	if err != nil || !due {
		return err
	}
	ca, err := crypto.LoadCA(caPEM, caKey)
	if err != nil {
		return err
	}
	certPEM, keyPEM, err := ca.IssueServerCert("probectl", hosts, renewedCertTTL)
	if err != nil {
		return fmt.Errorf("issue server cert: %w", err)
	}
	// The listeners go on with the old pair until both files are there.
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{"tls.key", keyPEM, 0o600}, {"tls.crt", certPEM, 0o644}} {
		path := filepath.Join(dir, f.name)
		_ = os.Remove(path + ".new") // of a renewal that was cut off
		if err := writeNewCertFile(path+".new", f.data, f.mode); err != nil {
			return fmt.Errorf("write %s: %w", f.name, err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "renewed the certificate for %s\n", strings.Join(hosts, ", "))
	return nil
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
