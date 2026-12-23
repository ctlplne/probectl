// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command rollprobe asks one URL about forty times a second until it is stopped,
// half of the time on a new connection, and then prints how many requests were
// answered with 200 and what became of the others. The rolling-restart test runs
// it on the cluster's network.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	url := flag.String("url", "", "what to ask")
	name := flag.String("server-name", "", "the name the certificate must hold")
	caFile := flag.String("ca", "", "the CA that signed it")
	tokenFile := flag.String("token", "", "a file with the bearer token")
	flag.Parse()
	ca, err := os.ReadFile(*caFile)
	if err != nil {
		fail(err)
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		fail(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		fail(fmt.Errorf("%s holds no certificate", *caFile))
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	done := make(chan struct{})
	go func() { <-stop; close(done) }()

	var (
		mu       sync.Mutex
		answered int
		failures []string
		workers  sync.WaitGroup
	)
	for i := range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			// Long, because a busy machine is slow. What counts is an answer that never comes.
			client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
				DisableKeepAlives: i%2 == 0,
				TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: *name}}}
			for {
				select {
				case <-done:
					return
				case <-time.After(200 * time.Millisecond):
				}
				problem := ask(client, *url, strings.TrimSpace(string(token)))
				mu.Lock()
				if problem == "" {
					answered++
				} else {
					failures = append(failures, time.Now().UTC().Format(time.TimeOnly)+" "+problem)
				}
				mu.Unlock()
			}
		}()
	}
	workers.Wait()
	total := len(failures)
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"answered": answered, "failed": total, "failures": failures[:min(total, 20)]})
}

func ask(client *http.Client, url, token string) string {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err.Error()
	}
	if resp.StatusCode != http.StatusOK {
		return resp.Status
	}
	return ""
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "rollprobe:", err)
	os.Exit(2)
}
