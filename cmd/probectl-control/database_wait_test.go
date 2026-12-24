// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// The control plane starts together with its database when a computer restarts.
func TestTheControlPlaneWaitsForItsDatabase(t *testing.T) {
	quiet := slog.New(slog.DiscardHandler)
	absent := fmt.Errorf("failed to connect: %w", &net.DNSError{Err: "no such host", Name: "postgres"})
	starting := fmt.Errorf("failed to connect: %w", &pgconn.PgError{Code: "57P03", Message: "the database system is starting up"})
	wait := func(limit time.Duration, answers ...error) (int, error) {
		asked := 0
		err := waitForDatabase(t.Context(), func(context.Context) error {
			answer := answers[min(asked, len(answers)-1)]
			asked++
			return answer
		}, limit, time.Millisecond, quiet)
		return asked, err
	}
	if asked, err := wait(time.Minute, absent, starting, nil); err != nil || asked != 3 {
		t.Errorf("after %d looks: %v, want to go on at the third", asked, err)
	}
	for name, final := range map[string]error{
		"a wrong password":         &pgconn.PgError{Code: "28P01", Message: "password authentication failed"},
		"an untrusted certificate": x509.UnknownAuthorityError{},
	} {
		if asked, err := wait(time.Minute, final); !errors.Is(err, final) && err != final || asked != 1 {
			t.Errorf("%s: %d looks, %v; want one", name, asked, err)
		}
	}
	if asked, err := wait(20*time.Millisecond, absent); err == nil || asked < 2 || !strings.Contains(err.Error(), "no such host") {
		t.Errorf("a database that never comes: %d looks, %v; want its last reason", asked, err)
	}
}

// Against a port where nothing listens the driver's own error has to be recognized.
func TestADatabaseThatIsNotThereIsWaitedFor(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	_, err = pgconn.Connect(t.Context(), "postgres://nobody:none@"+address+"/none?sslmode=disable")
	if err == nil || !databaseNotUpYet(err) {
		t.Fatalf("a refused connection reads as final: %v", err)
	}
}
