// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	databaseStartupWait = 2 * time.Minute
	databaseStartupLook = time.Second
)

// waitForDatabase returns once the database takes connections. When a computer or a cluster
// restarts, the control plane often starts before its database is up. Ending then and starting
// again cut off whatever shares its network, and took longer. A refusal that waiting cannot
// change, such as a wrong password or an untrusted certificate, is returned at once.
func waitForDatabase(ctx context.Context, ping func(context.Context) error, limit, every time.Duration, log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for said := false; ; {
		err := ping(ctx)
		if err == nil || !databaseNotUpYet(err) {
			return err
		}
		if !said {
			log.Warn("the database does not take connections yet; waiting for it", "at_most", limit.String(), "error", err.Error())
			said = true
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the database took no connections for %s: %w", limit, err)
		case <-time.After(every):
		}
	}
}

func databaseNotUpYet(err error) bool {
	var refused *pgconn.PgError
	if errors.As(err, &refused) {
		return refused.Code == "57P03" // "the database system is starting up"
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
