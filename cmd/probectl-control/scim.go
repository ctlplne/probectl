// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// runSCIMToken mints a per-tenant SCIM bearer token and prints it once to stdout.
// The IdP (Okta/Entra) presents this token to /scim/v2 to provision the tenant's
// users + groups. Only the token's hash is stored, so this is the one chance to
// copy it. Mirrors mcp-token.
func runSCIMToken(log *slog.Logger, db *store.DB, args []string) error {
	fs := flag.NewFlagSet("scim-token", flag.ContinueOnError)
	tenant := fs.String("tenant", tenancy.DefaultTenantID.String(), "tenant id the token provisions")
	name := fs.String("name", "scim", "a label for the token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token, err := auth.RandomToken()
	if err != nil {
		return err
	}
	ctx := context.Background()
	var id string
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(*tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		var createErr error
		id, createErr = store.NewScimTokens(db.Pool()).CreateScoped(ctx, sc, *name, crypto.Hash([]byte(token)))
		if createErr != nil {
			return fmt.Errorf("create scim token: %w", createErr)
		}
		// AUD-09: both receipts and the live credential commit together.
		return auditCredentialInTenantTx(ctx, sc, "directory.scim_token_create", id, map[string]any{"name": *name})
	}); err != nil {
		return err
	}
	log.Info("created scim token", "id", id, "tenant", *tenant, "name", *name)
	fmt.Println(token) // the secret is shown once
	return nil
}
