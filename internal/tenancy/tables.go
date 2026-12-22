// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tenancy

import "sort"

type providerOwnedKind uint8

const (
	providerTenantTable providerOwnedKind = iota
	providerGlobalTable
	// Sensitive control-plane rows stay in public for pooled and siloed
	// tenants, but final erasure runs through fenced SECURITY DEFINER calls.
	providerFencedTenantTable
)

// Tenant-owned-table vocabulary (S-T2/S-T5): the set of tables that hold
// tenant data is derived LIVE from information_schema (any public table with
// a tenant_id column) MINUS this provider-owned deny list. Most entries carry
// tenant_id but belong to the provider plane (billing/break-glass/lifecycle
// records ABOUT tenants); global entries are included so callers
// have one vocabulary for tables that must never enter tenant silos. Shared by
// the silo provisioner (ee) and the core
// tenant-lifecycle engine so the two can never disagree about what counts as
// the tenant's data.
var providerOwnedTables = map[string]providerOwnedKind{
	"break_glass_grants":      providerTenantTable,
	"usage_records":           providerTenantTable,
	"usage_event_journal":     providerTenantTable,
	"usage_event_checkpoints": providerTenantTable,
	"tenant_quotas":           providerTenantTable,
	// Provider-owned so custom hosts are unique across the deployment. Tenants
	// may read their own active brand in public under FORCE RLS. Legacy rows
	// remain inert until a provider administrator saves a current revision.
	"tenant_branding":   providerTenantTable,
	"tenant_retention":  providerTenantTable,
	"tenant_keys":       providerFencedTenantTable,
	"tenant_fairness":   providerTenantTable,
	"tenant_governance": providerTenantTable,
	// Audit stream heads are deployment-global routing/integrity metadata:
	// hashes + sequence watermarks only, never audit payload. Keeping the RLS-
	// scoped anchor in public lets a siloed stream retain one monotonic head
	// across schema catch-up/replacement. Retention updates it through the
	// tenant-GUC-scoped provider role; it is not lifecycle-deleted as generic
	// provider data because the anchor is the retained integrity proof.
	"audit_stream_heads": providerGlobalTable,
	// Encrypted IR attribution heads and IR key-shred proofs are signed
	// provider integrity metadata with no plaintext tenant attribution or key
	// material. Post-shred attempt proofs add only the provider operator and
	// fixed denied-attempt projection, never recoverable tenant IR data. They
	// remain public for every isolation model and deliberately survive tenant
	// teardown/deletion; detailed encrypted attribution records remain tenant-
	// owned and route into physical silos.
	"ir_attribution_heads":          providerGlobalTable,
	"ir_key_shred_records":          providerGlobalTable,
	"ir_key_shred_heads":            providerGlobalTable,
	"ir_post_shred_attempt_records": providerGlobalTable,
	"ir_post_shred_attempt_heads":   providerGlobalTable,
	// Hash-only credential routing and certificate deny-list metadata must
	// stay deployment-global: they are what resolves a tenant before that
	// tenant's physical schema can be selected. Detailed credential/session
	// rows remain tenant-owned and are copied into silos.
	"credential_locators":        providerFencedTenantTable,
	"agent_identity_revocations": providerFencedTenantTable,
	"cluster_state":              providerGlobalTable,
}

// ProviderOwnedTable reports whether a tenant_id-bearing table is
// provider-plane data rather than tenant-owned.
func ProviderOwnedTable(name string) bool {
	_, ok := providerOwnedTables[name]
	return ok
}

// ProviderOwnedTenantTables returns provider-plane tables that carry tenant_id.
// These are provider rows ABOUT a tenant, so verifiable erasure deletes them
// via the provider role after tenant-owned data is gone. Sensitive rows with
// a function-only erase boundary are deliberately excluded here.
func ProviderOwnedTenantTables() []string {
	out := make([]string, 0, len(providerOwnedTables))
	for name, kind := range providerOwnedTables {
		if kind == providerTenantTable {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// FilterTenantOwned drops provider-owned names from a table list.
func FilterTenantOwned(tables []string) []string {
	out := make([]string, 0, len(tables))
	for _, t := range tables {
		if !ProviderOwnedTable(t) {
			out = append(out, t)
		}
	}
	return out
}
