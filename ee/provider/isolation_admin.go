// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package provider

import (
	"net/http"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/license"
)

// Blind test G6: an Enterprise license opens siloed isolation but not the MSP
// provider plane, so an Enterprise deployment had no way to create a siloed
// tenant. The isolation admin is the provider plane reduced to exactly that
// job: operator sign-in, operators, and the tenant lifecycle (provision,
// configure, suspend, resume, offboard, stranded provisions, quarantine), through the
// same Service.Provision path and the same separately audited provider stream
// as the MSP console. Break-glass, cross-tenant fleet and telemetry reads,
// metering, reports, branding, fairness, governance, erasure and the tenant
// consent legs are not mounted.
var isolationAdminRoutes = []RouteDecl{
	{http.MethodPost, "/provider/v1/auth/bootstrap"},
	{http.MethodPost, "/provider/v1/auth/enroll/start"},
	{http.MethodPost, "/provider/v1/auth/enroll/complete"},
	{http.MethodPost, "/provider/v1/auth/login"},
	{http.MethodPost, "/provider/v1/auth/logout"},
	{http.MethodGet, "/provider/v1/me"},
	{http.MethodGet, "/provider/v1/license"},
	{http.MethodGet, "/provider/v1/operators"},
	{http.MethodPost, "/provider/v1/operators"},
	{http.MethodPost, "/provider/v1/operators/{id}/status"},
	{http.MethodGet, "/provider/v1/tenants"},
	{http.MethodPost, "/provider/v1/tenants"},
	{http.MethodPatch, "/provider/v1/tenants/{id}"},
	{http.MethodPost, "/provider/v1/tenants/{id}/suspend"},
	{http.MethodPost, "/provider/v1/tenants/{id}/resume"},
	{http.MethodPost, "/provider/v1/tenants/{id}/offboard"},
	{http.MethodGet, "/provider/v1/tenants/provisioning"},
	{http.MethodGet, "/provider/v1/tenants/quarantine"},
	{http.MethodPost, "/provider/v1/tenants/provisioning/{id}/abandon"},
}

// IsolationAdminRoutes is the isolation admin's route table (a copy).
func IsolationAdminRoutes() []RouteDecl { return append([]RouteDecl(nil), isolationAdminRoutes...) }

// BuildIsolationAdmin constructs the isolation admin for a deployment licensed
// for siloed isolation without the provider plane. It needs no IR sidecar
// because break-glass is not mounted; every other requirement of Build holds.
func BuildIsolationAdmin(cfg *config.Config, d Deps) (http.Handler, error) {
	full, err := build(cfg, d, license.FeatureSiloedIsolation)
	if err != nil {
		return nil, err
	}
	return restrictTo(full, isolationAdminRoutes), nil
}

// restrictTo serves only the listed routes of full; anything else is a 404,
// exactly as an unlicensed surface is hidden.
func restrictTo(full http.Handler, routes []RouteDecl) http.Handler {
	mux := http.NewServeMux()
	for _, r := range routes {
		mux.Handle(r.Method+" "+r.Pattern, full)
	}
	return mux
}
