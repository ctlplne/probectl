// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	// maxCostBillBytes holds a month of network lines of a large account. A whole
	// report can be gigabytes; docs/finops.md says how to export those lines alone.
	maxCostBillBytes = 32 << 20
	// maxCostBillBody leaves room for the escapes of a bill inside JSON.
	maxCostBillBody = 2 * maxCostBillBytes
	// costBillReadTime leaves room to answer within the listener's write deadline.
	costBillReadTime = 9 * time.Second
)

// handleCostBillCheck serves POST /v1/cost/bill-check: what a cloud provider
// billed the caller for network traffic in one month beside what the tenant's own
// stored flows carried in it. The bill is read and forgotten.
func (s *Server) handleCostBillCheck(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	if s.costEngine == nil {
		return apierror.Conflict("cost attribution is turned off on this deployment (PROBECTL_COST_ENABLED=false)")
	}
	reader, ok := flowstore.PairHourReaderOf(s.flowStore)
	if !ok || s.fairnessGate == nil {
		return apierror.Unavailable("this deployment keeps no flow history to compare a bill with")
	}
	var req struct {
		Bill string `json:"bill"`
	}
	if err := decodeJSONLimit(r, maxCostBillBody, &req); err != nil {
		return err
	}
	if len(req.Bill) > maxCostBillBytes {
		return apierror.TooLarge("the bill holds more than 32 MiB; export its network lines alone")
	}
	bill, err := cost.ParseBill(strings.NewReader(req.Bill))
	if err != nil {
		return apierror.Validation(err.Error())
	}
	release, err := s.fairnessGate.BeginQuery(r.Context(), tenant)
	if errors.Is(err, fairness.ErrQueryConcurrency) || errors.Is(err, fairness.ErrQueryBudget) {
		w.Header().Set("Retry-After", "1")
		return apierror.RateLimited("tenant query allowance exceeded; retry shortly")
	}
	if err != nil {
		return err
	}
	defer release()
	estimate, from, before := s.costEngine.BeginMonth(tenant, bill.Month)
	if from.Before(before) {
		ctx, cancel := context.WithTimeout(tenancy.WithTenant(r.Context(), tenancy.ID(tenant)), costBillReadTime)
		defer cancel()
		read := func(ctx context.Context, from, to time.Time) ([]flowstore.PairHour, error) {
			return reader.PairHours(ctx, tenant, from, to, restoreGroups)
		}
		if err := readNewestFirst(ctx, from, before, costBillReadTime/3, read, func(rows []flowstore.PairHour) {
			for _, row := range rows {
				estimate.Add(cost.RestoredFlow{Src: row.Src, Dst: row.Dst, Hour: row.Hour, Bytes: row.Bytes})
			}
		}); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, estimate.Compare(bill))
	return nil
}
