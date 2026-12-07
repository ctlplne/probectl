// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/store"
)

func TestOpenAPITagVocabularyUsesResourceAdmissionAndDocuments429(t *testing.T) {
	doc := parseOpenAPIDoc(t)
	list := parseOperation(t, doc.Paths["/v1/tags"]["get"])
	if httpStatusForTagDefinitionBudget() != http.StatusTooManyRequests {
		t.Fatal("tag definition memory admission no longer maps to HTTP 429")
	}
	if _, ok := list.Responses["429"]; !ok {
		t.Fatal("GET /v1/tags omits its memory-admission 429")
	}
	for _, path := range []string{"/v1/tags", "/v1/entity-contexts/{context_id}/resolved-tags"} {
		op := parseOperation(t, doc.Paths[path]["get"])
		if op.Pagination == nil || !op.Pagination.ResourceAdmitted || op.Pagination.MaxItems != 0 {
			t.Errorf("GET %s falsely promises a fixed 64-key cap: %+v", path, op.Pagination)
		}
		if strings.Contains(string(doc.Paths[path]["get"]), "at most 64") {
			t.Errorf("GET %s description retains the false 64-key cap", path)
		}
	}
}

func httpStatusForTagDefinitionBudget() int {
	err := tagDefinitionAPIError(store.ErrTagSnapshotBudget)
	domain, ok := apierror.As(err)
	if !ok {
		return 0
	}
	return httpStatus(domain.Kind)
}
