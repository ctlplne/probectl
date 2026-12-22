// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package nmsimport

import (
	"io"
	"strconv"
	"strings"
)

// PRTG API v2's experimental device, group and probe lists (GET
// /api/v2/experimental/devices, /groups and /probes) return arrays of tree
// nodes, at most PRTGPageLimit per request, paged by offset and limit. A node
// names its parent as an object, {"id","name","href","type"}; an older saved
// export may carry a flat "parentid" instead, and both are read. Parents stay
// IDs here: preview proposes no destination group or site from them.
func parsePRTGDevices(r io.Reader) (Snapshot, error) { return parsePRTGTreePage(r, "device") }
func parsePRTGGroups(r io.Reader) (Snapshot, error)  { return parsePRTGTreePage(r, "group") }
func parsePRTGProbes(r io.Reader) (Snapshot, error)  { return parsePRTGTreePage(r, "probe") }

// PRTGPageLimit is the most objects one PRTG API v2 list request returns.
const PRTGPageLimit = 3000

type prtgReference struct {
	ID sourceID `json:"id"`
}

// prtgPage is the documented request for one page of a live list.
func prtgPage(resource string, offset int64) (string, string) {
	switch resource {
	case "devices", "groups", "probes":
		return "/api/v2/experimental/" + resource,
			"limit=" + strconv.Itoa(PRTGPageLimit) + "&offset=" + strconv.FormatInt(offset, 10)
	}
	return "", ""
}

func parsePRTGPage(r io.Reader, resource string) (Snapshot, error) {
	return parsePRTGTreePage(r, strings.TrimSuffix(resource, "s"))
}

func parsePRTGTreePage(r io.Reader, kind string) (Snapshot, error) {
	var page []struct {
		ID       sourceID       `json:"id"`
		Parent   *prtgReference `json:"parent"`
		ParentID sourceID       `json:"parentid"`
		Name     string         `json:"name"`
		Basic    struct {
			Host string `json:"host"`
		} `json:"basic"`
	}
	if err := decodePage(r, &page); err != nil || page == nil || len(page) > PRTGPageLimit {
		return Snapshot{}, ErrInvalidPage
	}
	out := Snapshot{Source: PRTG, Rows: make([]Row, 0, len(page))}
	seen := make(map[string]struct{}, len(page))
	for _, object := range page {
		id := string(object.ID)
		if id == "" || id == "0" {
			return Snapshot{}, ErrInvalidPage
		}
		if _, duplicate := seen[id]; duplicate {
			return Snapshot{}, ErrInvalidPage
		}
		seen[id] = struct{}{}
		parent := string(object.ParentID)
		if object.Parent != nil {
			if parent != "" && parent != string(object.Parent.ID) {
				return Snapshot{}, ErrInvalidPage
			}
			parent = string(object.Parent.ID)
		}
		row := Row{Kind: kind, ExternalID: id, ParentID: parent,
			Label: safeLabel(object.Name), UnmappedCodes: []string{"parent_unresolved", "site_unmapped"}}
		if row.Label == "" {
			row.UnmappedCodes = append(row.UnmappedCodes, "missing_safe_label")
		}
		if row.ParentID == "" {
			row.UnmappedCodes = append(row.UnmappedCodes, "parent_id_unavailable")
		}
		if kind == "device" {
			row.Address = safeAddress(object.Basic.Host)
			if row.Address == "" {
				row.Hostname = safeDNSHost(object.Basic.Host)
				if row.Hostname == "" {
					row.UnmappedCodes = append(row.UnmappedCodes, "host_unmapped")
				} else {
					row.UnmappedCodes = append(row.UnmappedCodes, "dns_host_unmapped")
				}
			}
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

// safeDNSHost preserves only a hostname candidate for review. It never
// resolves DNS, treats a source string as a URL or confers sender authority.
func safeDNSHost(raw string) string {
	host := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if host == "" || len(host) > 253 {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') &&
				(char < '0' || char > '9') && char != '-' {
				return ""
			}
		}
	}
	return strings.ToLower(host)
}
