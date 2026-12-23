// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"html"
	"io"

	"github.com/ctlplne/probectl/internal/branding"
)

// attributionBadge is the fixed link beside a customer's name.
const attributionBadge = `<a href="` + branding.AttributionURL + `" style="color:#fffefa;background-color:#231b16;padding:2px 6px;border-radius:8px;">` +
	branding.Attribution + "</a>"

func brandedMailText(customer, body string) string {
	return customer + "\n" + branding.Attribution + " (" + branding.AttributionURL + ")\n\n" + body
}

// writeBrandedMail emits both a plaintext URL and a fixed link for HTML
// clients. Customer text cannot introduce HTML, CSS, links or MIME headers.
func writeBrandedMail(target io.Writer, customer, body string) error {
	return writeAlternatives(target, brandedMailText(customer, body),
		"<p><strong>"+html.EscapeString(customer)+"</strong> "+attributionBadge+
			"</p><div style=\"white-space:pre-wrap\">"+html.EscapeString(body)+"</div>")
}
