// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package sdk

import (
	"errors"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// validatedBaseURL checks the exported BaseURL on every request, including
// after a caller mutates it. NewClient keeps its existing no-error API; an
// unsafe configuration fails before request construction or token attachment.
func (c *Client) validatedBaseURL() (string, error) {
	const message = "probectl SDK: base URL must be absolute HTTPS without credentials, query, fragment, or an unclean path"
	if c == nil {
		return "", errors.New(message)
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" ||
		strings.ContainsAny(u.Path, "\\?#") || (u.Path != "" && path.Clean(u.Path) != u.Path) {
		return "", errors.New(message)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New(message)
		}
	}
	return strings.TrimRight(u.String(), "/"), nil
}
