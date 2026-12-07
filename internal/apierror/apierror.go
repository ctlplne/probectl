// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package apierror defines probectl's transport-agnostic domain errors. Services
// return these; the transport layer (internal/control) maps each Kind to an HTTP
// status and a JSON envelope (CONTRIBUTING.md). Keeping the category here, separate
// from any HTTP specifics, lets non-HTTP callers (gRPC, MCP) reuse the same
// classification.
package apierror

import (
	"errors"
	"fmt"

	"github.com/ctlplne/probectl/internal/i18n"
)

// Kind is a coarse, transport-agnostic error category.
type Kind int

const (
	KindInternal             Kind = iota // unexpected failure
	KindBadRequest                       // malformed / syntactically invalid request
	KindValidation                       // well-formed but semantically invalid
	KindUnauthorized                     // authentication required or failed
	KindForbidden                        // authenticated but not permitted
	KindNotFound                         // resource does not exist
	KindConflict                         // state conflict (duplicate, version, ...)
	KindUnavailable                      // a dependency is not ready
	KindRateLimited                      // the caller exceeded a rate/fairness bound
	KindTooLarge                         // the caller sent a body/payload beyond a hard cap
	KindUnsupportedMediaType             // the request body's Content-Type is not accepted
)

// Error is a domain error carrying a Kind, a stable machine-readable Code, a
// human-readable Message, and an optional wrapped cause.
type Error struct {
	Kind    Kind
	Code    string
	Message string
	err     error
}

// Code is the stable machine-readable error code returned in API envelopes.
// Messages may be localized; codes are the client branching contract.
type Code string

const (
	CodeInternal     Code = "internal"
	CodeBadRequest   Code = "bad_request"
	CodeValidation   Code = "validation"
	CodeUnauthorized Code = "unauthorized"
	CodeForbidden    Code = "forbidden"
	CodeNotFound     Code = "not_found"
	CodeConflict     Code = "conflict"
	CodeUnavailable  Code = "unavailable"
	CodeRateLimited  Code = "rate_limited"
	CodeTooLarge     Code = "too_large"

	CodeUnsupportedMediaType Code = "unsupported_media_type"

	CodeWriterUnavailable   Code = "writer_unavailable"
	CodeQuotaExceeded       Code = "quota_exceeded"
	CodeTenantSuspended     Code = "tenant_suspended"
	CodeTenantOffboarded    Code = "tenant_offboarded"
	CodeLicenseReadOnly     Code = "license_read_only"
	CodeApprovalsDisabled   Code = "approvals_disabled"
	CodeBlastRadiusExceeded Code = "blast_radius_exceeded"
	CodeBlastRadiusUnknown  Code = "blast_radius_unknown"
	CodeBlastRadiusStale    Code = "blast_radius_stale"
	CodeNotProposed         Code = "not_proposed"
	CodePrivateTargetDenied Code = "private_target_denied" // PLAT-05
	CodeCrossOriginDenied   Code = "cross_origin_denied"   // AUTHZ-05
	CodeFlowQueryBudget     Code = "flow_query_budget_exceeded"
	CodeFlowQueryCoverage   Code = "flow_query_coverage_unavailable"
	CodeTenantQuarantined   Code = "tenant_quarantined" // D-62
)

var registeredCodes = []Code{
	CodeInternal,
	CodeBadRequest,
	CodeValidation,
	CodeUnauthorized,
	CodeForbidden,
	CodeNotFound,
	CodeConflict,
	CodeUnavailable,
	CodeRateLimited,
	CodeTooLarge,
	CodeWriterUnavailable,
	CodeQuotaExceeded,
	CodeTenantSuspended,
	CodeTenantOffboarded,
	CodeLicenseReadOnly,
	CodeApprovalsDisabled,
	CodeBlastRadiusExceeded,
	CodeBlastRadiusUnknown,
	CodeBlastRadiusStale,
	CodeNotProposed,
	CodeUnsupportedMediaType,
	CodePrivateTargetDenied,
	CodeCrossOriginDenied,
	CodeTenantQuarantined,
	CodeFlowQueryBudget,
	CodeFlowQueryCoverage,
}

// RegisteredCodes returns the complete public API error-code registry.
func RegisteredCodes() []string {
	out := make([]string, 0, len(registeredCodes))
	for _, code := range registeredCodes {
		out = append(out, string(code))
	}
	return out
}

// IsRegisteredCode reports whether code is part of the public API contract.
func IsRegisteredCode(code string) bool {
	for _, registered := range registeredCodes {
		if string(registered) == code {
			return true
		}
	}
	return false
}

func (e *Error) Error() string {
	if e.err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.err)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap exposes the wrapped cause for errors.Is / errors.As.
func (e *Error) Unwrap() error { return e.err }

// localizedMessage returns the human-facing message for e.Code in locale. The
// stable Code remains the machine contract; Message is the fallback for custom
// codes.
func (e *Error) localizedMessage(locale string) string {
	return i18n.ErrorMessage(locale, e.Code, e.Message)
}

// Wrap attaches a cause and returns the same *Error for chaining.
func (e *Error) Wrap(cause error) *Error {
	e.err = cause
	return e
}

// WithCode overrides the default machine-readable code and returns e.
func (e *Error) WithCode(code string) *Error {
	e.Code = code
	return e
}

func newError(kind Kind, code, message string) *Error {
	return &Error{Kind: kind, Code: code, Message: message}
}

// Constructors with sensible default codes.
func Internal(message string) *Error { return newError(KindInternal, string(CodeInternal), message) }
func BadRequest(message string) *Error {
	return newError(KindBadRequest, string(CodeBadRequest), message)
}
func Validation(message string) *Error {
	return newError(KindValidation, string(CodeValidation), message)
}
func Unauthorized(message string) *Error {
	return newError(KindUnauthorized, string(CodeUnauthorized), message)
}
func Forbidden(message string) *Error { return newError(KindForbidden, string(CodeForbidden), message) }
func NotFound(message string) *Error  { return newError(KindNotFound, string(CodeNotFound), message) }
func Conflict(message string) *Error  { return newError(KindConflict, string(CodeConflict), message) }
func Unavailable(message string) *Error {
	return newError(KindUnavailable, string(CodeUnavailable), message)
}
func RateLimited(message string) *Error {
	return newError(KindRateLimited, string(CodeRateLimited), message)
}
func TooLarge(message string) *Error { return newError(KindTooLarge, string(CodeTooLarge), message) }
func UnsupportedMediaType(message string) *Error {
	return newError(KindUnsupportedMediaType, string(CodeUnsupportedMediaType), message)
}

// localizedMessage returns a localized label for a stable API error code.
func localizedMessage(locale, code, fallback string) string {
	return i18n.ErrorMessage(locale, code, fallback)
}

// As returns the *Error in err's chain, or (nil, false) if there is none. The
// transport layer treats a plain (non-domain) error as KindInternal.
func As(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}
