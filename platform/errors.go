package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// APIError is a refusal from the API: a non-2xx answer, with the API's error
// envelope (pontive-api-design-spec, Error Handling). Match a kind with
// errors.Is and the sentinels below, or read Code for the precise reason:
//
//	var apiErr *platform.APIError
//	if errors.As(err, &apiErr) && apiErr.Code == "seat_limit_reached" { … }
//	if errors.Is(err, platform.ErrNotFound) { … }
type APIError struct {
	// StatusCode is the HTTP status.
	StatusCode int
	// Type is the error's category: validation_error, authentication_error,
	// authorization_error, not_found, conflict_error, rate_limit_error or
	// internal_error.
	Type string
	// Code is the machine-readable reason, such as permission_denied or
	// seat_limit_reached.
	Code string
	// Message is a human-readable description.
	Message string
	// Param names the request parameter the error is about, when there is one.
	Param string
	// DocURL links to documentation about the error, when there is some.
	DocURL string
	// Details are per-field findings, on a refusal that has them.
	Details []ErrorDetail
	// RequestID is the X-Request-ID the API answered with; quote it to support.
	RequestID string
	// Header is the response's headers.
	Header http.Header
	// Body is the response body as it came.
	Body []byte
}

// ErrorDetail is one per-field finding of an [APIError].
type ErrorDetail struct {
	Field   string `json:"field,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Path    string `json:"path,omitempty"`
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "pontive: %d", e.StatusCode)
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	if e.RequestID != "" {
		b.WriteString(" (request " + e.RequestID + ")")
	}
	return b.String()
}

// The kinds of [APIError], for errors.Is.
var (
	ErrBadRequest         = errors.New("pontive: bad request")          // 400
	ErrUnauthorized       = errors.New("pontive: unauthorized")         // 401
	ErrForbidden          = errors.New("pontive: forbidden")            // 403
	ErrNotFound           = errors.New("pontive: not found")            // 404
	ErrConflict           = errors.New("pontive: conflict")             // 409
	ErrPreconditionFailed = errors.New("pontive: precondition failed")  // 412
	ErrUnprocessable      = errors.New("pontive: unprocessable entity") // 422
	ErrRateLimited        = errors.New("pontive: rate limited")         // 429
	ErrServer             = errors.New("pontive: server error")         // 5xx
)

// The refusals of a project's upgrade to b2b, ProjectsService.Upgrade: each a
// 409 with its own code, matched by errors.Is beside ErrConflict.
var (
	// ErrPreviewStale: the token is missing, expired or not the current
	// preview's, or its figures no longer hold. Call PreviewUpgrade again,
	// show the new figures, and upgrade with its token.
	ErrPreviewStale = errors.New("pontive: preview_stale")
	// ErrOrganizationLimitExceeded: an instance of the project holds more
	// organizations than the workspace's plan allows. Change the plan first,
	// then preview again.
	ErrOrganizationLimitExceeded = errors.New("pontive: organization_limit_exceeded")
	// ErrTenancyModeB2B: the project is already b2b. A project is upgraded
	// once and never back.
	ErrTenancyModeB2B = errors.New("pontive: tenancy_mode_b2b")
)

// The codes of the refusals above, as APIError.Code carries them.
const (
	CodePreviewStale              = "preview_stale"
	CodeOrganizationLimitExceeded = "organization_limit_exceeded"
	CodeTenancyModeB2B            = "tenancy_mode_b2b"
)

// Is matches the sentinel for the error's status, and for a 409 with one of
// the upgrade's codes, that code's sentinel.
func (e *APIError) Is(target error) bool {
	switch target {
	case ErrPreviewStale:
		return e.StatusCode == http.StatusConflict && e.Code == CodePreviewStale
	case ErrOrganizationLimitExceeded:
		return e.StatusCode == http.StatusConflict && e.Code == CodeOrganizationLimitExceeded
	case ErrTenancyModeB2B:
		return e.StatusCode == http.StatusConflict && e.Code == CodeTenancyModeB2B
	case ErrBadRequest:
		return e.StatusCode == http.StatusBadRequest
	case ErrUnauthorized:
		return e.StatusCode == http.StatusUnauthorized
	case ErrForbidden:
		return e.StatusCode == http.StatusForbidden
	case ErrNotFound:
		return e.StatusCode == http.StatusNotFound
	case ErrConflict:
		return e.StatusCode == http.StatusConflict
	case ErrPreconditionFailed:
		return e.StatusCode == http.StatusPreconditionFailed
	case ErrUnprocessable:
		return e.StatusCode == http.StatusUnprocessableEntity
	case ErrRateLimited:
		return e.StatusCode == http.StatusTooManyRequests
	case ErrServer:
		return e.StatusCode >= 500
	}
	return false
}

func newAPIError(res *http.Response, raw []byte) *APIError {
	e := &APIError{StatusCode: res.StatusCode, Header: res.Header, Body: raw, RequestID: res.Header.Get("X-Request-ID")}
	var env struct {
		Error struct {
			Type    string        `json:"type"`
			Code    string        `json:"code"`
			Message string        `json:"message"`
			Param   string        `json:"param"`
			DocURL  string        `json:"doc_url"`
			Details []ErrorDetail `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &env) == nil {
		e.Type, e.Code, e.Message = env.Error.Type, env.Error.Code, env.Error.Message
		e.Param, e.DocURL, e.Details = env.Error.Param, env.Error.DocURL, env.Error.Details
	}
	if e.Message == "" {
		e.Message = http.StatusText(res.StatusCode)
	}
	return e
}

// ConnectionError is a call that got no answer: a network failure or a
// response that could not be read.
type ConnectionError struct{ Err error }

func (e *ConnectionError) Error() string { return "pontive: connection error: " + e.Err.Error() }
func (e *ConnectionError) Unwrap() error { return e.Err }
