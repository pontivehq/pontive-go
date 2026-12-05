package resourceserver

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/pontivehq/pontive-go/internal/jwtverify"
)

// The refusals a resource server answers with, for errors.Is. Every
// [*BearerError] is exactly one of them.
var (
	// ErrMissingToken: no bearer token was sent. 401, no error code (RFC 6750 §3.1).
	ErrMissingToken = errors.New("pontive: a bearer token is required")
	// ErrInvalidToken: a token was sent and failed. 401 invalid_token. The
	// cause beneath it says why (ErrExpired, ErrAudience, …).
	ErrInvalidToken = errors.New("pontive: invalid_token")
	// ErrInsufficientScope: a valid token without a scope the route needs.
	// 403 insufficient_scope, naming the scopes; the client may step up.
	ErrInsufficientScope = errors.New("pontive: insufficient_scope")
	// ErrInsufficientPermission: a valid token without a role or permission the
	// route needs. 403 insufficient_permission; no step-up grants a role.
	ErrInsufficientPermission = errors.New("pontive: insufficient_permission")
)

// Why a token was invalid: the cause beneath ErrInvalidToken.
var (
	ErrMalformed     = jwtverify.ErrMalformed
	ErrAlgorithm     = jwtverify.ErrAlgorithm
	ErrTokenType     = jwtverify.ErrTokenType
	ErrIssuer        = jwtverify.ErrIssuer
	ErrAudience      = jwtverify.ErrAudience
	ErrExpired       = jwtverify.ErrExpired
	ErrNotYetValid   = jwtverify.ErrNotYetValid
	ErrSignature     = jwtverify.ErrSignature
	ErrNoMatchingKey = jwtverify.ErrNoMatchingKey
	ErrMissingClaim  = jwtverify.ErrMissingClaim
	// ErrSubject: the sub is not a user (user_), service account (sa_) or agent (agt_).
	ErrSubject = errors.New("the token's subject is not a user, service account or agent")
	// ErrActor: the act claim names neither an agent nor a service account.
	ErrActor = errors.New("the token's actor is not an agent or a service account")
)

// ErrKeysUnavailable means the issuer's keys could not be fetched. It is not a
// bearer error: the token may be fine. The middleware answers it 503.
var ErrKeysUnavailable = jwtverify.ErrKeysUnavailable

// The error codes a BearerError carries.
const (
	CodeInvalidToken           = "invalid_token"
	CodeInsufficientScope      = "insufficient_scope"
	CodeInsufficientPermission = "insufficient_permission"
)

// BearerError is why a request was refused: a 401 (no token, or one that
// failed) or a 403 (a valid token without a scope, role or permission the
// route needs). WriteResponse sends it.
type BearerError struct {
	// Status is 401 or 403.
	Status int
	// Code is "" when no token was sent (RFC 6750 §3.1), else one of the Code* constants.
	Code string
	// WWWAuthenticate is the challenge, for the WWW-Authenticate header.
	WWWAuthenticate string
	// Description says what was wrong, for logs and error_description.
	Description string

	cause error
}

func (e *BearerError) Error() string { return e.Description }

// Unwrap returns the cause of an invalid token (ErrExpired, ErrAudience, …).
func (e *BearerError) Unwrap() error { return e.cause }

// Is matches the sentinel of the refusal's kind.
func (e *BearerError) Is(target error) bool {
	switch target {
	case ErrMissingToken:
		return e.Status == http.StatusUnauthorized && e.Code == ""
	case ErrInvalidToken:
		return e.Code == CodeInvalidToken
	case ErrInsufficientScope:
		return e.Code == CodeInsufficientScope
	case ErrInsufficientPermission:
		return e.Code == CodeInsufficientPermission
	}
	return false
}

// WriteResponse answers the request with the refusal: the status, the
// WWW-Authenticate challenge and a JSON body {"error", "error_description"}.
func (e *BearerError) WriteResponse(w http.ResponseWriter) {
	code := e.Code
	if code == "" {
		code = "unauthorized"
	}
	h := w.Header()
	if e.WWWAuthenticate != "" {
		h.Set("WWW-Authenticate", e.WWWAuthenticate)
	}
	writeJSON(w, e.Status, map[string]string{"error": code, "error_description": e.Description})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
