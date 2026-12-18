package resourceserver

import (
	"errors"
	"net/http"
	"strings"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/jwtverify"
	"github.com/pontivehq/pontive-go/internal/respond"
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

// pontiveRefusedDescription is the error_description of a token this
// server verified and Pontive refused, when asked about a call made with it.
const pontiveRefusedDescription = "Pontive did not accept the token"

// invalidTokenCauses are the causes an invalid token's error_description
// names, each in its own words.
var invalidTokenCauses = []error{
	ErrMalformed, ErrAlgorithm, ErrTokenType, ErrIssuer, ErrAudience, ErrExpired, ErrNotYetValid,
	ErrSignature, ErrNoMatchingKey, ErrMissingClaim, ErrSubject, ErrActor,
}

// invalidTokenDescription is what an invalid token's error_description
// says: the words of the cause it matches, never the error's own text,
// which may wrap a decoder's or Pontive's error the caller cannot act on.
func invalidTokenDescription(cause error) string {
	for _, c := range invalidTokenCauses {
		if errors.Is(cause, c) {
			return c.Error()
		}
	}
	return "the token is not valid"
}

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
// route needs). Response is the answer, as data; WriteResponse sends it.
type BearerError struct {
	// Status is 401 or 403.
	Status int
	// Code is "" when no token was sent (RFC 6750 §3.1), else one of the Code* constants.
	Code string
	// WWWAuthenticate is the challenge, for the WWW-Authenticate header.
	WWWAuthenticate string
	// Description says what was wrong, in the stable words error_description
	// carries: never an underlying error's text, which Error and Unwrap
	// give, for logs.
	Description string

	cause error
}

// Error is Description and, for logs, the cause's own text.
func (e *BearerError) Error() string {
	if e.cause == nil {
		return e.Description
	}
	if c := e.cause.Error(); strings.HasPrefix(c, e.Description) {
		return c
	}
	return e.Description + ": " + e.cause.Error()
}

// Unwrap returns the cause: why a token was invalid (ErrExpired,
// ErrAudience, …, or Pontive's refusal), or why a tool call's arguments
// could not be digested.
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

// Response is the refusal's answer, as data: the status, the
// WWW-Authenticate challenge and a JSON body {"error", "error_description"},
// the error "unauthorized" when no token was sent.
func (e *BearerError) Response() *pontive.Response {
	code := e.Code
	if code == "" {
		code = "unauthorized"
	}
	r := respond.JSON(e.Status, map[string]string{"error": code, "error_description": e.Description})
	if e.WWWAuthenticate != "" {
		r.Header.Set("WWW-Authenticate", e.WWWAuthenticate)
	}
	return r
}

// WriteResponse answers the request with the refusal's Response.
func (e *BearerError) WriteResponse(w http.ResponseWriter) {
	e.Response().Write(w)
}

// ErrorResponse is the answer RequireBearer, RequireTool and
// RequireToolScopes write for an error Verify, VerifyToken,
// VerifyAuthorization, AuthorizeTool or AuthorizeToolCalls returned, as
// data, for a caller that has no http.ResponseWriter to write it to:
//   - a *BearerError's own: 401 with the challenge, or 403
//     insufficient_scope or insufficient_permission;
//   - an *approval.RequiredError's 403, with the approval URL and
//     Retry-After (pontive-spec 51 §7.2);
//   - an *MCPHeaderMismatchError's 400, a JSON-RPC error -32020;
//   - a body ReadMCPMessages refused, 400 with a JSON-RPC error: -32700 for
//     ErrNotJSONRPC, -32600 for ErrAmbiguousJSONRPC;
//   - anything else, such as ErrKeysUnavailable or a tool map out of reach,
//     503 temporarily_unavailable.
//
// A call to one MCP tool refused by its approval is answered as a tool error
// instead (ToolErrorResponse), as RequireToolScopes answers it.
func ErrorResponse(err error) *pontive.Response {
	var (
		be       *BearerError
		ae       *approval.RequiredError
		mismatch *MCPHeaderMismatchError
	)
	switch {
	case errors.As(err, &be):
		return be.Response()
	case errors.As(err, &ae):
		return ae.Response()
	case errors.As(err, &mismatch):
		return mismatch.Response()
	case errors.Is(err, ErrNotJSONRPC):
		return jsonrpcError(http.StatusBadRequest, nil, codeParseError, "Parse error: the body is not a JSON-RPC message or batch")
	case errors.Is(err, ErrAmbiguousJSONRPC):
		return jsonrpcError(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: the body can be read more than one way")
	}
	return unavailableResponse()
}

// unavailableResponse is the 503 of a token that could not be checked.
func unavailableResponse() *pontive.Response {
	return respond.JSON(http.StatusServiceUnavailable, map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "the token could not be checked just now",
	})
}
