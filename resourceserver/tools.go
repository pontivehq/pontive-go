package resourceserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/pontivehq/pontive-go/approval"
)

// Per-tool scopes for MCP servers (pontive-spec 44 §12): a token holding any
// scope whose tools list a tool may call it.

// toolMap maps each tool to every scope whose Tools list it, and to its title.
type toolMap struct {
	scopes map[string][]string
	titles map[string]string
}

func toolMapOf(scopes []Scope) toolMap {
	m := toolMap{scopes: map[string][]string{}, titles: map[string]string{}}
	for _, s := range scopes {
		for _, t := range s.Tools {
			if t.Name == "" {
				continue
			}
			if !slices.Contains(m.scopes[t.Name], s.Key) {
				m.scopes[t.Name] = append(m.scopes[t.Name], s.Key)
			}
			if t.Title != "" && m.titles[t.Name] == "" {
				m.titles[t.Name] = t.Title
			}
		}
	}
	return m
}

func (rs *ResourceServer) fetchToolMap(ctx context.Context) (toolMap, error) {
	var api struct {
		Identifier string  `json:"identifier"`
		Scopes     []Scope `json:"scopes"`
	}
	if err := rs.managementGet(ctx, "/v1/apis/"+url.PathEscape(rs.cfg.MetadataFetch.APIID), &api); err != nil {
		return toolMap{}, fmt.Errorf("api fetch failed: %w", err)
	}
	if api.Identifier != rs.resource {
		return toolMap{}, fmt.Errorf("api %s is %s, but this server accepts tokens for %s", rs.cfg.MetadataFetch.APIID, api.Identifier, rs.resource)
	}
	return toolMapOf(api.Scopes), nil
}

// ScopesForTool are the scopes that list an MCP tool: from the configured
// scopes, else from the API in Pontive when MetadataFetch is set. Empty for a
// tool no scope lists.
func (rs *ResourceServer) ScopesForTool(ctx context.Context, name string) ([]string, error) {
	m, err := rs.toolMap(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(m.scopes[name]), nil
}

// ScopesByTool is the tool map ScopesForTool reads: every MCP tool the API's
// scopes list, each with the scopes that list it, in the order the API lists
// them. It is read as ScopesForTool reads it, from the configured scopes,
// else from the API in Pontive when MetadataFetch is set, fetched on first
// use and cached for five minutes; call it at start to have it read before
// the first request.
func (rs *ResourceServer) ScopesByTool(ctx context.Context) (map[string][]string, error) {
	m, err := rs.toolMap(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(m.scopes))
	for tool, scopes := range m.scopes {
		out[tool] = slices.Clone(scopes)
	}
	return out, nil
}

func (rs *ResourceServer) toolMap(ctx context.Context) (toolMap, error) {
	if rs.fetchedTools != nil {
		return rs.fetchedTools.Get(ctx)
	}
	return rs.configuredTools, nil
}

// toolTitle is the tool's title from the scopes that list it, else its name.
func (rs *ResourceServer) toolTitle(ctx context.Context, name string) string {
	if m, err := rs.toolMap(ctx); err == nil && m.titles[name] != "" {
		return m.titles[name]
	}
	return name
}

// ToolCallOptions are what AuthorizeTool knows of a call beyond its name and
// arguments.
type ToolCallOptions struct {
	// RequestID pins the approval request a retry is for
	// (context.approval_request_id): the one an elicitation or a tool error
	// named. A request that does not match the call is ignored.
	RequestID string
	// CallID is the call's JSON-RPC id. A call AuthorizeToolCalls (or
	// RequireToolScopes) already let through after an approval check is not
	// asked about again for the same principal, so a one-call approval is
	// never spent twice.
	CallID json.RawMessage
	// RequestState is the requestState an MCP 2026-07-28 call echoes when it
	// is the next round of a call that answered input required. A
	// continuation ContinueToolCall sealed for the same principal, tool and
	// arguments, unexpired and not used before, lets the call through the
	// approval gate with no check (its scopes are still tested). Anything
	// else is ignored, and the call is checked as a new one.
	RequestState string
}

// ToolApprovals says where RequireToolScopes runs a tool call's approval
// gate (pontive-spec 51 §10.2).
type ToolApprovals string

const (
	// ToolApprovalsHTTP, the default: RequireToolScopes and
	// AuthorizeToolCalls gate the call before the transport, and answer a
	// refused single call with an MCP tool error naming the approval URL.
	ToolApprovalsHTTP ToolApprovals = "http"
	// ToolApprovalsHandler: they test scopes only and leave the gate to the
	// MCP server, where mcpsdk.ToolScopes can send a client that declared
	// URL-mode elicitation the approval page. Use it only with a handler
	// gate, or approval rules go unenforced.
	ToolApprovalsHandler ToolApprovals = "handler"
)

// ToolScopesOptions are the options of RequireToolScopes and
// AuthorizeToolCalls.
type ToolScopesOptions struct {
	// Approvals is where the approval gate runs; default ToolApprovalsHTTP.
	Approvals ToolApprovals
}

// AuthorizeTool refuses a principal that holds none of the scopes listing the
// tool: a *BearerError 403 insufficient_scope naming every scope that lists
// it, any one of which would do. A tool no scope lists follows UnlistedTools.
//
// When a scope the principal holds for the tool is in its approval_scopes
// (pontive-spec 51 §10.2), the call needs a person's approval: AuthorizeTool
// makes one action check by token, with the digest of arguments and the
// tool's summary, and answers an *approval.RequiredError until the person
// approved. arguments are the call's arguments as sent ({} for none); nil
// sends no digest, for a caller that does not know them. opts pin the
// approval request a retry is for, name the call's JSON-RPC id, and carry the
// requestState a later round of an MCP 2026-07-28 call echoes, whose
// continuation lets it through the gate once (ContinueToolCall).
//
// CheckToolCall is the same check, its answer as data.
func (rs *ResourceServer) AuthorizeTool(ctx context.Context, p *Principal, name string, arguments json.RawMessage, opts ...ToolCallOptions) error {
	_, err := rs.authorizeTool(ctx, p, name, arguments, opts)
	return err
}

// authorizeTool is AuthorizeTool, also returning the token's scopes that
// list the tool.
func (rs *ResourceServer) authorizeTool(ctx context.Context, p *Principal, name string, arguments json.RawMessage, opts []ToolCallOptions) ([]string, error) {
	held, err := rs.toolScopes(ctx, p, name)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	var o ToolCallOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	_, err = rs.gateTool(ctx, p, name, held, arguments, o)
	return held, err
}

// ToolCheck is the tool gate's answer for one call, as data (CheckToolCall).
// Exactly one of Allowed, Approval and Refusal is set.
type ToolCheck struct {
	// Allowed is true when the call may run.
	Allowed bool
	// Scopes are the token's scopes that list the tool, any one of which
	// lets it call it; empty for a tool no scope lists that UnlistedTools
	// allows, and when Refusal is set.
	Scopes []string
	// ApprovalScope is the scope the call reaches the tool through that is
	// in the token's approval_scopes (pontive-spec 51 §10.2): the action
	// check was made for it. "" when the call needs no approval, and when
	// Refusal is set.
	ApprovalScope string
	// Approval is set when a person's approval stopped the call: it needs
	// one (approval.ReasonRequired, with the request and its URL while it
	// is pending), its approval was denied or expired, too many are pending
	// or asked for, or it cannot be asked for (approval.ReasonUnavailable:
	// no credential, no API id, or the authz host failing; never let
	// through). ToolResultText is its tool error's words, Response its HTTP
	// answer.
	Approval *approval.RequiredError
	// Refusal is set when the call is refused otherwise: 403
	// insufficient_scope for a token that holds none of the scopes listing
	// the tool, naming them, or for a tool no scope lists, naming none; 403
	// insufficient_permission when Pontive refused the call or its arguments
	// cannot be digested; 401 invalid_token when Pontive refused the token.
	Refusal *BearerError
}

// Err is the check as AuthorizeTool returns it: nil when the call is
// allowed, else Approval or Refusal.
func (c *ToolCheck) Err() error {
	switch {
	case c.Approval != nil:
		return c.Approval
	case c.Refusal != nil:
		return c.Refusal
	}
	return nil
}

// CheckToolCall is AuthorizeTool's check of one MCP tool call, its answer as
// data, for a caller with no HTTP request to answer, such as an Envoy
// external authorization server: the token's scopes listing the tool are
// tested, and when the call reaches the tool through a scope in the token's
// approval_scopes, one action check by token is made with Pontive, with
// ArgumentsDigest of arguments and the tool's summary, which spends a ready
// approval. arguments are the call's arguments as sent ({} for none); nil
// sends no digest. opts are AuthorizeTool's.
//
// Its error is only a failure that is no answer: ctx ended, the tool map
// could not be read, or Approvals.ToolDetails failed.
func (rs *ResourceServer) CheckToolCall(ctx context.Context, p *Principal, name string, arguments json.RawMessage, opts ...ToolCallOptions) (*ToolCheck, error) {
	held, err := rs.authorizeTool(ctx, p, name, arguments, opts)
	var (
		ae *approval.RequiredError
		be *BearerError
	)
	switch {
	case err == nil:
		return &ToolCheck{Allowed: true, Scopes: held, ApprovalScope: gatedScope(p, held)}, nil
	case errors.As(err, &ae):
		return &ToolCheck{Approval: ae, Scopes: held, ApprovalScope: gatedScope(p, held)}, nil
	case errors.As(err, &be):
		return &ToolCheck{Refusal: be}, nil
	}
	return nil, err
}

// toolScopes are the token's scopes that list the tool, or the refusal of a
// token that holds none. None and no error: an unlisted tool UnlistedTools
// allows.
func (rs *ResourceServer) toolScopes(ctx context.Context, p *Principal, name string) ([]string, error) {
	scopes, err := rs.ScopesForTool(ctx, name)
	if err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		if _, seen := rs.warnedTools.LoadOrStore(name, true); !seen {
			msg := "an MCP tool is listed by no scope of this API"
			if rs.unlistedTools == UnlistedToolsDeny {
				msg += "; calls to it are refused until a tool import lists it"
			}
			rs.logger.Warn(warnPrefix+msg, "resource", rs.resource, "tool", name)
		}
		if rs.unlistedTools == UnlistedToolsAllow {
			return nil, nil
		}
		// No scope could allow it, so the challenge names none and asks for no step-up.
		challenge := "Bearer"
		if rs.location != nil {
			challenge += " resource_metadata=" + quote(rs.location.url)
		}
		return nil, &BearerError{
			Status:          http.StatusForbidden,
			Code:            CodeInsufficientScope,
			WWWAuthenticate: challenge,
			Description:     fmt.Sprintf("no scope of this API lists the tool %q", name),
		}
	}
	var held []string
	for _, s := range scopes {
		if p.HasScope(s) {
			held = append(held, s)
		}
	}
	if len(held) > 0 {
		return held, nil
	}
	return nil, rs.insufficientScope(scopes, fmt.Sprintf("the token holds none of the scopes that list the tool %q: %s", name, strings.Join(scopes, ", ")))
}

// AuthorizeToolCalls runs AuthorizeTool for every tools/call in a JSON-RPC
// message or batch, as an MCP client posts it and ReadMCPMessages reads it;
// any other message passes, and so does a body that is no JSON-RPC message
// (ErrNotJSONRPC: the MCP server refuses it itself). A body JSON readers read
// differently is refused, ErrAmbiguousJSONRPC. It returns the first refusal.
// Run it on the body before the MCP transport sees it, so a scope refusal is
// an HTTP 403 the client can step up from. With ToolApprovalsHandler it
// tests scopes only.
func (rs *ResourceServer) AuthorizeToolCalls(ctx context.Context, p *Principal, body []byte, opts ...ToolScopesOptions) error {
	_, _, err := rs.authorizeToolCalls(ctx, p, body, opts)
	return err
}

// authorizeToolCalls is AuthorizeToolCalls, also returning the refused
// message's id and whether the body was a batch.
func (rs *ResourceServer) authorizeToolCalls(ctx context.Context, p *Principal, body []byte, opts []ToolScopesOptions) (json.RawMessage, bool, error) {
	layer := ToolApprovalsHTTP
	if len(opts) > 0 && opts[0].Approvals != "" {
		layer = opts[0].Approvals
	}
	msgs, err := ReadMCPMessages(body)
	if errors.Is(err, ErrNotJSONRPC) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	for _, m := range msgs.ToolCalls() {
		call := m.ToolCall
		held, err := rs.toolScopes(ctx, p, call.Name)
		if err != nil {
			return m.ID, msgs.Batch, err
		}
		if len(held) == 0 || layer == ToolApprovalsHandler {
			continue
		}
		passed, err := rs.gateTool(ctx, p, call.Name, held, call.Arguments, ToolCallOptions{RequestState: call.RequestState})
		if err != nil {
			return m.ID, msgs.Batch, err
		}
		if passed {
			p.markPassed(m.ID, call.Name)
		}
	}
	return nil, msgs.Batch, nil
}

// RequireToolScopes is middleware that holds every tools/call in the request
// body to the scopes listing the tool (AuthorizeToolCalls). It reads the body
// (up to ToolCallBodyLimit) and hands next an identical one. Mount it after
// RequireBearer, whose principal it reads. A body JSON readers read
// differently, which no MCP client sends, is refused 400
// (ErrAmbiguousJSONRPC), so the MCP server never runs a call it did not
// check.
//
// A call to a tool that needs a person's approval (approval_scopes) is
// answered here, without reaching next, with an MCP tool error result whose
// text names the approval URL (pontive-spec 51 §7.2); the agent calls the
// tool again once the person approved, and that call goes through. In a
// batch it is a 403 with the approval in the body instead. A call let
// through here is not asked about again by mcpsdk.ToolScopes. A later round
// of an MCP 2026-07-28 call let through, whose params.requestState is the
// continuation ContinueToolCall sealed (mcpsdk.ToolScopes does), goes through
// without another check, once.
//
// With ToolApprovalsHandler it tests scopes only and leaves the gate to
// mcpsdk.ToolScopes in the MCP server, which can send a client that declared
// URL-mode elicitation the approval page; use it only with that gate.
//
//	mux.Handle("POST /mcp", rs.RequireBearer()(rs.RequireToolScopes()(mcpHandler)))
func (rs *ResourceServer) RequireToolScopes(opts ...ToolScopesOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := PrincipalFrom(r.Context())
			if p == nil {
				rs.logger.Error(warnPrefix + "RequireToolScopes needs RequireBearer before it")
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			if r.Body == nil || r.Method != http.MethodPost {
				next.ServeHTTP(w, r)
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rs.bodyLimit))
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
					return
				}
				http.Error(w, "could not read the request body", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if id, batch, err := rs.authorizeToolCalls(r.Context(), p, body, opts); err != nil {
				var ae *approval.RequiredError
				if errors.As(err, &ae) && !batch && len(id) > 0 && string(id) != "null" {
					ToolErrorResponse(id, ae.ToolResultText()).Write(w)
					return
				}
				rs.writeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireTool is middleware for a route that serves one tool: it verifies the
// bearer token (with opts), then AuthorizeTool. The route's arguments are not
// known here, so a gated call's approval binds without a digest.
func (rs *ResourceServer) RequireTool(name string, opts ...BearerOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, err := rs.Verify(r, opts...)
			if err == nil {
				err = rs.AuthorizeTool(r.Context(), p, name, nil)
			}
			if err != nil {
				rs.writeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
		})
	}
}
