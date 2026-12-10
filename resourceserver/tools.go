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
func (rs *ResourceServer) AuthorizeTool(ctx context.Context, p *Principal, name string, arguments json.RawMessage, opts ...ToolCallOptions) error {
	held, err := rs.toolScopes(ctx, p, name)
	if err != nil || len(held) == 0 {
		return err
	}
	var o ToolCallOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	_, err = rs.gateTool(ctx, p, name, held, arguments, o)
	return err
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
// message or batch, as an MCP client posts it; any other message passes, and
// so does a body that is not JSON (the MCP server refuses it itself). It
// returns the first refusal. Run it on the body before the MCP transport sees
// it, so a scope refusal is an HTTP 403 the client can step up from. With
// ToolApprovalsHandler it tests scopes only.
func (rs *ResourceServer) AuthorizeToolCalls(ctx context.Context, p *Principal, body []byte, opts ...ToolScopesOptions) error {
	_, _, err := rs.authorizeToolCalls(ctx, p, body, opts)
	return err
}

// authorizeToolCalls is AuthorizeToolCalls, also returning the refused
// message's id and whether the body was a batch.
func (rs *ResourceServer) authorizeToolCalls(ctx context.Context, p *Principal, body []byte, opts []ToolScopesOptions) (json.RawMessage, bool, error) {
	type message struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name         any             `json:"name"`
			Arguments    json.RawMessage `json:"arguments"`
			RequestState json.RawMessage `json:"requestState"`
		} `json:"params"`
	}
	layer := ToolApprovalsHTTP
	if len(opts) > 0 && opts[0].Approvals != "" {
		layer = opts[0].Approvals
	}
	var batch []json.RawMessage
	trimmed := bytes.TrimSpace(body)
	isBatch := len(trimmed) > 0 && trimmed[0] == '['
	if isBatch {
		// Not a batch the MCP server could read either: it refuses it itself.
		_ = json.Unmarshal(trimmed, &batch)
	} else {
		batch = []json.RawMessage{trimmed}
	}
	for _, raw := range batch {
		var m message
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		// A call without a name is the MCP server's to refuse, as invalid params.
		name, ok := m.Params.Name.(string)
		if m.Method != "tools/call" || !ok {
			continue
		}
		held, err := rs.toolScopes(ctx, p, name)
		if err != nil {
			return m.ID, isBatch, err
		}
		if len(held) == 0 || layer == ToolApprovalsHandler {
			continue
		}
		args := m.Params.Arguments
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		// A requestState that is not a string is no continuation.
		var state string
		_ = json.Unmarshal(m.Params.RequestState, &state)
		passed, err := rs.gateTool(ctx, p, name, held, args, ToolCallOptions{RequestState: state})
		if err != nil {
			return m.ID, isBatch, err
		}
		if passed {
			p.markPassed(m.ID, name)
		}
	}
	return nil, isBatch, nil
}

// RequireToolScopes is middleware that holds every tools/call in the request
// body to the scopes listing the tool (AuthorizeToolCalls). It reads the body
// (up to ToolCallBodyLimit) and hands next an identical one. Mount it after
// RequireBearer, whose principal it reads.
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
					writeToolError(w, id, ae)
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
