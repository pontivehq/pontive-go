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
)

// Per-tool scopes for MCP servers (pontive-spec 44 §12): a token holding any
// scope whose tools list a tool may call it.

// toolMapOf maps each tool to every scope whose Tools list it.
func toolMapOf(scopes []Scope) map[string][]string {
	m := map[string][]string{}
	for _, s := range scopes {
		for _, t := range s.Tools {
			if t.Name == "" {
				continue
			}
			if !slices.Contains(m[t.Name], s.Key) {
				m[t.Name] = append(m[t.Name], s.Key)
			}
		}
	}
	return m
}

func (rs *ResourceServer) fetchToolMap(ctx context.Context) (map[string][]string, error) {
	var api struct {
		Identifier string  `json:"identifier"`
		Scopes     []Scope `json:"scopes"`
	}
	if err := rs.managementGet(ctx, "/v1/apis/"+url.PathEscape(rs.cfg.MetadataFetch.APIID), &api); err != nil {
		return nil, fmt.Errorf("api fetch failed: %w", err)
	}
	if api.Identifier != rs.resource {
		return nil, fmt.Errorf("api %s is %s, but this server accepts tokens for %s", rs.cfg.MetadataFetch.APIID, api.Identifier, rs.resource)
	}
	return toolMapOf(api.Scopes), nil
}

// ScopesForTool are the scopes that list an MCP tool: from the configured
// scopes, else from the API in Pontive when MetadataFetch is set. Empty for a
// tool no scope lists.
func (rs *ResourceServer) ScopesForTool(ctx context.Context, name string) ([]string, error) {
	m := rs.configuredTools
	if rs.fetchedTools != nil {
		var err error
		if m, err = rs.fetchedTools.Get(ctx); err != nil {
			return nil, err
		}
	}
	return slices.Clone(m[name]), nil
}

// AuthorizeTool refuses a principal that holds none of the scopes listing the
// tool: a *BearerError 403 insufficient_scope naming every scope that lists
// it, any one of which would do. A tool no scope lists follows UnlistedTools.
func (rs *ResourceServer) AuthorizeTool(ctx context.Context, p *Principal, name string) error {
	scopes, err := rs.ScopesForTool(ctx, name)
	if err != nil {
		return err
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
			return nil
		}
		// No scope could allow it, so the challenge names none and asks for no step-up.
		challenge := "Bearer"
		if rs.location != nil {
			challenge += " resource_metadata=" + quote(rs.location.url)
		}
		return &BearerError{
			Status:          http.StatusForbidden,
			Code:            CodeInsufficientScope,
			WWWAuthenticate: challenge,
			Description:     fmt.Sprintf("no scope of this API lists the tool %q", name),
		}
	}
	for _, s := range scopes {
		if p.HasScope(s) {
			return nil
		}
	}
	return rs.insufficientScope(scopes, fmt.Sprintf("the token holds none of the scopes that list the tool %q: %s", name, strings.Join(scopes, ", ")))
}

// AuthorizeToolCalls runs AuthorizeTool for every tools/call in a JSON-RPC
// message or batch, as an MCP client posts it; any other message passes, and
// so does a body that is not JSON (the MCP server refuses it itself). It
// returns the first refusal. Run it on the body before the MCP transport sees
// it, so the refusal is an HTTP 403 the client can step up from.
func (rs *ResourceServer) AuthorizeToolCalls(ctx context.Context, p *Principal, body []byte) error {
	type message struct {
		Method string `json:"method"`
		Params struct {
			Name any `json:"name"`
		} `json:"params"`
	}
	var batch []json.RawMessage
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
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
		if err := rs.AuthorizeTool(ctx, p, name); err != nil {
			return err
		}
	}
	return nil
}

// RequireToolScopes is middleware that holds every tools/call in the request
// body to the scopes listing the tool (AuthorizeToolCalls). It reads the body
// (up to ToolCallBodyLimit) and hands next an identical one. Mount it after
// RequireBearer, whose principal it reads:
//
//	mux.Handle("POST /mcp", rs.RequireBearer()(rs.RequireToolScopes()(mcpHandler)))
func (rs *ResourceServer) RequireToolScopes() func(http.Handler) http.Handler {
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
			if err := rs.AuthorizeToolCalls(r.Context(), p, body); err != nil {
				rs.writeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireTool is middleware for a route that serves one tool: it verifies the
// bearer token (with opts), then AuthorizeTool.
func (rs *ResourceServer) RequireTool(name string, opts ...BearerOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, err := rs.Verify(r, opts...)
			if err == nil {
				err = rs.AuthorizeTool(r.Context(), p, name)
			}
			if err != nil {
				rs.writeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
		})
	}
}
