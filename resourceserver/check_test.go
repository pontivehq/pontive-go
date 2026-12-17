package resourceserver

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

func TestCheckToolCall(t *testing.T) {
	t.Setenv(pontive.EnvSecretKey, "")
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	ctx := context.Background()
	p := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"scope": "files:read files:write", "approval_scopes": []string{"files:write"}, "act": map[string]any{"sub": "agt_1"}}))
	args := json.RawMessage(`{"path":"src/app.ts","content":"hi"}`)

	// No gated scope reaches the tool: allowed, nothing asked.
	c, err := rs.CheckToolCall(ctx, p, "list_files", json.RawMessage(`{}`))
	if err != nil || !c.Allowed || c.ApprovalScope != "" || !slices.Equal(c.Scopes, []string{"files:read"}) || c.Err() != nil || h.calls() != 0 {
		t.Fatalf("ungated: %+v %v", c, err)
	}

	// Gated, approved: allowed after one action check, with the digest.
	c, err = rs.CheckToolCall(ctx, p, "write_file", args)
	if err != nil || !c.Allowed || c.ApprovalScope != "files:write" || c.Approval != nil || c.Refusal != nil || h.calls() != 1 {
		t.Fatalf("approved: %+v %v", c, err)
	}
	digest, _ := ArgumentsDigest(args)
	if path(h.last(t), "context", "approval", "details_digest") != digest || path(h.last(t), "action", "name") != "files:write" {
		t.Fatalf("check: %v", h.last(t))
	}

	// Gated, waiting: the approval and its URL, as data.
	h.answers = []map[string]any{approvalAnswer("approval_required")}
	c, err = rs.CheckToolCall(ctx, p, "write_file", args)
	if err != nil || c.Allowed || c.Approval == nil || c.Approval.URL() != approvalURL || c.Approval.Tool != "write_file" ||
		c.ApprovalScope != "files:write" || c.Refusal != nil || !errors.Is(c.Err(), approval.ErrRequired) {
		t.Fatalf("waiting: %+v %v", c, err)
	}
	if !strings.Contains(c.Approval.ToolResultText(), approvalURL) {
		t.Fatal(c.Approval.ToolResultText())
	}

	// Pontive refuses the call outright.
	h.answers = []map[string]any{{"decision": false}}
	c, err = rs.CheckToolCall(ctx, p, "write_file", args)
	if err != nil || c.Allowed || c.Refusal == nil || !errors.Is(c.Err(), ErrInsufficientPermission) || c.Scopes != nil || c.ApprovalScope != "" {
		t.Fatalf("refused: %+v %v", c, err)
	}

	// Scopes: none held, and a tool no scope lists.
	reader := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"scope": "files:read"}))
	c, err = rs.CheckToolCall(ctx, reader, "write_file", args)
	if err != nil || c.Refusal == nil || c.Refusal.Status != 403 || !strings.Contains(c.Refusal.WWWAuthenticate, `scope="files:write"`) {
		t.Fatalf("scope: %+v %v", c, err)
	}
	c, err = rs.CheckToolCall(ctx, reader, "delete_all", nil)
	if err != nil || c.Refusal == nil || !errors.Is(c.Err(), ErrInsufficientScope) || strings.Contains(c.Refusal.WWWAuthenticate, "scope=") {
		t.Fatalf("unlisted: %+v %v", c, err)
	}

	// No credential: approval_unavailable, never let through.
	noKey, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes })
	c, err = noKey.CheckToolCall(ctx, p, "write_file", args)
	if err != nil || c.Allowed || c.Approval == nil || c.Approval.Reason != approval.ReasonUnavailable {
		t.Fatalf("unavailable: %+v %v", c, err)
	}

	// AuthorizeTool answers the same, as an error.
	h.answers = []map[string]any{approvalAnswer("approval_denied")}
	if err := rs.AuthorizeTool(ctx, p, "write_file", args); !errors.Is(err, approval.ErrDenied) {
		t.Fatal(err)
	}

	// What is no answer is an error: the tool map out of reach.
	api := newMgmtAPI(t)
	api.fail = true
	fetched, _ := newRS(t, is, func(c *Config) {
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", ManagementURL: api.srv.URL, Credential: pontive.SecretKey("pontive_sk_x")}
	})
	if c, err := fetched.CheckToolCall(ctx, p, "read_file", nil); err == nil || c != nil {
		t.Fatalf("tool map: %+v %v", c, err)
	}
}

func TestScopesByTool(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = toolScopes })
	m, err := rs.ScopesByTool(context.Background())
	if err != nil || len(m) != 3 || !slices.Equal(m["read_file"], []string{"files:read", "files:write"}) ||
		!slices.Equal(m["list_files"], []string{"files:read"}) || !slices.Equal(m["write_file"], []string{"files:write"}) {
		t.Fatalf("%v %v", m, err)
	}
	m["read_file"][0] = "changed"
	if s, _ := rs.ScopesForTool(context.Background(), "read_file"); s[0] != "files:read" {
		t.Fatal("ScopesByTool shares the server's map")
	}

	api := newMgmtAPI(t)
	fetched, _ := newRS(t, is, func(c *Config) {
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", ManagementURL: api.srv.URL, Credential: pontive.SecretKey("pontive_sk_x")}
	})
	if m, err := fetched.ScopesByTool(context.Background()); err != nil || !slices.Equal(m["read_file"], []string{"files:read"}) || len(m) != 1 {
		t.Fatalf("fetched: %v %v", m, err)
	}
}

func TestVerifyAuthorization(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	ctx := context.Background()
	token := is.AccessToken(resource, testissuer.Claims{"scope": "files:read", "act": map[string]any{"sub": "agt_1", "agent_instance": "pod-1"}})

	for _, header := range []string{"Bearer " + token, "bearer  " + token + " "} {
		p, err := rs.VerifyAuthorization(ctx, header)
		if err != nil || p.Sub != "user_alice" || !p.IsDelegated || p.Actor.AgentInstance != "pod-1" || p.Token != token {
			t.Fatalf("%q: %+v %v", header, p, err)
		}
	}
	for _, header := range []string{"", "Bearer", "Bearer ", "Basic dXNlcjpwYXNz", token, "Bearer a b"} {
		_, err := rs.VerifyAuthorization(ctx, header, BearerOptions{Scopes: []string{"files:write"}})
		var be *BearerError
		if !errors.Is(err, ErrMissingToken) || !errors.As(err, &be) || !strings.HasSuffix(be.WWWAuthenticate, `scope="files:write"`) {
			t.Fatalf("%q: %v", header, err)
		}
	}
	if _, err := rs.VerifyAuthorization(ctx, "Bearer junk"); !errors.Is(err, ErrInvalidToken) {
		t.Fatal(err)
	}
	if _, err := rs.VerifyAuthorization(ctx, "Bearer "+token, BearerOptions{Scopes: []string{"files:write"}}); !errors.Is(err, ErrInsufficientScope) {
		t.Fatal(err)
	}
}
