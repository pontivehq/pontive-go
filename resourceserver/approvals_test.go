package resourceserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

// approvalHost plays the authz host's evaluation route for action checks.
type approvalHost struct {
	srv *httptest.Server

	mu      sync.Mutex
	bodies  []map[string]any
	auth    []string
	answers []map[string]any // in order; allowed once they run out
	status  int
}

func newApprovalHost(t *testing.T) *approvalHost {
	h := &approvalHost{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/access/v1/evaluation" {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.bodies = append(h.bodies, body)
		h.auth = append(h.auth, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		if h.status != 0 {
			w.WriteHeader(h.status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "forbidden", "message": "no sys:authz:check"}})
			return
		}
		answer := map[string]any{"decision": true}
		if len(h.answers) > 0 {
			answer, h.answers = h.answers[0], h.answers[1:]
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *approvalHost) last(t *testing.T) map[string]any {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.bodies) == 0 {
		t.Fatal("no check was made")
	}
	return h.bodies[len(h.bodies)-1]
}

func (h *approvalHost) calls() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.bodies)
}

const approvalURL = "https://acme.auth.us.pontive.app/approve?approval_request=apr_1"

func approvalAnswer(reason string) map[string]any {
	return map[string]any{"decision": false, "context": map[string]any{
		"reason": reason,
		"approval_request": map[string]any{
			"id": "apr_1", "status": "pending", "url": approvalURL, "expires_at": "2026-12-09T05:10:00Z", "retry_after": 5,
		},
	}}
}

func withApprovals(h *approvalHost, mutate ...func(*Approvals)) func(*Config) {
	return func(c *Config) {
		a := &Approvals{Credential: pontive.SecretKey("pontive_sk_us_test"), AuthzURL: h.srv.URL, APIID: "api_1"}
		for _, m := range mutate {
			m(a)
		}
		c.Approvals = a
	}
}

func path(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		mm, _ := v.(map[string]any)
		v = mm[k]
	}
	return v
}

func TestApprovalClaims(t *testing.T) {
	is := testissuer.New(t)
	rs, _ := newRS(t, is)
	p := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{
		"permissions":          []string{"doc:read"},
		"approval_permissions": []string{"invoice_pay"},
		"approval_scopes":      []string{"files:write"},
	}))
	if strings.Join(p.ApprovalPermissions, " ") != "invoice_pay" || strings.Join(p.ApprovalScopes, " ") != "files:write" {
		t.Fatalf("%+v", p)
	}
	if p.HasPermission("invoice_pay") || !p.NeedsApproval("invoice_pay") || p.NeedsApproval("doc:read") {
		t.Fatal("HasPermission / NeedsApproval")
	}
	spaced := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"approval_scopes": "files:write files:delete"}))
	if len(spaced.ApprovalScopes) != 2 {
		t.Fatalf("%v", spaced.ApprovalScopes)
	}
}

func TestPermissionsRouteAsksForApproval(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, withApprovals(h))
	token := is.AccessToken(resource, testissuer.Claims{
		"org_id":               "org_1",
		"permissions":          []string{"doc:read"},
		"approval_permissions": []string{"invoice_pay"},
		"act":                  map[string]any{"sub": "agt_1"},
	})
	route := rs.RequireBearer(BearerOptions{Permissions: []string{"doc:read", "invoice_pay"}})(okHandler())

	h.answers = []map[string]any{approvalAnswer("approval_required")}
	rec := serve(route, bearerRequest(token))
	var body struct {
		Error map[string]any `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 403 || body.Error["code"] != "approval_required" || body.Error["approval_request_id"] != "apr_1" ||
		body.Error["approval_url"] != approvalURL || body.Error["retry_after"] != 5.0 || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	b := h.last(t)
	if path(b, "subject", "type") != "token" || path(b, "subject", "id") != token || path(b, "subject", "properties", "audience") != resource || path(b, "action", "name") != "invoice_pay" ||
		path(b, "resource", "type") != "org" || path(b, "resource", "id") != "org_1" || h.auth[0] != "Bearer pontive_sk_us_test" {
		t.Fatalf("check: %v", b)
	}
	// context.approval present, even empty: an action check.
	if _, ok := path(b, "context").(map[string]any)["approval"]; !ok {
		t.Fatalf("not an action check: %v", b)
	}

	// Approved: the retry spends it and the route runs.
	if rec := serve(route, bearerRequest(token)); rec.Code != 200 {
		t.Fatalf("after approval: %d %s", rec.Code, rec.Body)
	}

	// Denied: a refusal of its own kind; a plain deny is insufficient_permission.
	h.answers = []map[string]any{approvalAnswer("approval_denied"), {"decision": false}}
	_, err := rs.VerifyToken(context.Background(), token, BearerOptions{Permissions: []string{"invoice_pay"}})
	var ae *approval.RequiredError
	if !errors.As(err, &ae) || !errors.Is(err, approval.ErrDenied) || ae.Action != "invoice_pay" {
		t.Fatalf("denied: %v", err)
	}
	if _, err := rs.VerifyToken(context.Background(), token, BearerOptions{Permissions: []string{"invoice_pay"}}); !errors.Is(err, ErrInsufficientPermission) {
		t.Fatalf("deny: %v", err)
	}

	// A permission neither held nor gated is refused before any check.
	calls := h.calls()
	if _, err := rs.VerifyToken(context.Background(), token, BearerOptions{Permissions: []string{"invoice_pay", "doc:delete"}}); !errors.Is(err, ErrInsufficientPermission) || h.calls() != calls {
		t.Fatalf("ungated: %v, %d checks", err, h.calls()-calls)
	}

	// At the root the check names the instance.
	root := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"instance": "ins_1", "approval_permissions": []string{"report_export"}}))
	if ok, err := rs.HasPermission(context.Background(), root, "report_export"); !ok || err != nil {
		t.Fatalf("root: %v %v", ok, err)
	}
	if b := h.last(t); path(b, "resource", "type") != "root" || path(b, "resource", "id") != "ins_1" {
		t.Fatalf("root check: %v", b)
	}
}

func TestHasPermissionSendsTheApprovalContext(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, withApprovals(h))
	p := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"org_id": "org_1", "permissions": []string{"doc:read"}, "approval_permissions": []string{"invoice_pay"}}))
	ctx := context.Background()

	if ok, err := rs.HasPermission(ctx, p, "doc:read"); !ok || err != nil || h.calls() != 0 {
		t.Fatal("a held permission needs no check")
	}
	if ok, err := rs.HasPermission(ctx, p, "doc:delete"); ok || err != nil || h.calls() != 0 {
		t.Fatal("a missing permission is false, no check")
	}
	digest, _ := approval.Digest(map[string]any{"invoice": "INV-0042", "amount": 2500.0, "currency": "AUD"})
	h.answers = []map[string]any{approvalAnswer("approval_required")}
	ok, err := rs.HasPermission(ctx, p, "invoice_pay", approval.Context{Summary: "Pay INV-0042", DetailsDigest: digest, RequestID: "apr_0"})
	if ok || !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("%v %v", ok, err)
	}
	b := h.last(t)
	if path(b, "context", "approval", "summary") != "Pay INV-0042" || path(b, "context", "approval", "details_digest") != digest ||
		path(b, "context", "approval_request_id") != "apr_0" {
		t.Fatalf("context: %v", b["context"])
	}
}

var gatedScopes = []Scope{
	{Key: "files:read", Tools: []Tool{{Name: "read_file", Title: "Read file"}, {Name: "list_files"}}},
	{Key: "files:write", Tools: []Tool{{Name: "write_file", Title: "Write file"}, {Name: "read_file"}}},
}

func toolCall(id int, name, args string) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": json.RawMessage(args)}})
	return string(b)
}

func TestToolGate(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	var seen string
	reached := 0
	mcp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = string(b)
		reached++
	})
	handler := rs.RequireBearer()(rs.RequireToolScopes()(mcp))
	token := is.AccessToken(resource, testissuer.Claims{"scope": "files:read files:write", "approval_scopes": []string{"files:write"}, "act": map[string]any{"sub": "agt_1"}})
	call := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		return serve(handler, r)
	}

	// A tool no gated scope reaches: no check.
	if rec := call(toolCall(1, "list_files", `{}`)); rec.Code != 200 || reached != 1 || h.calls() != 0 {
		t.Fatalf("ungated: %d", rec.Code)
	}

	// Gated: one action check, then an MCP tool error naming the URL.
	h.answers = []map[string]any{approvalAnswer("approval_required")}
	rec := call(toolCall(7, "write_file", `{"path":"src/app.ts","content":"hi"}`))
	var res struct {
		ID     int `json:"id"`
		Result struct {
			Content []struct{ Type, Text string } `json:"content"`
			IsError bool                          `json:"isError"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != 200 || reached != 1 || res.ID != 7 || !res.Result.IsError || len(res.Result.Content) != 1 || !strings.Contains(res.Result.Content[0].Text, approvalURL) {
		t.Fatalf("gated: %d %s", rec.Code, rec.Body)
	}
	b := h.last(t)
	if path(b, "subject", "id") != token || path(b, "action", "name") != "files:write" || path(b, "resource", "type") != "sys_api" ||
		path(b, "resource", "id") != "api_1" || path(b, "context", "tool") != "write_file" ||
		path(b, "context", "approval", "summary") != "Call Write file" ||
		path(b, "context", "approval", "details_digest") != "sha256:9ce8541564051a5ff6ff293af87d70b179ba97462110a2d338ebf08aa6610ef1" {
		t.Fatalf("check: %v", b)
	}

	// Approved: the retry reaches the server with its body intact.
	body := toolCall(8, "write_file", `{"path":"src/app.ts","content":"hi"}`)
	if rec := call(body); rec.Code != 200 || reached != 2 || seen != body {
		t.Fatalf("approved: %d", rec.Code)
	}

	// Reached through a sibling scope the rule does not mark: still gated.
	if call(toolCall(9, "read_file", `{"path":"a"}`)); path(h.last(t), "action", "name") != "files:write" || path(h.last(t), "context", "approval", "summary") != "Call Read file" {
		t.Fatalf("sibling: %v", h.last(t))
	}

	// No arguments digest as {}.
	call(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"write_file"}}`)
	if path(h.last(t), "context", "approval", "details_digest") != "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" {
		t.Fatalf("no arguments: %v", h.last(t))
	}

	// In a batch the refusal is a 403 with the approval in the body.
	h.answers = []map[string]any{approvalAnswer("approval_required")}
	rec = call("[" + toolCall(11, "write_file", `{}`) + "]")
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), `"approval_url"`) {
		t.Fatalf("batch: %d %s", rec.Code, rec.Body)
	}

	// The credential refused: approval_unavailable, never let through.
	h.mu.Lock()
	h.status = 403
	h.mu.Unlock()
	reachedBefore := reached
	rec = call(toolCall(12, "write_file", `{}`))
	if rec.Code != 200 || reached != reachedBefore || !strings.Contains(rec.Body.String(), "cannot ask for") {
		t.Fatalf("refused credential: %d %s", rec.Code, rec.Body)
	}
}

func TestToolSummaryAndDetails(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, func(a *Approvals) {
		a.ToolSummaries = map[string]ToolSummary{"write_file": func(_ context.Context, call ToolCall) string {
			var args struct{ Path string }
			_ = json.Unmarshal(call.Arguments, &args)
			return "Write " + args.Path + " (" + call.Title + ")"
		}}
		a.ToolDetails = func(_ context.Context, call ToolCall) (json.RawMessage, error) {
			return json.RawMessage(`{"invoice":"INV-0042","amount":2500.0,"currency":"AUD"}`), nil
		}
	}))
	p := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"scope": "files:write", "approval_scopes": []string{"files:write"}}))
	if err := rs.AuthorizeTool(context.Background(), p, "write_file", json.RawMessage(`{"path":"src/app.ts"}`)); err != nil {
		t.Fatal(err)
	}
	b := h.last(t)
	if path(b, "context", "approval", "summary") != "Write src/app.ts (Write file)" ||
		path(b, "context", "approval", "details_digest") != "sha256:1051a3b271461a58566f44778b7e1ccdb4d859bafa5aae5966b1d27de8f8a414" {
		t.Fatalf("%v", b["context"])
	}

	// RequireTool does not know the arguments: no digest.
	one := rs.RequireTool("write_file")(okHandler())
	if rec := serve(one, bearerRequest(p.Token)); rec.Code != 200 {
		t.Fatalf("RequireTool: %d", rec.Code)
	}
	if _, ok := path(h.last(t), "context", "approval").(map[string]any)["details_digest"]; ok {
		t.Fatalf("RequireTool digest: %v", h.last(t))
	}
	h.answers = []map[string]any{approvalAnswer("approval_required")}
	if rec := serve(one, bearerRequest(p.Token)); rec.Code != 403 || !strings.Contains(rec.Body.String(), "approval_required") {
		t.Fatalf("RequireTool gated: %d %s", rec.Code, rec.Body)
	}
}

func TestApprovalsUnavailable(t *testing.T) {
	t.Setenv(pontive.EnvSecretKey, "")
	is := testissuer.New(t)
	ctx := context.Background()

	// No credential: refused approval_unavailable, logged once.
	rs, logs := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes })
	p := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"org_id": "org_1", "scope": "files:write", "approval_scopes": []string{"files:write"}, "approval_permissions": []string{"invoice_pay"}}))
	for range 2 {
		if err := rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{}`)); !errors.Is(err, approval.ErrUnavailable) {
			t.Fatalf("tool: %v", err)
		}
	}
	if strings.Count(logs.String(), "cannot ask for") != 1 {
		t.Fatalf("logs: %s", logs)
	}
	if ok, err := rs.HasPermission(ctx, p, "invoice_pay"); ok || !errors.Is(err, approval.ErrUnavailable) {
		t.Fatalf("permission: %v %v", ok, err)
	}
	rec := serve(rs.RequireBearer(BearerOptions{Permissions: []string{"invoice_pay"}})(okHandler()), bearerRequest(p.Token))
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), `"approval_unavailable"`) {
		t.Fatalf("route: %d %s", rec.Code, rec.Body)
	}

	// No API id: tool gates are unavailable; permission gates still work.
	h := newApprovalHost(t)
	noAPI, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h, func(a *Approvals) { a.APIID = "" }))
	if err := noAPI.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{}`)); !errors.Is(err, approval.ErrUnavailable) || h.calls() != 0 {
		t.Fatalf("no API id: %v", err)
	}
	if ok, err := noAPI.HasPermission(ctx, p, "invoice_pay"); !ok || err != nil {
		t.Fatalf("permission without an API id: %v %v", ok, err)
	}

	// The secret key from the environment, its region naming the authz host.
	t.Setenv(pontive.EnvSecretKey, "pontive_sk_eu_abc")
	fromEnv, _ := newRS(t, is)
	if fromEnv.approvals.api == nil {
		t.Fatal("PONTIVE_SECRET_KEY was not read")
	}

	// An explicit credential with no way to find the authz host is a configuration error.
	if _, err := New(Config{Issuers: []string{is.URL}, Resource: resource, Approvals: &Approvals{Credential: pontive.SecretKey("custom")}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("config: %v", err)
	}
}

func TestToolGateRefusesArgumentsItCannotDigest(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	p := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"scope": "files:write", "approval_scopes": []string{"files:write"}}))
	err := rs.AuthorizeTool(context.Background(), p, "write_file", json.RawMessage(`{"path":"a","path":"b"}`))
	if !errors.Is(err, ErrInsufficientPermission) || h.calls() != 0 {
		t.Fatalf("%v, %d checks", err, h.calls())
	}
}

func TestToolGateLayers(t *testing.T) {
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	ctx := context.Background()
	token := is.AccessToken(resource, testissuer.Claims{"scope": "files:write", "approval_scopes": []string{"files:write"}})
	handlerLayer := ToolScopesOptions{Approvals: ToolApprovalsHandler}

	// The handler layer tests scopes only: no check, and a missing scope is still refused.
	p := mustVerify(t, rs, token)
	if err := rs.AuthorizeToolCalls(ctx, p, []byte(toolCall(1, "write_file", `{}`)), handlerLayer); err != nil || h.calls() != 0 {
		t.Fatalf("handler layer: %v, %d checks", err, h.calls())
	}
	reader := mustVerify(t, rs, is.AccessToken(resource, testissuer.Claims{"scope": "files:read"}))
	if err := rs.AuthorizeToolCalls(ctx, reader, []byte(toolCall(1, "write_file", `{}`)), handlerLayer); !errors.Is(err, ErrInsufficientScope) {
		t.Fatalf("handler layer scope: %v", err)
	}

	// A retry pins the request it is for.
	h.answers = []map[string]any{approvalAnswer("approval_required")}
	if err := rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{}`), ToolCallOptions{RequestID: "apr_1"}); !errors.Is(err, approval.ErrRequired) {
		t.Fatal(err)
	}
	if path(h.last(t), "context", "approval_request_id") != "apr_1" {
		t.Fatalf("pinned: %v", h.last(t)["context"])
	}

	// A call the HTTP layer let through after a check is not asked about
	// again by its id, once; another id, tool or principal is.
	p = mustVerify(t, rs, token)
	if err := rs.AuthorizeToolCalls(ctx, p, []byte(toolCall(7, "write_file", `{}`))); err != nil || h.calls() != 2 {
		t.Fatalf("http layer: %v, %d checks", err, h.calls())
	}
	if err := rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{}`), ToolCallOptions{CallID: json.RawMessage("7.0")}); err != nil || h.calls() != 2 {
		t.Fatalf("passed: %v, %d checks", err, h.calls())
	}
	if err := rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{}`), ToolCallOptions{CallID: json.RawMessage("7")}); err != nil || h.calls() != 3 {
		t.Fatalf("passed once: %v, %d checks", err, h.calls())
	}
	_ = rs.AuthorizeToolCalls(ctx, p, []byte(toolCall(8, "write_file", `{}`)))
	other := mustVerify(t, rs, token)
	_ = rs.AuthorizeTool(ctx, other, "write_file", json.RawMessage(`{}`), ToolCallOptions{CallID: json.RawMessage("8")})
	_ = rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{}`), ToolCallOptions{CallID: json.RawMessage(`"8"`)})
	if h.calls() != 6 {
		t.Fatalf("another principal or id: %d checks", h.calls())
	}
}
