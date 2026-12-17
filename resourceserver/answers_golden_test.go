package resourceserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/golden"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

// TestAnswersGolden holds every answer the middleware writes to
// testdata/answers.golden, byte for byte: status, headers and body.
func TestAnswersGolden(t *testing.T) {
	t.Setenv(pontive.EnvSecretKey, "")
	is := testissuer.New(t)
	h := newApprovalHost(t)
	rs, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes }, withApprovals(h))
	var g golden.Recorder
	add := func(name string, handler http.Handler, r *http.Request) {
		t.Helper()
		g.AddRecorded(name, serve(handler, r))
	}
	post := func(token, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		return r
	}
	answer := func(answers ...map[string]any) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.answers = answers
	}
	never := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("reached") })

	// RequireBearer: tokens missing and failing.
	add("RequireBearer, no token", rs.RequireBearer()(never), bearerRequest(""))
	add("RequireBearer, no token, scopes named", rs.RequireBearer(BearerOptions{Scopes: []string{"files:read", "files:write"}})(never), bearerRequest(""))
	add("RequireBearer, not a JWT", rs.RequireBearer()(never), bearerRequest("junk"))
	add("RequireBearer, expired", rs.RequireBearer()(never), bearerRequest(is.AccessToken(resource, testissuer.Claims{"exp": time.Now().Add(-time.Hour).Unix()})))
	add("RequireBearer, another audience", rs.RequireBearer()(never), bearerRequest(is.AccessToken("https://other.acme.com", nil)))
	add("RequireBearer, a Basic header", rs.RequireBearer()(never), func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		return r
	}())
	plain, _ := newRS(t, is, func(c *Config) { c.Resource = "urn:acme:api" })
	add("RequireBearer, no token, an identifier that is not a URL", plain.RequireBearer()(never), bearerRequest(""))

	// RequireBearer: what the token lacks.
	reader := is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})
	add("RequireBearer, a scope missing", rs.RequireBearer(BearerOptions{Scopes: []string{"files:read", "files:write"}})(never), bearerRequest(reader))
	add("RequireBearer, a role missing", rs.RequireBearer(BearerOptions{Roles: []string{"admin"}})(never), bearerRequest(reader))
	add("RequireBearer, a permission missing", rs.RequireBearer(BearerOptions{Permissions: []string{"doc:write"}})(never), bearerRequest(reader))

	// RequireBearer: a permission held with a person's approval.
	gated := is.AccessToken(resource, testissuer.Claims{
		"org_id": "org_1", "scope": "files:read files:write",
		"approval_scopes": []string{"files:write"}, "approval_permissions": []string{"invoice_pay"},
		"act": map[string]any{"sub": "agt_1"},
	})
	pay := rs.RequireBearer(BearerOptions{Permissions: []string{"invoice_pay"}})(never)
	for _, reason := range []string{"approval_required", "approval_denied", "approval_expired", "approval_queue_full", "approval_rate_limited", "approval_limit_reached"} {
		answer(approvalAnswer(reason))
		add("RequireBearer, a gated permission, "+reason, pay, bearerRequest(gated))
	}
	answer(map[string]any{"decision": false})
	add("RequireBearer, a gated permission Pontive refuses", pay, bearerRequest(gated))
	answer(map[string]any{"decision": false, "context": map[string]any{"reason": "approval_queue_full", "retry_after": 30}})
	add("RequireBearer, a gated permission, a full queue with no request", pay, bearerRequest(gated))
	noKey, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes })
	add("RequireBearer, a gated permission, no credential", noKey.RequireBearer(BearerOptions{Permissions: []string{"invoice_pay"}})(never), bearerRequest(gated))
	refusedToken, _ := newRS(t, is, func(c *Config) {
		c.Scopes = gatedScopes
		c.Approvals = &Approvals{Credential: pontive.SecretKey("pontive_sk_us_test"), AuthzURL: failingHost(t, 400, `{"error":{"code":"invalid_token","message":"delegation ended"}}`), APIID: "api_1"}
	})
	add("RequireBearer, a gated permission, Pontive refuses the token", refusedToken.RequireBearer(BearerOptions{Permissions: []string{"invoice_pay"}})(never), bearerRequest(gated))

	// RequireBearer: the keys out of reach.
	down := testissuer.New(t)
	down.FailJWKS.Store(true)
	downRS, _ := newRS(t, down)
	add("RequireBearer, the keys out of reach", downRS.RequireBearer()(never), bearerRequest(down.AccessToken(resource, nil)))

	// RequireToolScopes.
	tools := rs.RequireBearer()(rs.RequireToolScopes()(never))
	add("RequireToolScopes, a tool no scope lists", tools, post(reader, toolCall(1, "delete_all", `{}`)))
	add("RequireToolScopes, a scope missing", tools, post(reader, toolCall(2, "write_file", `{}`)))
	add("RequireToolScopes, a scope missing in a batch", tools, post(reader, "["+toolCall(3, "write_file", `{}`)+"]"))
	for _, reason := range []string{"approval_required", "approval_denied", "approval_expired", "approval_queue_full", "approval_rate_limited", "approval_limit_reached"} {
		answer(approvalAnswer(reason))
		add("RequireToolScopes, a gated tool, "+reason, tools, post(gated, toolCall(7, "write_file", `{"path":"src/app.ts"}`)))
	}
	answer(approvalAnswer("approval_required"))
	add("RequireToolScopes, a gated tool, a string id", tools, post(gated, `{"jsonrpc":"2.0","id":"call-7","method":"tools/call","params":{"name":"write_file"}}`))
	answer(approvalAnswer("approval_required"))
	add("RequireToolScopes, a gated tool, a notification", tools, post(gated, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"write_file"}}`))
	answer(approvalAnswer("approval_required"))
	add("RequireToolScopes, a gated tool in a batch", tools, post(gated, "["+toolCall(8, "write_file", `{}`)+"]"))
	answer(map[string]any{"decision": false})
	add("RequireToolScopes, a gated tool Pontive refuses", tools, post(gated, toolCall(9, "write_file", `{}`)))
	add("RequireToolScopes, a gated tool whose arguments cannot be digested", tools, post(gated, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"write_file","arguments":{"a":1,"a":2}}}`))
	add("RequireToolScopes, a gated tool, no credential", noKey.RequireBearer()(noKey.RequireToolScopes()(never)), post(gated, toolCall(11, "write_file", `{}`)))
	add("RequireToolScopes, a gated tool, Pontive refuses the token", refusedToken.RequireBearer()(refusedToken.RequireToolScopes()(never)), post(gated, toolCall(12, "write_file", `{}`)))
	small, _ := newRS(t, is, func(c *Config) { c.Scopes = gatedScopes; c.ToolCallBodyLimit = 10 })
	add("RequireToolScopes, a body too large", small.RequireBearer()(small.RequireToolScopes()(never)), post(reader, toolCall(13, "read_file", `{}`)))
	add("RequireToolScopes, without RequireBearer", rs.RequireToolScopes()(never), post("", toolCall(14, "read_file", `{}`)))

	// RequireTool.
	add("RequireTool, no token", rs.RequireTool("write_file")(never), bearerRequest(""))
	add("RequireTool, a scope missing", rs.RequireTool("write_file")(never), bearerRequest(reader))
	answer(approvalAnswer("approval_required"))
	add("RequireTool, a gated tool", rs.RequireTool("write_file")(never), bearerRequest(gated))

	// The metadata, out of reach.
	api := newMgmtAPI(t)
	api.fail = true
	fetched, _ := newRS(t, is, func(c *Config) {
		c.MetadataFetch = &MetadataFetch{APIID: "api_1", ManagementURL: api.srv.URL, Credential: pontive.SecretKey("pontive_sk_x")}
	})
	add("MetadataHandler, the metadata out of reach", fetched.MetadataHandler(), httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil))

	g.Check(t, "answers.golden")
}
