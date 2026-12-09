package resourceserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

// failingHosts are the authz host's ways of not answering an action check:
// each must fail the gate closed, approval_unavailable.
var failingHosts = []struct {
	name   string
	status int
	body   string
}{
	{"401 credential refused", 401, `{"error":{"code":"invalid_token","message":"the secret key is revoked"}}`},
	{"403 no sys:authz:check", 403, `{"error":{"code":"forbidden","message":"missing sys:authz:check"}}`},
	{"404", 404, `404 page not found`},
	{"429", 429, `{"error":{"code":"rate_limited","message":"slow down"}}`},
	{"500", 500, `{"error":{"code":"internal","message":"boom"}}`},
	{"503", 503, `<html>Service Unavailable</html>`},
	{"200 not JSON", 200, `<html>a captive portal</html>`},
	{"unreachable", 0, ``},
}

// failingHost serves one failure; status 0 is a host that is not there.
func failingHost(t *testing.T, status int, body string) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	if status == 0 {
		srv.Close()
		return srv.URL
	}
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestApprovalGatesFailClosed(t *testing.T) {
	is := testissuer.New(t)
	ctx := context.Background()
	token := is.AccessToken(resource, testissuer.Claims{
		"org_id":               "org_1",
		"scope":                "files:write",
		"approval_scopes":      []string{"files:write"},
		"approval_permissions": []string{"invoice_pay"},
		"act":                  map[string]any{"sub": "agt_1"},
	})
	unavailableBody := func(t *testing.T, rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		var body struct {
			Error map[string]any `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != 403 || body.Error["code"] != "approval_unavailable" {
			t.Fatalf("%s: %d %s", what, rec.Code, rec.Body)
		}
	}

	for _, c := range failingHosts {
		t.Run(c.name, func(t *testing.T) {
			host := failingHost(t, c.status, c.body)
			rs, _ := newRS(t, is, func(cfg *Config) {
				cfg.Scopes = gatedScopes
				cfg.Approvals = &Approvals{Credential: pontive.SecretKey("pontive_sk_us_test"), AuthzURL: host, APIID: "api_1"}
			})
			p := mustVerify(t, rs, token)

			// AuthorizeTool and HasPermission: the typed refusal.
			if err := rs.AuthorizeTool(ctx, p, "write_file", json.RawMessage(`{}`)); !errors.Is(err, approval.ErrUnavailable) {
				t.Fatalf("AuthorizeTool: %v", err)
			}
			if ok, err := rs.HasPermission(ctx, p, "invoice_pay"); ok || !errors.Is(err, approval.ErrUnavailable) {
				t.Fatalf("HasPermission: %v %v", ok, err)
			}

			// RequireToolScopes, one tools/call: the MCP tool error, the server not reached.
			reached := false
			mcp := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })
			r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolCall(3, "write_file", `{"path":"a"}`)))
			r.Header.Set("Authorization", "Bearer "+token)
			rec := serve(rs.RequireBearer()(rs.RequireToolScopes()(mcp)), r)
			var res struct {
				ID     int `json:"id"`
				Result struct {
					Content []struct{ Text string } `json:"content"`
					IsError bool                    `json:"isError"`
				} `json:"result"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &res)
			if rec.Code != 200 || reached || res.ID != 3 || !res.Result.IsError || len(res.Result.Content) != 1 ||
				!strings.Contains(res.Result.Content[0].Text, "approval_unavailable") {
				t.Fatalf("RequireToolScopes: %d %s", rec.Code, rec.Body)
			}

			// In a batch: the 403 approval body.
			r = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("["+toolCall(4, "write_file", `{}`)+"]"))
			r.Header.Set("Authorization", "Bearer "+token)
			unavailableBody(t, serve(rs.RequireBearer()(rs.RequireToolScopes()(mcp)), r), "batch")
			if reached {
				t.Fatal("batch reached the server")
			}

			// RequireTool and BearerOptions.Permissions: the 403 approval body.
			unavailableBody(t, serve(rs.RequireTool("write_file")(okHandler()), bearerRequest(token)), "RequireTool")
			unavailableBody(t, serve(rs.RequireBearer(BearerOptions{Permissions: []string{"invoice_pay"}})(okHandler()), bearerRequest(token)), "Permissions")
		})
	}
}

// A token Pontive answers invalid_token for (400, about the subject token)
// stays a 401; actor_refused is a plain deny.
func TestApprovalGateTokenRefusals(t *testing.T) {
	is := testissuer.New(t)
	token := is.AccessToken(resource, testissuer.Claims{
		"org_id": "org_1", "scope": "files:write",
		"approval_scopes": []string{"files:write"}, "approval_permissions": []string{"invoice_pay"},
	})
	routes := func(rs *ResourceServer) map[string]http.Handler {
		mcp := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("reached") })
		return map[string]http.Handler{
			"RequireToolScopes": rs.RequireBearer()(rs.RequireToolScopes()(mcp)),
			"RequireTool":       rs.RequireTool("write_file")(mcp),
			"Permissions":       rs.RequireBearer(BearerOptions{Permissions: []string{"invoice_pay"}})(mcp),
		}
	}
	request := func(name string) *http.Request {
		if name != "RequireToolScopes" {
			return bearerRequest(token)
		}
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolCall(1, "write_file", `{}`)))
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}

	for _, c := range []struct {
		body       string
		status     int
		wantStatus int
		wantCode   string
	}{
		{`{"error":{"code":"invalid_token","message":"delegation ended"}}`, 400, 401, "invalid_token"},
		{`{"error":{"code":"actor_refused","message":"agent suspended"}}`, 403, 403, "insufficient_permission"},
		{`{"error":{"code":"actor_invalid","message":"not an agent"}}`, 400, 403, "insufficient_permission"},
	} {
		host := failingHost(t, c.status, c.body)
		rs, _ := newRS(t, is, func(cfg *Config) {
			cfg.Scopes = gatedScopes
			cfg.Approvals = &Approvals{Credential: pontive.SecretKey("pontive_sk_us_test"), AuthzURL: host, APIID: "api_1"}
		})
		for name, h := range routes(rs) {
			rec := serve(h, request(name))
			var body map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != c.wantStatus || body["error"] != c.wantCode {
				t.Fatalf("%s, %s: %d %s", c.body, name, rec.Code, rec.Body)
			}
		}
	}
}
