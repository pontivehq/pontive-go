package resourceserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// Protect an API: verify tokens issued for it, require a scope per route, and
// serve the protected resource metadata (RFC 9728).
func Example() {
	rs, err := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://api.acme.com",
		Scopes:   resourceserver.ScopeKeys("files:read", "files:write"),
	})
	if err != nil {
		log.Fatal(err)
	}

	read := rs.RequireBearer(resourceserver.BearerOptions{Scopes: []string{"files:read"}})
	mux := http.NewServeMux()
	mux.Handle("GET /files", read(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		if p.IsDelegated {
			// An agent acting for p.Sub: check by token with the authz package.
		}
		fmt.Fprintf(w, "files of %s in %s", p.Sub, p.OrgID)
	})))

	// WellKnown serves /.well-known/oauth-protected-resource and passes the rest on.
	log.Fatal(http.ListenAndServe(":8080", rs.WellKnown(mux)))
}

// Require roles or permissions as well as scopes. A miss is 403
// insufficient_permission.
func ExampleResourceServer_RequireBearer() {
	rs, _ := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://api.acme.com",
	})
	admin := rs.RequireBearer(resourceserver.BearerOptions{
		Scopes:      []string{"files:write"},
		Permissions: []string{"file:delete"},
	})
	http.Handle("DELETE /files/{id}", admin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
}

// Verify a token yourself, and tell why it failed.
func ExampleResourceServer_VerifyToken() {
	rs, _ := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://api.acme.com",
	})
	_, err := rs.VerifyToken(context.Background(), "not-a-token")
	switch {
	case errors.Is(err, resourceserver.ErrExpired):
		fmt.Println("expired: obtain a new token")
	case errors.Is(err, resourceserver.ErrInvalidToken):
		fmt.Println("invalid token")
	case errors.Is(err, resourceserver.ErrKeysUnavailable):
		fmt.Println("try again later")
	}
	// Output: invalid token
}

// Per-tool scopes for an MCP server (pontive-spec 44 §12): the scopes as the
// dashboard shows them, with their tools, and every tools/call held to them
// before the MCP transport sees it.
func ExampleResourceServer_RequireToolScopes() {
	rs, _ := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://mcp.acme.com/mcp",
		Scopes: []resourceserver.Scope{
			{Key: "files:read", Tools: []resourceserver.Tool{{Name: "read_file"}}},
			{Key: "files:write", Tools: []resourceserver.Tool{{Name: "write_file"}}},
		},
	})
	var mcpHandler http.Handler // e.g. mcp.NewStreamableHTTPHandler from the MCP Go SDK
	mux := http.NewServeMux()
	mux.Handle("/mcp", rs.RequireBearer()(rs.RequireToolScopes()(mcpHandler)))
	_ = rs.WellKnown(mux)
}

// Tools that need a person's approval (pontive-spec 51 §10.2): a call to a
// tool whose scope is in the token's approval_scopes is checked with Pontive,
// with the digest of its arguments and a summary for the approver. Until the
// person approves, the agent gets a tool error naming the approval URL.
func ExampleResourceServer_RequireToolScopes_approvals() {
	rs, _ := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://mcp.acme.com/mcp",
		Scopes: []resourceserver.Scope{
			{Key: "files:write", Tools: []resourceserver.Tool{{Name: "write_file", Title: "Write file"}}},
		},
		Approvals: &resourceserver.Approvals{
			Credential: pontive.SecretKey(os.Getenv("PONTIVE_SECRET_KEY")), // holds sys:authz:check
			APIID:      "api_123",
			ToolSummaries: map[string]resourceserver.ToolSummary{
				"write_file": func(_ context.Context, call resourceserver.ToolCall) string {
					var args struct{ Path string }
					_ = json.Unmarshal(call.Arguments, &args)
					return "Write " + args.Path
				},
			},
		},
	})
	var mcpHandler http.Handler
	http.Handle("/mcp", rs.RequireBearer()(rs.RequireToolScopes()(mcpHandler)))
}

// A permission that needs a person's approval (pontive-spec 51 §10.1):
// HasPermission makes the action check, with what the approver is shown, right
// before acting; a refusal tells the caller where to approve.
func ExampleResourceServer_HasPermission() {
	rs, _ := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://api.acme.com",
	})
	handler := func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		details := map[string]any{"invoice": r.PathValue("id"), "amount": 2500, "currency": "AUD"}
		digest, _ := approval.Digest(details)
		ok, err := rs.HasPermission(r.Context(), p, "invoice_pay", approval.Context{
			Summary:       "Pay invoice " + r.PathValue("id") + ", $2,500.00",
			DetailsDigest: digest,
		})
		var ar *approval.RequiredError
		switch {
		case errors.As(err, &ar):
			ar.WriteResponse(w) // 403 {"error": {"code": "approval_required", "approval_url": …}}
			return
		case err != nil:
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
			return
		case !ok:
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		// Pay the invoice.
	}
	http.Handle("POST /invoices/{id}/pay", rs.RequireBearer()(http.HandlerFunc(handler)))
}
