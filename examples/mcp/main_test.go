package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/resourceserver"
	"github.com/pontivehq/pontive-go/resourceserver/mcpsdk"
)

const resource = "http://localhost:8080/mcp"

func newResourceServer(t *testing.T, is *testissuer.Issuer) *resourceserver.ResourceServer {
	t.Helper()
	rs, err := resourceserver.New(resourceserver.Config{Issuers: []string{is.URL}, Resource: resource, Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// post sends one JSON-RPC message to /mcp, as an MCP client does.
func post(t *testing.T, h http.Handler, token, session, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if session != "" {
		r.Header.Set("Mcp-Session-Id", session)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

const (
	initialize  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0.0"}}}`
	initialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	readFile    = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt"}}}`
	writeFile   = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"notes.txt"}}}`
)

// TestMCPServer runs the README's MCP wiring: RequireBearer, then
// RequireToolScopes, then mcpsdk.Bearer and the transport, with ToolScopes
// in the server.
func TestMCPServer(t *testing.T) {
	is := testissuer.New(t)
	rs := newResourceServer(t, is)
	h := rs.WellKnown(routes(rs, newServer(rs)))
	reader := is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})

	// A session, as a client opens one.
	rec := post(t, h, reader, "", initialize)
	session := rec.Header().Get("Mcp-Session-Id")
	if rec.Code != http.StatusOK || session == "" {
		t.Fatalf("initialize: %d %q %s", rec.Code, session, rec.Body.String())
	}
	if rec := post(t, h, reader, session, initialized); rec.Code != http.StatusAccepted {
		t.Fatalf("initialized: %d %s", rec.Code, rec.Body.String())
	}

	// A token holding a scope that lists the tool reaches it, with its principal.
	rec = post(t, h, reader, session, readFile)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "notes.txt, read for user_alice") {
		t.Fatalf("read_file: %d %s", rec.Code, rec.Body.String())
	}

	// One that holds none is refused before the transport, and told which scope to ask for.
	rec = post(t, h, reader, session, writeFile)
	if challenge := rec.Header().Get("WWW-Authenticate"); rec.Code != http.StatusForbidden ||
		!strings.Contains(challenge, `error="insufficient_scope"`) || !strings.Contains(challenge, "files:write") {
		t.Fatalf("write_file without files:write: %d %q", rec.Code, challenge)
	}

	// No token, or a bad one: 401 with the challenge that sends the client to Pontive.
	for name, token := range map[string]string{"no token": "", "bad token": "not-a-token"} {
		rec = post(t, h, token, session, readFile)
		if challenge := rec.Header().Get("WWW-Authenticate"); rec.Code != http.StatusUnauthorized ||
			!strings.Contains(challenge, `resource_metadata="`+rs.MetadataURL()+`"`) {
			t.Fatalf("%s: %d %q", name, rec.Code, challenge)
		}
	}

	// The protected resource metadata points clients at the issuer.
	r := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil)
	meta := httptest.NewRecorder()
	h.ServeHTTP(meta, r)
	if body, _ := io.ReadAll(meta.Body); meta.Code != http.StatusOK || !strings.Contains(string(body), is.URL) {
		t.Fatalf("metadata: %d %s", meta.Code, body)
	}
}

// TestMCPServerWithTheSDKClient calls the tools through the MCP SDK's own
// client, over HTTP, with the token on every request.
func TestMCPServerWithTheSDKClient(t *testing.T) {
	is := testissuer.New(t)
	rs := newResourceServer(t, is)
	srv := httptest.NewServer(rs.WellKnown(routes(rs, newServer(rs))))
	t.Cleanup(srv.Close)

	token := is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1.0.0"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   srv.URL + "/mcp",
		HTTPClient: &http.Client{Transport: withToken{token}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{"path": "a.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; text != "a.txt, read for user_alice" {
		t.Fatalf("read_file: %q", text)
	}
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "write_file", Arguments: map[string]any{"path": "a.txt"}}); err == nil {
		t.Fatal("write_file without files:write succeeded")
	}
}

type withToken struct{ token string }

func (t withToken) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+t.token)
	return http.DefaultTransport.RoundTrip(r)
}

// TestRequireToolScopesNeedsRequireBearer is why RequireBearer comes first:
// the MCP SDK's bearer middleware alone never puts the Pontive principal in
// the request's context, so RequireToolScopes behind it answers every call 500.
func TestRequireToolScopesNeedsRequireBearer(t *testing.T) {
	is := testissuer.New(t)
	rs := newResourceServer(t, is)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return newServer(rs) }, nil)
	broken := mcpsdk.Bearer(rs)(rs.RequireToolScopes()(handler))

	reader := is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})
	if rec := post(t, broken, reader, "", initialize); rec.Code != http.StatusInternalServerError {
		t.Fatalf("without RequireBearer: %d %s", rec.Code, rec.Body.String())
	}
}
