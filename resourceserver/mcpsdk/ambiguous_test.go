package mcpsdk_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The MCP Go SDK reads member names exactly and decodes a body's first JSON
// value, ignoring what follows. A body whose tools/call RequireToolScopes
// read one way while the SDK read another would run a tool the token holds
// no scope for; RequireToolScopes refuses each such body, and the tool
// never runs.
func TestRequireToolScopesRefusesWhatTheSDKReadsOtherwise(t *testing.T) {
	is := testissuer.New(t)
	rs, err := resourceserver.New(resourceserver.Config{Issuers: []string{is.URL}, Resource: resource, Scopes: []resourceserver.Scope{
		{Key: "files:read", Tools: []resourceserver.Tool{{Name: "read_file"}}},
		{Key: "files:write", Tools: []resourceserver.Tool{{Name: "write_file"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var ran []string
	server := mcp.NewServer(&mcp.Implementation{Name: "acme-files", Version: "1.0.0"}, nil)
	for _, name := range []string{"write_file", "read_file"} {
		mcp.AddTool(server, &mcp.Tool{Name: name}, func(_ context.Context, req *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
			ran = append(ran, req.Params.Name)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil, nil
		})
	}
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	h := rs.RequireBearer()(rs.RequireToolScopes()(transport))
	reader := is.AccessToken(resource, testissuer.Claims{"scope": "files:read"})
	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+reader)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Mcp-Protocol-Version", "2025-06-18")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	if rec := post(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}`); rec.Code != 200 || len(ran) != 1 {
		t.Fatalf("allowed: %d %s", rec.Code, rec.Body)
	}
	if rec := post(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{}}}`); rec.Code != 403 || len(ran) != 1 {
		t.Fatalf("refused: %d %s", rec.Code, rec.Body)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{}}} x`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","Name":"read_file","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"write_file","arguments":{}}}`,
	} {
		if rec := post(body); rec.Code != 400 || len(ran) != 1 {
			t.Fatalf("%s: %d %s, ran %v", body, rec.Code, rec.Body, ran)
		}
	}
}
