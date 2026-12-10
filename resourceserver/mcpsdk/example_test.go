package mcpsdk_test

import (
	"context"
	"log"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pontivehq/pontive-go/resourceserver"
	"github.com/pontivehq/pontive-go/resourceserver/mcpsdk"
)

// An MCP server whose tools are held to the scopes listing them and to their
// approval gate, the approval page sent by URL-mode elicitation.
func ExampleToolScopes() {
	rs, err := resourceserver.New(resourceserver.Config{
		Issuers:  []string{"https://acme.auth.us.pontive.app"},
		Resource: "https://mcp.acme.com/mcp",
		Scopes: []resourceserver.Scope{
			{Key: "files:write", Tools: []resourceserver.Tool{{Name: "write_file", Title: "Write a file"}}},
		},
		Approvals: &resourceserver.Approvals{APIID: "api_123"}, // and PONTIVE_SECRET_KEY
	})
	if err != nil {
		log.Fatal(err)
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "acme-files", Version: "1.0.0"}, nil)
	server.AddReceivingMiddleware(mcpsdk.ToolScopes(rs))
	mcp.AddTool(server, &mcp.Tool{Name: "write_file"}, func(_ context.Context, req *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		p := mcpsdk.PrincipalFrom(req)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "written for " + p.Sub}}}, nil, nil
	})

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	scopes := rs.RequireToolScopes(resourceserver.ToolScopesOptions{Approvals: resourceserver.ToolApprovalsHandler})
	mux := http.NewServeMux()
	mux.Handle("/mcp", rs.RequireBearer()(scopes(mcpsdk.Bearer(rs)(handler))))
	_ = rs.WellKnown(mux) // http.ListenAndServe(":8080", rs.WellKnown(mux))
}
