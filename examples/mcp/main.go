// Command mcp is an MCP server on the official MCP Go SDK, protected with
// Pontive access tokens and holding every tools/call to the scopes that list
// the tool. It is the README's MCP wiring, and main_test.go runs it.
//
//	PONTIVE_ISSUER=https://acme-x7k2p9qa-dev.auth.us.pontive.dev \
//	MCP_RESOURCE=http://localhost:8080/mcp \
//	go run ./mcp
//
// Register an API in the Pontive dashboard with the identifier MCP_RESOURCE
// and the scopes files:read, listing the tool read_file, and files:write,
// listing write_file.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pontivehq/pontive-go/resourceserver"
)

// scopes are the API's scopes with the tools each allows, as the dashboard
// lists them.
var scopes = []resourceserver.Scope{
	{Key: "files:read", Tools: []resourceserver.Tool{{Name: "read_file"}}},
	{Key: "files:write", Tools: []resourceserver.Tool{{Name: "write_file"}}},
}

func main() {
	rs, err := resourceserver.New(resourceserver.Config{
		Issuers:  []string{os.Getenv("PONTIVE_ISSUER")},
		Resource: os.Getenv("MCP_RESOURCE"),
		Scopes:   scopes,
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Println("listening on :8080")
	srv := &http.Server{Addr: ":8080", Handler: rs.WellKnown(routes(rs, newServer())), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

type pathArgs struct {
	Path string `json:"path"`
}

func newServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "acme-files", Version: "1.0.0"}, nil)
	tool := func(verb string) mcp.ToolHandlerFor[pathArgs, any] {
		return func(_ context.Context, req *mcp.CallToolRequest, args pathArgs) (*mcp.CallToolResult, any, error) {
			p := req.Extra.TokenInfo.Extra["principal"].(*resourceserver.Principal)
			text := fmt.Sprintf("%s, %s for %s", args.Path, verb, p.Sub)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
		}
	}
	mcp.AddTool(server, &mcp.Tool{Name: "read_file", Description: "Read one of your files"}, tool("read"))
	mcp.AddTool(server, &mcp.Tool{Name: "write_file", Description: "Write one of your files"}, tool("written"))
	return server
}

// bearer is the MCP SDK's bearer middleware with a verifier over the resource
// server. It hands the tools the principal in the SDK's TokenInfo.
func bearer(rs *resourceserver.ResourceServer) func(http.Handler) http.Handler {
	verifier := func(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		p, err := rs.VerifyToken(ctx, token)
		if errors.Is(err, resourceserver.ErrInvalidToken) {
			return nil, fmt.Errorf("%w: %w", auth.ErrInvalidToken, err)
		}
		if err != nil {
			return nil, err
		}
		return &auth.TokenInfo{Scopes: p.Scopes, Expiration: p.ExpiresAt, UserID: p.Sub, Extra: map[string]any{"principal": p}}, nil
	}
	return auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: rs.MetadataURL(),
		ClockSkew:           rs.Leeway(),
	})
}

func routes(rs *resourceserver.ResourceServer, server *mcp.Server) http.Handler {
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	mux := http.NewServeMux()
	// RequireBearer verifies the token and answers 401 itself, and puts the
	// principal in the context; RequireToolScopes reads it and refuses a
	// tools/call the token holds no listing scope for (403); bearer hands the
	// tools the principal.
	mux.Handle("/mcp", rs.RequireBearer()(rs.RequireToolScopes()(bearer(rs)(handler))))
	return mux
}
