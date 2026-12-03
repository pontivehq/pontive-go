// Command api is an API protected with Pontive access tokens, on net/http.
//
//	PONTIVE_ISSUER=https://acme-x7k2p9qa-dev.auth.us.pontive.dev \
//	API_RESOURCE=http://localhost:8080 \
//	go run ./api
//
// Register an API in the Pontive dashboard with the identifier API_RESOURCE
// and the scopes notes:read and notes:write, then call it with a token issued
// for it:
//
//	curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/notes
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/pontivehq/pontive-go/resourceserver"
)

func main() {
	rs, err := resourceserver.New(resourceserver.Config{
		Issuers:  []string{os.Getenv("PONTIVE_ISSUER")},
		Resource: os.Getenv("API_RESOURCE"),
		Scopes:   resourceserver.ScopeKeys("notes:read", "notes:write"),
	})
	if err != nil {
		log.Fatal(err)
	}

	read := rs.RequireBearer(resourceserver.BearerOptions{Scopes: []string{"notes:read"}})
	write := rs.RequireBearer(resourceserver.BearerOptions{Scopes: []string{"notes:write"}})

	mux := http.NewServeMux()
	mux.Handle("GET /notes", read(http.HandlerFunc(listNotes)))
	mux.Handle("POST /notes", write(http.HandlerFunc(createNote)))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })

	log.Println("listening on :8080")
	// WellKnown serves the protected resource metadata MCP and OAuth clients discover.
	srv := &http.Server{Addr: ":8080", Handler: rs.WellKnown(mux), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func listNotes(w http.ResponseWriter, r *http.Request) {
	p := resourceserver.PrincipalFrom(r.Context())
	// Tenant data keys on the organization, never on sub alone. A delegated
	// principal is an agent acting for p.Sub: check by token (package authz).
	_ = json.NewEncoder(w).Encode(map[string]any{
		"caller":    p.Sub,
		"kind":      p.Kind,
		"org":       p.OrgID,
		"delegated": p.IsDelegated,
		"notes":     []string{},
	})
}

func createNote(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusCreated)
}
