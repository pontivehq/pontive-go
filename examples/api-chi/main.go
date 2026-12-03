// Command api-chi is the same API on chi: the SDK's middleware is plain
// func(http.Handler) http.Handler, so r.Use and r.With take it as it is.
//
//	PONTIVE_ISSUER=https://acme-x7k2p9qa-dev.auth.us.pontive.dev \
//	API_RESOURCE=http://localhost:8080 \
//	go run ./api-chi
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/go-chi/chi/v5"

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
	log.Println("listening on :8080")
	srv := &http.Server{Addr: ":8080", Handler: router(rs), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func router(rs *resourceserver.ResourceServer) http.Handler {
	r := chi.NewRouter()
	r.Handle("/.well-known/*", rs.WellKnown(nil))
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })

	r.Group(func(r chi.Router) {
		r.Use(rs.RequireBearer()) // any valid token for this API
		r.With(rs.RequireBearer(resourceserver.BearerOptions{Scopes: []string{"notes:read"}})).
			Get("/notes", func(w http.ResponseWriter, r *http.Request) {
				p := resourceserver.PrincipalFrom(r.Context())
				_ = json.NewEncoder(w).Encode(map[string]any{"caller": p.Sub, "org": p.OrgID})
			})
		r.With(rs.RequireBearer(resourceserver.BearerOptions{Scopes: []string{"notes:write"}, Roles: []string{"editor"}})).
			Post("/notes", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) })
	})
	return r
}
