package authz_test

import (
	"log"
	"net/http"
	"os"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/authz"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// Check a permission on a resource for the principal a resource server
// verified, delegated agents included.
func Example() {
	az, err := authz.New(authz.Config{
		ManagementURL: "https://api.us.pontive.com", // the authz host is https://authz.us.pontive.com
		Issuer:        "https://acme.auth.us.pontive.app",
		Credential: pontive.ClientCredentials{ // holds sys:authz:check
			ClientID:     os.Getenv("AUTHZ_CLIENT_ID"),
			ClientSecret: os.Getenv("AUTHZ_CLIENT_SECRET"),
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	handler := func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		ok, err := az.Check(r.Context(), p, "doc:write", authz.Resource{Type: "doc", ID: r.PathValue("id")},
			authz.CheckOptions{Scopes: []string{"docs:write"}})
		if err != nil {
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
			return
		}
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	_ = handler
}

type chunk struct {
	DocID string
	Text  string
}

// Keep only the chunks a principal may read, for a RAG step.
func ExampleFilterAccessible() {
	az, _ := authz.New(authz.Config{
		ManagementURL: "https://api.us.pontive.com",
		Credential:    pontive.SecretKey(os.Getenv("PONTIVE_SECRET_KEY")),
	})
	handler := func(w http.ResponseWriter, r *http.Request) {
		var retrieved []chunk // from your vector store
		allowed, err := authz.FilterAccessible(r.Context(), az, resourceserver.PrincipalFrom(r.Context()), retrieved,
			func(c chunk) string { return c.DocID },
			authz.FilterOptions{ResourceType: "doc", Permission: "doc:read"})
		if err != nil {
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = allowed
	}
	_ = handler
}
