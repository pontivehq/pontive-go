package authz_test

import (
	"errors"
	"log"
	"net/http"
	"os"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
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

// An action check that guards a permission, not only an approval: a check
// the authz host did not answer is authorization unavailable, and a denied
// one says why.
func ExampleClient_Evaluate() {
	az, _ := authz.New(authz.Config{
		ManagementURL: "https://api.us.pontive.com",
		Credential:    pontive.SecretKey(os.Getenv("PONTIVE_SECRET_KEY")),
	})
	handler := func(w http.ResponseWriter, r *http.Request) {
		p := resourceserver.PrincipalFrom(r.Context())
		id := r.PathValue("id")
		ev, err := az.Evaluate(r.Context(), p, "invoice_pay", authz.Resource{Type: "invoice", ID: id},
			authz.CheckOptions{Approval: &approval.Context{Summary: "Pay invoice " + id}})
		var unavailable *authz.UnavailableError
		var ar *authz.ApprovalRequiredError
		switch {
		case errors.As(err, &unavailable):
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		case errors.As(err, &ar):
			ar.WriteResponse(w) // 403 approval_required, with the approval URL
		case err != nil:
			http.Error(w, "forbidden", http.StatusForbidden) // the token or the agent refused
		case !ev.Allowed && ev.RefusedSide == "actor":
			http.Error(w, "the agent does not hold the permission", http.StatusForbidden)
		case !ev.Allowed:
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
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
