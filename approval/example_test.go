package approval_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/pontivehq/pontive-go/approval"
)

// The details digest every Pontive SDK computes the same way.
func ExampleDigest() {
	digest, _ := approval.Digest(map[string]any{"path": "src/app.ts", "content": "hi"})
	fmt.Println(digest)
	// Output: sha256:9ce8541564051a5ff6ff293af87d70b179ba97462110a2d338ebf08aa6610ef1
}

// An agent asks the user to approve a payment before it makes it, then calls
// the API with the token issued on approval. The resource server's check
// spends the approval.
func ExampleCIBA_RequestApproval() {
	ciba, err := approval.NewCIBA(approval.CIBAConfig{
		Issuer:       "https://acme.auth.us.pontive.app",
		ClientID:     "agt_123",
		ClientSecret: os.Getenv("AGENT_CLIENT_SECRET"),
	})
	if err != nil {
		log.Fatal(err)
	}
	details := map[string]any{"invoice": "INV-0042", "amount": 2500, "currency": "AUD"}
	digest, _ := approval.Digest(details)

	token, err := ciba.RequestApproval(context.Background(), approval.BackchannelRequest{
		LoginHint:      "user_456", // who delegated to the agent
		OrganizationID: "org_789",
		BindingMessage: "Pay INV-0042, $2,500",
		Action:         approval.PermissionAction("invoice", "invoice_pay"),
		Resource:       &approval.Resource{Type: "invoice", ID: "res_inv42"},
		Summary:        "Pay invoice INV-0042, $2,500.00 to Globex",
		DetailsDigest:  digest,
		TokenResource:  "https://api.acme.com",
	})
	switch {
	case errors.Is(err, approval.ErrDenied):
		log.Print("the user denied the payment")
	case errors.Is(err, approval.ErrExpired):
		log.Print("nobody decided in time")
	case err != nil:
		log.Print(err)
	default:
		_ = token.AccessToken // call https://api.acme.com with it
	}
}
