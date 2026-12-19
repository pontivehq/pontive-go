package management_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
)

func Example() {
	ctx := context.Background()
	client, err := management.New(management.Config{
		Credential: pontive.SecretKey("pontive_sk_us_…"), // or leave it out: PONTIVE_SECRET_KEY
	})
	if err != nil {
		log.Fatal(err)
	}

	user, err := client.Users.Create(ctx, &management.CreateUserRequest{
		Email: "ada@example.com",
		Name:  management.Ptr("Ada Lovelace"),
	})
	if err != nil {
		log.Fatal(err)
	}

	org, err := client.Organizations.Create(ctx, &management.CreateOrganizationRequest{
		Name:   "Analytical Engines",
		Owners: []string{user.ID},
	})
	if errors.Is(err, management.ErrConflict) {
		log.Fatal("an organization with that slug exists")
	}
	fmt.Println(org.ID)
}

func ExampleUsersService_All() {
	ctx := context.Background()
	client, _ := management.New(management.Config{})

	for user, err := range client.Users.All(ctx, &management.ListUsersParams{Search: "ada"}) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(user.ID, user.Email)
	}
}

// An update that must not overwrite someone else's: read the ETag, send it as If-Match.
func ExampleOnResponse() {
	ctx := context.Background()
	client, _ := management.New(management.Config{})

	var etag string
	policy, err := client.Authn.PasswordPolicy.Get(ctx, management.OnResponse(func(r *http.Response) {
		etag = r.Header.Get("ETag")
	}))
	if err != nil {
		log.Fatal(err)
	}
	_, err = client.Authn.PasswordPolicy.Update(ctx,
		&management.UpdatePasswordPolicyRequest{MinLength: management.Ptr(policy.MinLength + 2)},
		&management.UpdatePasswordPolicyParams{IfMatch: etag},
	)
	if errors.Is(err, management.ErrPreconditionFailed) {
		log.Println("the policy changed since it was read")
	}
}

// Preview the AI credits starter and import it with mode create_only, which
// adds what the catalog lacks and never changes what it has: a dry run
// first, then the plan applied.
func ExampleBillingCatalogTemplatesService_Preview() {
	ctx := context.Background()
	client, _ := management.New(management.Config{})

	rendered, err := client.Billing.Catalog.Templates.Preview(ctx, management.TemplateAICreditsStarter, &management.RenderCatalogTemplateRequest{
		Parameters: map[string]any{"currency": "EUR", "key_prefix": "ai", "markup": "0.25"},
	})
	var apiErr *management.APIError
	if errors.Is(err, management.ErrTemplateParametersInvalid) && errors.As(err, &apiErr) {
		for _, d := range apiErr.Details {
			log.Printf("%s: %s", d.Field, d.Message) // parameters.markup: …
		}
		return
	}
	if err != nil {
		log.Fatal(err)
	}

	req := rendered.ImportRequest() // a dry run
	plan, err := client.Billing.Catalog.Import(ctx, req)
	if err != nil {
		log.Fatal(err)
	}
	if len(plan.Conflicts) > 0 {
		log.Fatalf("the catalog has %d of these objects already", len(plan.Conflicts))
	}
	req.DryRun = management.Ptr(false)
	if _, err := client.Billing.Catalog.Import(ctx, req); err != nil {
		log.Fatal(err)
	}
}

// Import the AI credits starter by reference, so the document never passes
// through the client: a dry run of the latest version, then the version the
// plan rendered applied. A later update to a newer version reuses the
// parameters of the newest import under the same key prefix.
func ExampleTemplateImportRequest() {
	ctx := context.Background()
	client, _ := management.New(management.Config{})

	req := management.TemplateImportRequest(management.TemplateAICreditsStarter, map[string]any{
		"currency": "EUR", "key_prefix": "ai", "markup": "0.25",
	})
	plan, err := client.Billing.Catalog.Import(ctx, req) // a dry run, mode create_only
	if err != nil {
		log.Fatal(err)
	}
	if len(plan.Conflicts) > 0 {
		log.Fatalf("the catalog has %d of these objects already", len(plan.Conflicts))
	}
	req.Template.Version = management.Ptr(plan.Template.Version)
	req.DryRun = management.Ptr(false)
	if _, err := client.Billing.Catalog.Import(ctx, req); err != nil {
		log.Fatal(err)
	}

	// Later: update to the latest version with the parameters given then.
	for rec, err := range client.Billing.Catalog.Templates.AllImports(ctx, management.TemplateAICreditsStarter, nil) {
		if err != nil {
			log.Fatal(err)
		}
		if rec.KeyPrefix == nil || *rec.KeyPrefix != "ai" {
			continue
		}
		update := management.TemplateImportRequest(rec.Key, rec.Parameters)
		update.Mode = management.Ptr(management.ImportModeApply)
		plan, err := client.Billing.Catalog.Import(ctx, update)
		if errors.Is(err, management.ErrEffectiveAtBeforeRates) {
			log.Fatal(err) // its message names the earliest effective_at that leaves no gap
		}
		if err != nil {
			log.Fatal(err)
		}
		update.Template.Version = management.Ptr(plan.Template.Version)
		update.DryRun = management.Ptr(false)
		if _, err := client.Billing.Catalog.Import(ctx, update); err != nil {
			log.Fatal(err)
		}
		break // the newest first
	}
}

// Cap the agents an organization installs, and tell the user which limit
// refused an install.
func ExampleAPIError_InstalledAgentLimitReached() {
	ctx := context.Background()
	client, _ := management.New(management.Config{})

	// At most 2 instance agents keyed research, and 10 agents in all.
	_, err := client.Organizations.ReplaceAgentLimits(ctx, "org_…", management.AgentLimitSourceManual, &management.SetAgentLimitsRequest{
		Limits: []management.AgentLimitInput{
			{Agents: &management.OrganizationAgentFilter{Definer: management.AgentDefinerInstance, Keys: []string{"research"}}, Limit: 2},
			{Agents: &management.OrganizationAgentFilter{Definer: management.AgentDefinerAny}, Limit: 10},
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	_, err = client.Organizations.ResumeAgentInstallation(ctx, "org_…", "ain_…")
	var apiErr *management.APIError
	if errors.As(err, &apiErr) {
		if l := apiErr.InstalledAgentLimitReached(); l != nil {
			fmt.Printf("at most %d %s agents\n", l.Limit, l.Agents.Definer)
		}
	}

	limits, err := client.Organizations.GetAgentLimits(ctx, "org_…")
	if err != nil {
		log.Fatal(err)
	}
	for _, l := range limits.AgentLimitEffective {
		fmt.Printf("%d of %d, %d left\n", l.Count, l.Limit, l.Remaining())
	}
}
