package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
)

// An agents subscription names its filter; a package's keyless filter beside
// its keyed ones, and a contract's quantity, are sent as billing takes them.
func TestAnAgentsSubscriptionIsSentWithItsFilter(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, http.StatusOK, map[string]any{"id": "pkg_1"})
	})
	c := newTestClient(t, f, Config{})
	_, err := c.Billing.Packages.Create(context.Background(), &CreatePackageRequest{
		Key: Ptr("team"),
		Subscriptions: []PackageSubscriptionInput{
			{ProductID: Ptr("prod_research"), Quantity: &CatalogSubscriptionQuantityInput{Mode: Ptr(QuantityModeAgents), Agents: InstanceAgents("research", "triage"), Max: Ptr("10")}},
			{ProductID: Ptr("prod_agents"), Quantity: &CatalogSubscriptionQuantityInput{Mode: Ptr(QuantityModeAgents), Agents: InstanceAgents()}},
			{ProductID: Ptr("prod_org_agents"), Quantity: &CatalogSubscriptionQuantityInput{Mode: Ptr(QuantityModeAgents), Agents: OrganizationAgents()}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(f.Calls()[0].Body), &body); err != nil {
		t.Fatal(err)
	}
	quantity := func(i int) any { return body["subscriptions"].([]any)[i].(map[string]any)["quantity"] }
	for i, want := range []map[string]any{
		{"mode": "agents", "agents": map[string]any{"definer": "instance", "keys": []any{"research", "triage"}}, "max": "10"},
		{"mode": "agents", "agents": map[string]any{"definer": "instance"}},
		{"mode": "agents", "agents": map[string]any{"definer": "organization"}},
	} {
		if got := quantity(i); !reflect.DeepEqual(got, want) {
			t.Errorf("subscription %d's quantity %v, want %v", i, got, want)
		}
	}

	if got := AnyAgents(); *got.Definer != AgentDefinerAny || got.Keys != nil {
		t.Errorf("AnyAgents: %+v", got)
	}
}

// An organization's installed-agent limits are written by source, a limit
// of 0 included, and read with the count of each in force.
func TestInstalledAgentLimitsAreWrittenAndRead(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "organization_agent_limits", "organization_id": "org_1",
				"agent_limits": map[string]any{"manual": []any{
					map[string]any{"agents": map[string]any{"definer": "instance", "keys": []any{"research"}}, "limit": 0},
					map[string]any{"agents": map[string]any{"definer": "any"}, "limit": 10},
				}},
				"agent_limit_effective": []any{
					map[string]any{"agents": map[string]any{"definer": "instance", "keys": []any{"research"}}, "limit": 0, "count": 1},
					map[string]any{"agents": map[string]any{"definer": "any"}, "limit": 10, "count": 4},
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": "org_1"})
	})
	c := newTestClient(t, f, Config{})
	ctx := context.Background()
	_, err := c.Organizations.ReplaceAgentLimits(ctx, "org_1", AgentLimitSourceManual, &SetAgentLimitsRequest{Limits: []AgentLimitInput{
		{Agents: &OrganizationAgentFilter{Definer: AgentDefinerInstance, Keys: []string{"research"}}, Limit: 0},
		{Agents: &OrganizationAgentFilter{Definer: AgentDefinerAny}, Limit: 10},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Organizations.DeleteAgentLimits(ctx, "org_1", AgentLimitSourceBilling); err != nil {
		t.Fatal(err)
	}
	limits, err := c.Organizations.GetAgentLimits(ctx, "org_1")
	if err != nil {
		t.Fatal(err)
	}
	calls := f.Calls()
	if calls[0].Method != http.MethodPut || calls[0].Path != "/v1/organizations/org_1/agent-limits/manual" ||
		calls[0].Body != `{"limits":[{"agents":{"definer":"instance","keys":["research"]},"limit":0},{"agents":{"definer":"any"},"limit":10}]}` {
		t.Errorf("the replace: %s %s %s", calls[0].Method, calls[0].Path, calls[0].Body)
	}
	if calls[1].Method != http.MethodDelete || calls[1].Path != "/v1/organizations/org_1/agent-limits/billing" {
		t.Errorf("the delete: %s %s", calls[1].Method, calls[1].Path)
	}
	if calls[2].Path != "/v1/organizations/org_1/agent-limits" || len(limits.AgentLimits.Manual) != 2 || len(limits.AgentLimitEffective) != 2 {
		t.Fatalf("the read: %s %+v", calls[2].Path, limits)
	}
	keyed, all := limits.AgentLimitEffective[0], limits.AgentLimitEffective[1]
	if !keyed.Reached() || keyed.Remaining() != 0 || all.Reached() || all.Remaining() != 6 {
		t.Errorf("keyed %+v reached %v remaining %d; all %+v reached %v remaining %d",
			keyed, keyed.Reached(), keyed.Remaining(), all, all.Reached(), all.Remaining())
	}
}

// A Customer's access names its agent_limits, the max of each agents
// filter it is subscribed to.
func TestACustomersAccessCarriesItsAgentLimits(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, http.StatusOK, map[string]any{
			"object": "customer_access", "customer_id": "cus_1", "features": map[string]any{}, "version": 3,
			"agent_limits": []any{map[string]any{"agents": map[string]any{"definer": "instance", "keys": []any{}, "except_keys": []any{"research"}}, "limit": 5}},
		})
	})
	c := newTestClient(t, f, Config{})
	access, err := c.Billing.Customers.GetAccess(context.Background(), "cus_1")
	if err != nil {
		t.Fatal(err)
	}
	want := []EntitlementAgentLimit{{Agents: &CatalogAgentFilter{Definer: AgentDefinerInstance, Keys: []string{}, ExceptKeys: []string{"research"}}, Limit: 5}}
	if !reflect.DeepEqual(access.AgentLimits, want) {
		t.Errorf("agent_limits %+v", access.AgentLimits)
	}
}

// installed_agent_limit_reached matches its sentinel and names the limit
// from its details, as management-api renders identity's.
func TestInstalledAgentLimitReachedNamesTheLimit(t *testing.T) {
	refusal := map[string]any{"error": map[string]any{
		"type": "conflict_error", "code": "installed_agent_limit_reached",
		"message": "the organization's installed-agent limit is reached: at most 3 instance agents",
		"details": []any{
			map[string]any{"field": "agents", "message": `{"definer":"instance","keys":["research"]}`},
			map[string]any{"field": "limit", "message": "3"},
		},
	}}
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(w, http.StatusConflict, refusal)
	})
	c := newTestClient(t, f, Config{})
	_, err := c.Organizations.ResumeAgentInstallation(context.Background(), "org_1", "ain_1")
	var apiErr *APIError
	if !errors.Is(err, ErrInstalledAgentLimitReached) || !errors.Is(err, ErrConflict) || !errors.As(err, &apiErr) {
		t.Fatalf("%v", err)
	}
	want := &OrganizationAgentLimit{Agents: &OrganizationAgentFilter{Definer: AgentDefinerInstance, Keys: []string{"research"}}, Limit: 3}
	if got := apiErr.InstalledAgentLimitReached(); !reflect.DeepEqual(got, want) {
		t.Errorf("InstalledAgentLimitReached %+v, want %+v", got, want)
	}

	for name, e := range map[string]*APIError{
		"another code":        {StatusCode: http.StatusConflict, Code: "conflict", Details: apiErr.Details},
		"another status":      {StatusCode: http.StatusUnprocessableEntity, Code: CodeInstalledAgentLimitReached, Details: apiErr.Details},
		"no details":          {StatusCode: http.StatusConflict, Code: CodeInstalledAgentLimitReached},
		"a limit not counted": {StatusCode: http.StatusConflict, Code: CodeInstalledAgentLimitReached, Details: []ErrorDetail{apiErr.Details[0], {Field: "limit", Message: "three"}}},
		"nil":                 nil,
	} {
		if got := e.InstalledAgentLimitReached(); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if errors.Is(&APIError{StatusCode: http.StatusUnprocessableEntity, Code: CodeInstalledAgentLimitReached}, ErrInstalledAgentLimitReached) {
		t.Error("a 422 matches installed_agent_limit_reached")
	}
}
