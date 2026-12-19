package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

var starterTemplate = map[string]any{
	"object": "catalog_template", "key": "ai_credits_starter", "version": "2026-12", "name": "AI credits starter",
	"description": "Prepaid AI credits over token meters", "versions": []any{"2026-12"},
	"parameters": []any{
		map[string]any{"key": "currency", "type": "currency", "description": "The rate card's currency", "required": false, "default_value": "USD", "min": nil, "max": nil, "min_exclusive": false, "values": []any{}, "max_length": 0},
		map[string]any{"key": "markup", "type": "decimal", "description": "The markup", "required": false, "default_value": "0.3", "min": "0", "max": nil, "min_exclusive": false, "values": []any{}, "max_length": 0},
		map[string]any{"key": "providers", "type": "enum_list", "description": "The providers", "required": false, "default_value": []any{"openai", "anthropic"}, "min": nil, "max": nil, "min_exclusive": false, "values": []any{"openai", "anthropic"}, "max_length": 0},
	},
}

// The templates are listed page by page, rendered by key with the version
// and parameters given, and a render is imported create_only.
func TestCatalogTemplatesAreListedRenderedAndImported(t *testing.T) {
	document := map[string]any{"pontive_document": "billing-catalog/v1", "template": map[string]any{"key": "ai_credits_starter", "version": "2026-12"}, "products": []any{}}
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		switch r.URL.Path {
		case "/v1/billing/catalog/templates":
			writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": []any{starterTemplate}, "pagination": map[string]any{"page": 1, "total_pages": 1}})
		case "/v1/billing/catalog/templates/ai_credits_starter/preview":
			writeJSON(w, http.StatusOK, map[string]any{"document": document})
		case "/v1/billing/catalog/import":
			writeJSON(w, http.StatusOK, map[string]any{"object": "catalog_import_plan", "dry_run": true, "created": []any{}, "changed": []any{}, "unchanged": []any{}, "absent": []any{}, "conflicts": []any{}})
		default:
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "route_not_found"}})
		}
	})
	c := newTestClient(t, f, Config{})
	ctx := context.Background()

	var templates []CatalogTemplate
	for tmpl, err := range c.Billing.Catalog.Templates.All(ctx, &ListCatalogTemplatesParams{Limit: 50}) {
		if err != nil {
			t.Fatal(err)
		}
		templates = append(templates, tmpl)
	}
	if len(templates) != 1 || templates[0].Key != TemplateAICreditsStarter || templates[0].Version != "2026-12" {
		t.Fatalf("templates %+v", templates)
	}
	markup := templates[0].Parameter("markup")
	if markup == nil || markup.Type != TemplateParameterDecimal || markup.DefaultValue != "0.3" || markup.Min == nil || *markup.Min != "0" || markup.Max != nil {
		t.Fatalf("markup %+v", markup)
	}
	if p := templates[0].Parameter("providers"); p == nil || p.Type != TemplateParameterEnumList || !reflect.DeepEqual(p.DefaultValue, []any{"openai", "anthropic"}) {
		t.Fatalf("providers %+v", p)
	}
	if templates[0].Parameter("nope") != nil || (*CatalogTemplate)(nil).Parameter("markup") != nil {
		t.Fatal("an unknown parameter is not nil")
	}

	rendered, err := c.Billing.Catalog.Templates.Preview(ctx, TemplateAICreditsStarter, &RenderCatalogTemplateRequest{
		Version:    Ptr("2026-12"),
		Parameters: map[string]any{"currency": "EUR", "markup": "0.25", "providers": []string{"anthropic"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rendered.Document, document) {
		t.Fatalf("document %v", rendered.Document)
	}
	req := rendered.ImportRequest()
	if req.DryRun != nil {
		t.Fatal("ImportRequest sets DryRun")
	}
	if _, err := c.Billing.Catalog.Import(ctx, req); err != nil {
		t.Fatal(err)
	}

	calls := f.Calls()
	if calls[0].Method != http.MethodGet || calls[0].Query != "limit=50&page=1" {
		t.Errorf("the list: %s ?%s", calls[0].Method, calls[0].Query)
	}
	var render, imported map[string]any
	_ = json.Unmarshal([]byte(calls[1].Body), &render)
	_ = json.Unmarshal([]byte(calls[2].Body), &imported)
	if !reflect.DeepEqual(render, map[string]any{"version": "2026-12", "parameters": map[string]any{"currency": "EUR", "markup": "0.25", "providers": []any{"anthropic"}}}) {
		t.Errorf("the render sent %s", calls[1].Body)
	}
	if !reflect.DeepEqual(imported, map[string]any{"document": document, "mode": "create_only"}) {
		t.Errorf("the import sent %s", calls[2].Body)
	}
}

// With no body a render is the latest version at the defaults; its
// refusals match their sentinels.
func TestARenderWithNoBodyAndItsRefusals(t *testing.T) {
	f := newFakeAPI(t, func(w http.ResponseWriter, r *http.Request, n int) {
		switch n {
		case 1:
			writeJSON(w, http.StatusOK, map[string]any{"document": map[string]any{}})
		case 2:
			writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"type": "not_found", "code": "template_not_found", "message": "no template nope"}})
		default:
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]any{
				"type": "validation_error", "code": "template_parameters_invalid", "message": "the parameters are invalid",
				"details": []any{map[string]any{"field": "parameters.markup", "message": "must be at least 0"}},
			}})
		}
	})
	c := newTestClient(t, f, Config{})
	ctx := context.Background()
	if _, err := c.Billing.Catalog.Templates.Preview(ctx, TemplateAICreditsStarter, nil); err != nil {
		t.Fatal(err)
	}
	if body := f.Calls()[0].Body; body != "" {
		t.Errorf("a render with no request sent %q", body)
	}

	_, err := c.Billing.Catalog.Templates.Preview(ctx, "nope", nil)
	if !errors.Is(err, ErrTemplateNotFound) || !errors.Is(err, ErrNotFound) || errors.Is(err, ErrTemplateParametersInvalid) {
		t.Errorf("an unknown template: %v", err)
	}
	_, err = c.Billing.Catalog.Templates.Preview(ctx, TemplateAICreditsStarter, &RenderCatalogTemplateRequest{Parameters: map[string]any{"markup": "-1"}})
	var apiErr *APIError
	if !errors.Is(err, ErrTemplateParametersInvalid) || !errors.Is(err, ErrUnprocessable) || !errors.As(err, &apiErr) ||
		len(apiErr.Details) != 1 || apiErr.Details[0].Field != "parameters.markup" {
		t.Errorf("an invalid parameter: %v", err)
	}
}

var referenceParameters = map[string]any{"key_prefix": "acme", "currency": "EUR", "markup": "0.3", "credit_price": "0.01"}

// referencePlan is a catalog_import_plan by reference: the template echoed
// with the version billing rendered and every parameter, defaults resolved.
func referencePlan(dryRun bool) map[string]any {
	return map[string]any{
		"object": "catalog_import_plan", "dry_run": dryRun, "effective_at": "2026-12-17T00:00:00Z",
		"created": []any{map[string]any{"kind": "product", "key": "acme_llm_tokens", "fields": []any{}}},
		"changed": []any{}, "unchanged": []any{}, "absent": []any{}, "conflicts": []any{},
		"template": map[string]any{"key": "ai_credits_starter", "version": "2026-12", "parameters": referenceParameters},
	}
}

func importRecord(version string, keyPrefix any, markup string) map[string]any {
	params := map[string]any{}
	for k, v := range referenceParameters {
		params[k] = v
	}
	params["markup"] = markup
	if kp, ok := keyPrefix.(string); ok {
		params["key_prefix"] = kp
	}
	return map[string]any{
		"object": "catalog_template_import", "key": "ai_credits_starter", "version": version, "parameters": params,
		"key_prefix": keyPrefix, "mode": "apply", "source": "template",
		"effective_at": version + "-01T00:00:00Z", "created_at": version + "-01T00:00:00Z",
		"actor": map[string]any{"type": "user", "id": "user_1"},
	}
}

// byReference answers the version read, two pages of import records,
// newest first, and the import's plan, a dry run unless the body, the last
// of calls, says dry_run false.
func byReference(calls func() []call) func(w http.ResponseWriter, r *http.Request, n int) {
	return func(w http.ResponseWriter, r *http.Request, n int) {
		answerByReference(w, r, calls()[n-1].Body)
	}
}

func answerByReference(w http.ResponseWriter, r *http.Request, raw string) {
	switch {
	case strings.Contains(r.URL.Path, "/versions/"):
		writeJSON(w, http.StatusOK, map[string]any{
			"object": "catalog_template_version", "key": "ai_credits_starter", "version": "2026-11",
			"name": "AI credits starter", "description": "", "parameters": starterTemplate["parameters"],
		})
	case strings.HasSuffix(r.URL.Path, "/imports"):
		pages := [][]any{
			{importRecord("2026-11", nil, "0.5"), importRecord("2026-11", "acme", "0.45")},
			{importRecord("2026-10", "acme", "0.2")},
		}
		page := 1
		if r.URL.Query().Get("page") == "2" {
			page = 2
		}
		writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": pages[page-1], "pagination": map[string]any{"page": page, "total_pages": 2}})
	case r.URL.Path == "/v1/billing/catalog/import":
		var body struct {
			DryRun *bool `json:"dry_run"`
		}
		_ = json.Unmarshal([]byte(raw), &body)
		writeJSON(w, http.StatusOK, referencePlan(body.DryRun == nil || *body.DryRun))
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "route_not_found"}})
	}
}

// A template imported by reference is planned at the latest version, then
// applied at the version the plan echoes; the document never passes
// through the client.
func TestATemplateIsImportedByReference(t *testing.T) {
	var f *fakeAPI
	f = newFakeAPI(t, byReference(func() []call { return f.Calls() }))
	c := newTestClient(t, f, Config{})
	ctx := context.Background()

	req := TemplateImportRequest(TemplateAICreditsStarter, map[string]any{"key_prefix": "acme", "currency": "EUR"})
	if req.Document != nil || req.DryRun != nil || req.Template.Version != nil || *req.Mode != ImportModeCreateOnly || req.Template.Key != TemplateAICreditsStarter {
		t.Fatalf("TemplateImportRequest %+v %+v", req, req.Template)
	}
	plan, err := c.Billing.Catalog.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Template == nil || plan.Template.Key != TemplateAICreditsStarter || plan.Template.Version != "2026-12" ||
		!reflect.DeepEqual(plan.Template.Parameters, referenceParameters) || !plan.DryRun {
		t.Fatalf("the plan's template %+v", plan.Template)
	}
	req.Template.Version = Ptr(plan.Template.Version)
	req.DryRun = Ptr(false)
	if plan, err = c.Billing.Catalog.Import(ctx, req); err != nil || plan.DryRun {
		t.Fatalf("the apply: %+v, %v", plan, err)
	}

	calls := f.Calls()
	var dry, apply map[string]any
	_ = json.Unmarshal([]byte(calls[0].Body), &dry)
	_ = json.Unmarshal([]byte(calls[1].Body), &apply)
	given := map[string]any{"key_prefix": "acme", "currency": "EUR"}
	if want := map[string]any{"template": map[string]any{"key": "ai_credits_starter", "parameters": given}, "mode": "create_only"}; !reflect.DeepEqual(dry, want) {
		t.Errorf("the dry run sent %s", calls[0].Body)
	}
	want := map[string]any{"template": map[string]any{"key": "ai_credits_starter", "version": "2026-12", "parameters": given}, "mode": "create_only", "dry_run": false}
	if !reflect.DeepEqual(apply, want) {
		t.Errorf("the apply sent %s", calls[1].Body)
	}

	// No parameters at all: every one at its default, and none sent.
	if body, _ := json.Marshal(TemplateImportRequest(TemplateAICreditsStarter, nil)); string(body) != `{"mode":"create_only","template":{"key":"ai_credits_starter"}}` {
		t.Errorf("with no parameters %s", body)
	}
}

// An update to a newer version reuses the parameters of the newest import
// under its key prefix; a version's parameters read by name.
func TestAnUpdateReusesTheNewestImportsParameters(t *testing.T) {
	var f *fakeAPI
	f = newFakeAPI(t, byReference(func() []call { return f.Calls() }))
	c := newTestClient(t, f, Config{})
	ctx := context.Background()

	version, err := c.Billing.Catalog.Templates.GetVersion(ctx, TemplateAICreditsStarter, "2026-11")
	if err != nil || version.Version != "2026-11" || len(version.Parameters) != 3 || version.Parameters[1].Key != "markup" {
		t.Fatalf("the version: %+v, %v", version, err)
	}

	var previous *CatalogTemplateImport
	var seen int
	for rec, err := range c.Billing.Catalog.Templates.AllImports(ctx, TemplateAICreditsStarter, &ListCatalogTemplateImportsParams{Limit: 2}) {
		if err != nil {
			t.Fatal(err)
		}
		seen++
		if rec.KeyPrefix != nil && *rec.KeyPrefix == "acme" { // newest first
			previous = &rec
			break
		}
	}
	if previous == nil || seen != 2 || previous.Version != "2026-11" || previous.Parameters["markup"] != "0.45" ||
		previous.Actor == nil || previous.Actor.Type != "user" || previous.Mode != ImportModeApply {
		t.Fatalf("the newest acme import %+v after %d", previous, seen)
	}

	req := TemplateImportRequest(previous.Key, previous.Parameters)
	req.Mode = Ptr(ImportModeApply)
	plan, err := c.Billing.Catalog.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Template.Version = Ptr(plan.Template.Version)
	req.DryRun = Ptr(false)
	if _, err := c.Billing.Catalog.Import(ctx, req); err != nil {
		t.Fatal(err)
	}

	calls := f.Calls()
	if len(calls) != 4 || calls[0].Path != "/v1/billing/catalog/templates/ai_credits_starter/versions/2026-11" ||
		calls[1].Path != "/v1/billing/catalog/templates/ai_credits_starter/imports" || calls[1].Query != "limit=2&page=1" {
		t.Fatalf("calls %+v", calls)
	}
	var apply map[string]any
	_ = json.Unmarshal([]byte(calls[3].Body), &apply)
	want := map[string]any{"template": map[string]any{"key": "ai_credits_starter", "version": "2026-12", "parameters": previous.Parameters}, "mode": "apply", "dry_run": false}
	if !reflect.DeepEqual(apply, want) {
		t.Errorf("the update sent %s", calls[3].Body)
	}
}

// effective_at_before_rates matches its own sentinel beside 422's, and only
// at 422.
func TestAnEffectiveAtBeforeRatesIsItsOwnError(t *testing.T) {
	const gap = "2026-11-20T00:00:00Z is earlier than the document's rates the import would append: rate card acme_ai_usd, " +
		"product acme_llm_tokens, from 2026-12-01T00:00:00Z. The rates in force would end at effective_at and nothing would price " +
		"those series until the document's start; use an effective_at at or after 2026-12-01T00:00:00Z"
	refusal := map[string]any{"error": map[string]any{
		"type": "validation_error", "code": "effective_at_before_rates", "param": "effective_at", "message": "effective_at: " + gap,
		"details": []any{map[string]any{"field": "effective_at", "message": gap}},
	}}
	f := newFakeAPI(t, func(w http.ResponseWriter, _ *http.Request, n int) {
		status := http.StatusUnprocessableEntity
		if n > 1 {
			status = http.StatusConflict
		}
		writeJSON(w, status, refusal)
	})
	c := newTestClient(t, f, Config{})
	ctx := context.Background()

	req := TemplateImportRequest(TemplateAICreditsStarter, nil)
	req.Template.Version = Ptr("2026-12")
	req.Mode = Ptr(ImportModeApply)
	req.EffectiveAt = Ptr("2026-11-20T00:00:00Z")
	_, err := c.Billing.Catalog.Import(ctx, req)
	var apiErr *APIError
	if !errors.Is(err, ErrEffectiveAtBeforeRates) || !errors.Is(err, ErrUnprocessable) || !errors.As(err, &apiErr) ||
		apiErr.Param != "effective_at" || !strings.Contains(apiErr.Message, "at or after 2026-12-01T00:00:00Z") {
		t.Errorf("effective_at_before_rates: %v", err)
	}
	if _, err := c.Billing.Catalog.Import(ctx, req); errors.Is(err, ErrEffectiveAtBeforeRates) || !errors.Is(err, ErrConflict) {
		t.Errorf("the code at 409: %v", err)
	}
}
