package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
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
		case "/v1/billing/catalog/templates/ai_credits_starter/render":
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

	rendered, err := c.Billing.Catalog.Templates.Render(ctx, TemplateAICreditsStarter, &RenderCatalogTemplateRequest{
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
	if _, err := c.Billing.Catalog.Templates.Render(ctx, TemplateAICreditsStarter, nil); err != nil {
		t.Fatal(err)
	}
	if body := f.Calls()[0].Body; body != "" {
		t.Errorf("a render with no request sent %q", body)
	}

	_, err := c.Billing.Catalog.Templates.Render(ctx, "nope", nil)
	if !errors.Is(err, ErrTemplateNotFound) || !errors.Is(err, ErrNotFound) || errors.Is(err, ErrTemplateParametersInvalid) {
		t.Errorf("an unknown template: %v", err)
	}
	_, err = c.Billing.Catalog.Templates.Render(ctx, TemplateAICreditsStarter, &RenderCatalogTemplateRequest{Parameters: map[string]any{"markup": "-1"}})
	var apiErr *APIError
	if !errors.Is(err, ErrTemplateParametersInvalid) || !errors.Is(err, ErrUnprocessable) || !errors.As(err, &apiErr) ||
		len(apiErr.Details) != 1 || apiErr.Details[0].Field != "parameters.markup" {
		t.Errorf("an invalid parameter: %v", err)
	}
}
