package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/management"
)

// fakeAPI is the management API's catalog templates, their imports and the
// import by reference.
type fakeAPI struct {
	mu      sync.Mutex
	imports []map[string]any
}

// record is billing's newest record of an ai_credits_starter import under the
// key prefix ai.
var record = map[string]any{
	"object": "catalog_template_import", "key": "ai_credits_starter", "version": "2026-11", "key_prefix": "ai",
	"parameters": map[string]any{"currency": "EUR", "key_prefix": "ai", "markup": "0.45"},
	"mode":       "create_only", "source": "template", "effective_at": "2026-11-02T00:00:00Z", "created_at": "2026-11-02T00:00:00Z",
	"actor": map[string]any{"type": "user", "id": "user_1"},
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	w.Header().Set("Content-Type", "application/json")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/billing/catalog/templates":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list", "pagination": map[string]any{"page": 1, "total_pages": 1},
			"data": []any{map[string]any{
				"object": "catalog_template", "key": "ai_credits_starter", "version": "2026-12", "name": "AI credits starter", "versions": []any{"2026-11", "2026-12"},
				"parameters": []any{map[string]any{"key": "currency", "type": "currency", "default_value": "USD", "description": "The rate card's currency"}},
			}},
		})
	case "/v1/billing/catalog/templates/ai_credits_starter/imports":
		other := map[string]any{"object": "catalog_template_import", "key": "ai_credits_starter", "version": "2026-12", "key_prefix": nil, "parameters": map[string]any{}}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list", "data": []any{other, record}, "pagination": map[string]any{"page": 1, "total_pages": 1},
		})
	case "/v1/billing/catalog/import":
		f.imports = append(f.imports, body)
		template, _ := body["template"].(map[string]any)
		if template["key"] != "ai_credits_starter" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "template_not_found", "message": "no such template"}})
			return
		}
		params, _ := template["parameters"].(map[string]any)
		if params["markup"] == "-1" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"code": "template_parameters_invalid", "message": "invalid parameters", "param": "template.parameters.markup",
				"details": []any{map[string]any{"field": "template.parameters.markup", "message": "must be at least 0"}},
			}})
			return
		}
		version, _ := template["version"].(string)
		if version == "" {
			version = "2026-12"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "catalog_import_plan", "dry_run": body["dry_run"] != false,
			"created": []any{map[string]any{"kind": "pricing_unit", "key": "ai_credits"}, map[string]any{"kind": "package", "key": "ai_team"}},
			"changed": []any{}, "unchanged": []any{}, "absent": []any{}, "conflicts": []any{},
			"template": map[string]any{"key": "ai_credits_starter", "version": version, "parameters": params},
		})
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "route_not_found", "message": "no such route"}})
	}
}

func runWith(t *testing.T, f *fakeAPI, args ...string) (string, error) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	var out bytes.Buffer
	err := run(context.Background(), args, &out, management.Config{
		Credential: pontive.SecretKey("pontive_sk_us_test"), ManagementURL: srv.URL + "/v1",
	})
	return out.String(), err
}

func TestTheTemplatesAreListed(t *testing.T) {
	out, err := runWith(t, &fakeAPI{}, "-list")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ai_credits_starter 2026-12: AI credits starter") || !strings.Contains(out, "currency currency, default USD") {
		t.Fatalf("%s", out)
	}
}

func TestATemplateIsPlannedThenAppliedByReference(t *testing.T) {
	f := &fakeAPI{}
	out, err := runWith(t, f, "-p", "currency=EUR", "-p", "key_prefix=ai", "-p", `providers=["anthropic"]`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "create package ai_team") || !strings.Contains(out, "a dry run of 2026-12") {
		t.Fatalf("%s", out)
	}
	out, err = runWith(t, f, "-p", "currency=EUR", "-apply")
	if err != nil || !strings.Contains(out, "imported 2026-12: 2 created, 0 changed") {
		t.Fatalf("%s, %v", out, err)
	}

	given := map[string]any{"currency": "EUR", "key_prefix": "ai", "providers": []any{"anthropic"}}
	eur := map[string]any{"currency": "EUR"}
	for i, want := range []map[string]any{
		{"template": map[string]any{"key": "ai_credits_starter", "parameters": given}, "mode": "create_only"},
		{"template": map[string]any{"key": "ai_credits_starter", "parameters": eur}, "mode": "create_only"},
		// The apply names the version the dry run rendered.
		{"template": map[string]any{"key": "ai_credits_starter", "version": "2026-12", "parameters": eur}, "mode": "create_only", "dry_run": false},
	} {
		if !reflect.DeepEqual(f.imports[i], want) {
			t.Errorf("import %d sent %v, want %v", i, f.imports[i], want)
		}
	}
}

func TestAnUpdateKeepsTheNewestImportsParameters(t *testing.T) {
	f := &fakeAPI{}
	out, err := runWith(t, f, "-p", "key_prefix=ai", "-p", "seat_price=30", "-update", "-apply")
	if err != nil || !strings.Contains(out, "updating the create_only import of ai_credits_starter 2026-11") || !strings.Contains(out, "imported 2026-12") {
		t.Fatalf("%s, %v", out, err)
	}
	// The record's parameters, with the one given over them, applied.
	params := map[string]any{"currency": "EUR", "key_prefix": "ai", "markup": "0.45", "seat_price": "30"}
	if want := map[string]any{"template": map[string]any{"key": "ai_credits_starter", "version": "2026-12", "parameters": params}, "mode": "apply", "dry_run": false}; !reflect.DeepEqual(f.imports[1], want) {
		t.Errorf("the update sent %v, want %v", f.imports[1], want)
	}

	if _, err := runWith(t, &fakeAPI{}, "-p", "key_prefix=other", "-update"); err == nil || !strings.Contains(err.Error(), `no import of ai_credits_starter with key prefix "other"`) {
		t.Fatalf("an update with no earlier import: %v", err)
	}
}

func TestARefusedImportSaysWhy(t *testing.T) {
	out, err := runWith(t, &fakeAPI{}, "-p", "markup=-1")
	if !errors.Is(err, management.ErrTemplateParametersInvalid) || !strings.Contains(out, "template.parameters.markup: must be at least 0") {
		t.Fatalf("%s, %v", out, err)
	}
	_, err = runWith(t, &fakeAPI{}, "-template", "nope")
	if err == nil || !strings.Contains(err.Error(), "no template nope") {
		t.Fatalf("an unknown template: %v", err)
	}
}
