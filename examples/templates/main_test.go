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

// fakeAPI is the management API's catalog templates and import.
type fakeAPI struct {
	mu      sync.Mutex
	renders []map[string]any
	imports []map[string]any
}

var document = map[string]any{
	"pontive_document": "billing-catalog/v1", "template": map[string]any{"key": "ai_credits_starter", "version": "2026-12"},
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
				"object": "catalog_template", "key": "ai_credits_starter", "version": "2026-12", "name": "AI credits starter", "versions": []any{"2026-12"},
				"parameters": []any{map[string]any{"key": "currency", "type": "currency", "default_value": "USD", "description": "The rate card's currency"}},
			}},
		})
	case "/v1/billing/catalog/templates/ai_credits_starter/render":
		f.renders = append(f.renders, body)
		if params, _ := body["parameters"].(map[string]any); params["markup"] == "-1" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"code": "template_parameters_invalid", "message": "invalid parameters",
				"details": []any{map[string]any{"field": "parameters.markup", "message": "must be at least 0"}},
			}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"document": document})
	case "/v1/billing/catalog/import":
		f.imports = append(f.imports, body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "catalog_import_plan", "dry_run": body["dry_run"],
			"created": []any{map[string]any{"kind": "pricing_unit", "key": "ai_credits"}, map[string]any{"kind": "package", "key": "ai_team"}},
			"changed": []any{}, "unchanged": []any{}, "absent": []any{}, "conflicts": []any{},
		})
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "template_not_found", "message": "no such template"}})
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

func TestARenderIsPlannedThenImportedCreateOnly(t *testing.T) {
	f := &fakeAPI{}
	out, err := runWith(t, f, "-p", "currency=EUR", "-p", "key_prefix=ai", "-p", `providers=["anthropic"]`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "create package ai_team") || !strings.Contains(out, "a dry run") {
		t.Fatalf("%s", out)
	}
	out, err = runWith(t, f, "-p", "currency=EUR", "-apply")
	if err != nil || !strings.Contains(out, "imported 2 objects") {
		t.Fatalf("%s, %v", out, err)
	}

	want := map[string]any{"currency": "EUR", "key_prefix": "ai", "providers": []any{"anthropic"}}
	if got := f.renders[0]["parameters"]; !reflect.DeepEqual(got, want) {
		t.Errorf("render parameters %v, want %v", got, want)
	}
	for i, dry := range []bool{true, false} {
		want := map[string]any{"document": document, "mode": "create_only", "dry_run": dry}
		if !reflect.DeepEqual(f.imports[i], want) {
			t.Errorf("import %d sent %v, want %v", i, f.imports[i], want)
		}
	}
}

func TestARefusedRenderSaysWhy(t *testing.T) {
	out, err := runWith(t, &fakeAPI{}, "-p", "markup=-1")
	if !errors.Is(err, management.ErrTemplateParametersInvalid) || !strings.Contains(out, "parameters.markup: must be at least 0") {
		t.Fatalf("%s, %v", out, err)
	}
	_, err = runWith(t, &fakeAPI{}, "-template", "nope")
	if err == nil || !strings.Contains(err.Error(), "no template nope") {
		t.Fatalf("an unknown template: %v", err)
	}
}
