package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pontivehq/pontive-go/internal/testissuer"
	"github.com/pontivehq/pontive-go/resourceserver"
)

func TestChiRouter(t *testing.T) {
	is := testissuer.New(t)
	rs, err := resourceserver.New(resourceserver.Config{
		Issuers: []string{is.URL}, Resource: "http://localhost:8080", Scopes: resourceserver.ScopeKeys("notes:read", "notes:write"),
	})
	if err != nil {
		t.Fatal(err)
	}
	h := router(rs)
	do := func(method, path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	reader := is.AccessToken("http://localhost:8080", testissuer.Claims{"scope": "notes:read", "org_id": "org_1"})
	if rec := do(http.MethodGet, "/notes", reader); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"org":"org_1"`) {
		t.Fatalf("read: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/notes", ""); rec.Code != 401 {
		t.Fatalf("no token: %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/notes", reader); rec.Code != 403 || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "insufficient_scope") {
		t.Fatalf("scope: %d", rec.Code)
	}
	writer := is.AccessToken("http://localhost:8080", testissuer.Claims{"scope": "notes:write", "roles": []string{"viewer"}})
	if rec := do(http.MethodPost, "/notes", writer); rec.Code != 403 || !strings.Contains(rec.Body.String(), "insufficient_permission") {
		t.Fatalf("role: %d", rec.Code)
	}
	editor := is.AccessToken("http://localhost:8080", testissuer.Claims{"scope": "notes:write", "roles": []string{"editor"}})
	if rec := do(http.MethodPost, "/notes", editor); rec.Code != 201 {
		t.Fatalf("editor: %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/.well-known/oauth-protected-resource", ""); rec.Code != 200 {
		t.Fatalf("metadata: %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/health", ""); rec.Code != 200 {
		t.Fatalf("health: %d", rec.Code)
	}
}
