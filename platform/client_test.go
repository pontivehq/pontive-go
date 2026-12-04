package platform_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/platform"
)

func TestWorkspaceKeyAndRoutes(t *testing.T) {
	var got []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/instances/inst_1/secret-keys":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "secret_key", "id": "key_1", "value": "pontive_sk_sandbox_us_x"})
		case r.URL.Path == "/v1/workspaces/ws_1":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": "forbidden", "code": "credential_refused", "message": "no"}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "proj_1", "name": "Live"})
		}
	}))
	t.Cleanup(srv.Close)

	client, err := platform.New(platform.Config{Credential: pontive.SecretKey("pontive_wsk_abc"), URL: srv.URL + "/v1", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	if _, err := client.Projects.Get(ctx, "proj_1"); err != nil {
		t.Fatal(err)
	}

	if got[0].URL.Path != "/v1/projects/proj_1" || got[0].Header.Get("Authorization") != "Bearer pontive_wsk_abc" {
		t.Fatalf("request %s %v", got[0].URL, got[0].Header)
	}

	key, err := client.Instances.CreateSecretKey(ctx, "inst_1", &platform.CreateSecretKeyRequest{Name: platform.Ptr("ci"), Role: platform.Ptr("developer")})
	if err != nil || key.Value != "pontive_sk_sandbox_us_x" {
		t.Fatalf("CreateSecretKey %+v, %v", key, err)
	}

	_, err = client.Workspaces.Get(ctx, "ws_1")

	var apiErr *platform.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || !errors.Is(err, platform.ErrForbidden) {
		t.Fatalf("refusal %v", err)
	}
}

func TestConfig(t *testing.T) {
	t.Setenv(platform.EnvWorkspaceKey, "")
	t.Setenv(platform.EnvAccessToken, "")

	if _, err := platform.New(platform.Config{}); !errors.Is(err, platform.ErrInvalidConfig) {
		t.Fatalf("no credential: %v", err)
	}

	if _, err := platform.New(platform.Config{Credential: pontive.ClientCredentials{ClientID: "a", ClientSecret: "b"}}); !errors.Is(err, platform.ErrInvalidConfig) {
		t.Fatalf("client credentials: %v", err)
	}

	t.Setenv(platform.EnvAccessToken, "pontive_pat_xyz")

	if _, err := platform.New(platform.Config{}); err != nil {
		t.Fatalf("a personal access token from the environment: %v", err)
	}
}
