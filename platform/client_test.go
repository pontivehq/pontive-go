package platform_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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
		case r.Method == http.MethodPost && r.URL.Path == "/v1/instances/ins_1/secret-keys":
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

	key, err := client.Instances.CreateSecretKey(ctx, "ins_1", &platform.CreateSecretKeyRequest{Name: platform.Ptr("ci"), Role: platform.Ptr("developer")})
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

// A project's upgrade to b2b: the preview's figures and token, the upgrade
// taking the token back, and each of its 409s matched by its own sentinel
// (pontive-spec 54 §5.7, D14).
func TestProjectUpgrade(t *testing.T) {
	var refusal string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/proj_1/upgrade/preview":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "project_upgrade_preview", "project_id": "proj_1", "plan": "pro", "irreversible": true,
				"charges": map[string]any{
					"currency": "USD", "b2b_project": "90.00", "b2b_project_prorated": "45.00",
					"b2b_project_prorated_until": "2027-01-01T00:00:00Z", "b2b_project_recurring": "90.00",
				},
				"token": "1765790400.abc", "expires_at": "2026-12-15T09:45:00Z",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/proj_1/upgrade":
			_ = json.NewDecoder(r.Body).Decode(&body)
			if refusal != "" {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": "conflict_error", "code": refusal, "message": "no"}})

				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "project", "id": "proj_1", "tenancy_mode": "b2b"})
		}
	}))
	t.Cleanup(srv.Close)

	client, err := platform.New(platform.Config{Credential: pontive.SecretKey("pontive_wsk_abc"), URL: srv.URL + "/v1", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	preview, err := client.Projects.PreviewUpgrade(ctx, "proj_1")
	if err != nil || preview.Token != "1765790400.abc" || preview.Charges == nil ||
		preview.Charges.B2bProjectProrated != "45.00" || preview.Charges.B2bProjectRecurring != "90.00" {
		t.Fatalf("PreviewUpgrade %+v, %v", preview, err)
	}

	project, err := client.Projects.Upgrade(ctx, "proj_1", &platform.UpgradeProjectRequest{Token: platform.Ptr(preview.Token)})
	if err != nil || project.TenancyMode != "b2b" || body["token"] != preview.Token {
		t.Fatalf("Upgrade %+v, %v, sent %v", project, err, body)
	}

	sentinels := map[string]error{
		platform.CodePreviewStale:              platform.ErrPreviewStale,
		platform.CodeOrganizationLimitExceeded: platform.ErrOrganizationLimitExceeded,
		platform.CodeTenancyModeB2B:            platform.ErrTenancyModeB2B,
	}
	for code, want := range sentinels {
		refusal = code

		_, err := client.Projects.Upgrade(ctx, "proj_1", &platform.UpgradeProjectRequest{Token: platform.Ptr(preview.Token)})
		if !errors.Is(err, want) || !errors.Is(err, platform.ErrConflict) {
			t.Errorf("%s: %v is not %v", code, err, want)
		}

		for other, sentinel := range sentinels {
			if other != code && errors.Is(err, sentinel) {
				t.Errorf("%s also matches %v", code, sentinel)
			}
		}
	}
}

func TestEveryOnResponseIsCalledWithTheBodyFromItsStart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"w3"`)
		_, _ = w.Write([]byte(`{"id":"ws_1","name":"Acme","added_later":true}`))
	}))
	t.Cleanup(srv.Close)
	client, err := platform.New(platform.Config{Credential: pontive.SecretKey("pontive_wsk_abc"), URL: srv.URL + "/v1", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	var etag string
	var bodies []string
	read := func(r *http.Response) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
	}
	ws, err := client.Workspaces.Get(context.Background(), "ws_1",
		platform.OnResponse(func(r *http.Response) { etag = r.Header.Get("ETag") }),
		platform.OnResponse(read), platform.OnResponse(read))
	if err != nil || ws.ID != "ws_1" || etag != `"w3"` {
		t.Fatalf("workspace %+v etag %q err %v", ws, etag, err)
	}
	if len(bodies) != 2 || bodies[0] != bodies[1] || bodies[0] != `{"id":"ws_1","name":"Acme","added_later":true}` {
		t.Errorf("bodies %q", bodies)
	}
}
