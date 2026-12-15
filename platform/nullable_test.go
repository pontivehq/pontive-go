package platform_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/platform"
)

// A PATCH tells a field left out from a null: the first keeps the
// description, the second clears it.
func TestNullableSendsNullOrLeavesTheFieldOut(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "secret_key", "id": "key_1"})
	}))
	t.Cleanup(srv.Close)
	client, err := platform.New(platform.Config{Credential: pontive.SecretKey("pontive_wsk_abc"), URL: srv.URL + "/v1", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []platform.UpdateSecretKeyRequest{
		{Name: platform.Ptr("ci")},
		{Description: platform.Null[string]()},
		{Description: platform.Value("deploys")},
	} {
		if _, err := client.Instances.UpdateSecretKey(context.Background(), "ins_1", "key_1", &body); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{`{"name":"ci"}`, `{"description":null}`, `{"description":"deploys"}`}
	for i, w := range want {
		if bodies[i] != w {
			t.Errorf("sent %s, want %s", bodies[i], w)
		}
	}

	var null platform.UpdateSecretKeyRequest
	if err := json.Unmarshal([]byte(`{"description":null}`), &null); err != nil || !null.Description.IsNull() {
		t.Errorf("null reads as %+v, %v", null.Description, err)
	}
}
