package serverauth

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pontivehq/pontive-go/internal/testissuer"
)

func browserFixture(t *testing.T) (*testissuer.Issuer, *Auth, *testissuer.LogBuffer) {
	t.Helper()
	t.Setenv("PONTIVE_CLIENT_SECRET", "")
	is := testissuer.New(t)
	is.UserInfo = map[string]any{"sub": "user_someone_else", "email": "alice@example.com", "name": "Alice"}
	logs := &testissuer.LogBuffer{}
	auth, err := New(Config{Issuer: is.URL, ClientID: clientID, Logger: slog.New(slog.NewTextHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return is, auth, logs
}

func TestBrowserModeReadsTheAccessCookie(t *testing.T) {
	is, auth, logs := browserFixture(t)
	token := is.AccessToken(clientID, testissuer.Claims{"org_id": "org_1", "roles": []string{"member"}, "sid": "sess_9"})
	for range 2 {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Cookie", AccessCookie+"="+token)
		s := auth.GetSession(r)
		if s == nil || s.User.ID != "user_alice" || s.User.Email != "alice@example.com" || s.SessionID != "sess_9" ||
			s.Organization == nil || s.Organization.ID != "org_1" {
			t.Fatalf("session %+v, logs %s", s, logs.String())
		}
	}
	if is.UserInfoCalls.Load() != 1 {
		t.Fatalf("userinfo called %d times for one token", is.UserInfoCalls.Load())
	}

	// A token for another audience is refused.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Cookie", AccessCookie+"="+is.AccessToken("app_other", nil))
	if auth.GetSession(r) != nil {
		t.Fatal("another app's token read as a session")
	}
}

func TestBrowserModeAcceptsATokenForItsAPI(t *testing.T) {
	t.Setenv("PONTIVE_CLIENT_SECRET", "")
	is := testissuer.New(t)
	auth, err := New(Config{Issuer: is.URL, ClientID: clientID, API: &API{Resource: "api://acme", Scopes: []string{"read"}}})
	if err != nil {
		t.Fatal(err)
	}
	session := func(aud string) *Session {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Cookie", AccessCookie+"="+is.AccessToken(aud, nil))
		return auth.GetSession(r)
	}
	if session("api://acme") == nil {
		t.Fatal("a token for the app's API was refused")
	}
	if session("api://other") != nil {
		t.Fatal("a token for another API read as a session")
	}
}

func TestBrowserModeHandshake(t *testing.T) {
	is, auth, logs := browserFixture(t)
	expired := is.AccessToken(clientID, testissuer.Claims{"exp": time.Now().Add(-time.Minute).Unix()})
	h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("page")) }))
	req := func(mode string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/reports?y=1", nil)
		r.Header.Set("Cookie", AccessCookie+"="+expired+"; "+SessionHintCookie+"=1")
		r.Header.Set("Sec-Fetch-Mode", mode)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	rec := req("navigate")
	want := "/__pontive/oauth2/session?client_id=app_123&return_to=%2Freports%3Fy%3D1"
	if rec.Code != 302 || rec.Header().Get("Location") != want {
		t.Fatalf("navigation: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := req("cors"); rec.Code != 200 || rec.Body.String() != "page" {
		t.Fatalf("fetch: %d", rec.Code)
	}
	if strings.Contains(logs.String(), "refused") {
		t.Fatalf("an expired token warned: %s", logs.String())
	}

	sw := httptest.NewRecorder()
	h.ServeHTTP(sw, httptest.NewRequest(http.MethodGet, auth.SwitchOrganizationPath("org_2", "/x"), nil))
	if sw.Header().Get("Location") != "/__pontive/oauth2/session?client_id=app_123&organization_id=org_2&return_to=%2Fx" {
		t.Fatalf("switch: %q", sw.Header().Get("Location"))
	}
	if rec := httptest.NewRecorder(); true {
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
		if rec.Body.String() != "page" {
			t.Fatal("browser mode served a login route")
		}
	}
}
