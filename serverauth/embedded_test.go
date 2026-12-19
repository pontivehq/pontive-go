package serverauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pontivehq/pontive-go/internal/seal"
	"github.com/pontivehq/pontive-go/internal/testissuer"
)

// basic is the app's HTTP Basic credentials, as the token calls send them.
var basic = "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret))

const (
	flowCookie   = "__Host-pontive_authflow_session_signin=f1; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT"
	invalidState = appOrigin + "/api/auth/error?error=invalid_state"
)

// call is one request the issuer received.
type call struct {
	method string
	target string // path and query
	host   string
	header http.Header
	form   url.Values
	body   string
}

func record(r *http.Request) call {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	return call{method: r.Method, target: r.URL.RequestURI(), host: r.Host, header: r.Header.Clone(), form: form, body: string(body)}
}

// flowIssuer plays the issuer's pushed authorization request and revocation
// endpoints and its frontend API: a flow's start, and every other call.
type flowIssuer struct {
	is *testissuer.Issuer

	mu       sync.Mutex
	pushes   []call
	starts   []call
	upstream []call
	revokes  []call
	// parRefusal answers the push with this status and body.
	parStatus  int
	parRefusal map[string]any
	// refuseRequestURIs refuses this many starts in a row as identity-svc
	// refuses a spent request_uri.
	refuseRequestURIs int
	// startRefusal refuses a start for any other reason.
	startStatus  int
	startRefusal map[string]any
}

func newFlowIssuer(f *fixture) *flowIssuer {
	fi := &flowIssuer{is: f.is}
	f.is.PARHandler = func(w http.ResponseWriter, r *http.Request) {
		c := record(r)
		fi.mu.Lock()
		defer fi.mu.Unlock()
		fi.pushes = append(fi.pushes, c)
		if fi.parStatus != 0 {
			testissuer.TokenJSON(w, fi.parStatus, fi.parRefusal)
			return
		}
		testissuer.TokenJSON(w, http.StatusCreated, map[string]any{
			"request_uri": "urn:ietf:params:oauth:request_uri:r" + strconv.Itoa(len(fi.pushes)),
			"expires_in":  90,
		})
	}
	f.is.RevokeHandler = func(w http.ResponseWriter, r *http.Request) {
		c := record(r)
		fi.mu.Lock()
		fi.revokes = append(fi.revokes, c)
		fi.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}
	f.is.FrontendHandler = func(w http.ResponseWriter, r *http.Request) {
		c := record(r)
		fi.mu.Lock()
		defer fi.mu.Unlock()
		if r.Method == http.MethodPost && flowStartPath.MatchString(r.URL.Path) {
			fi.starts = append(fi.starts, c)
			switch {
			case fi.refuseRequestURIs > 0:
				fi.refuseRequestURIs--
				testissuer.TokenJSON(w, http.StatusBadRequest, map[string]any{
					"error": map[string]any{"code": "invalid_request", "message": "invalid_request_uri: the request_uri was spent"},
				})
			case fi.startStatus != 0:
				testissuer.TokenJSON(w, fi.startStatus, fi.startRefusal)
			default:
				w.Header().Add("Set-Cookie", flowCookie)
				testissuer.TokenJSON(w, http.StatusCreated, map[string]any{"state": "signin-view"})
			}
			return
		}
		fi.upstream = append(fi.upstream, c)
		if r.URL.Path == "/v1/frontend/moved" {
			w.Header().Set("Location", "/v1/frontend/elsewhere")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Add("Set-Cookie", "__Host-pontive_flow=f2; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT")
		w.Header().Add("Set-Cookie", "__Host-pontive_flow_hint=1; Path=/; Secure")
		testissuer.TokenJSON(w, http.StatusCreated, map[string]any{"ok": true})
	}
	return fi
}

func (fi *flowIssuer) set(fn func(fi *flowIssuer)) {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	fn(fi)
}

func (fi *flowIssuer) calls() (pushes, starts, upstream, revokes []call) {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	return slices.Clone(fi.pushes), slices.Clone(fi.starts), slices.Clone(fi.upstream), slices.Clone(fi.revokes)
}

func (fi *flowIssuer) lastPush(t *testing.T) url.Values {
	t.Helper()
	pushes, _, _, _ := fi.calls()
	if len(pushes) == 0 {
		t.Fatal("nothing was pushed")
	}
	return pushes[len(pushes)-1].form
}

func (b *browser) post(target, body string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if c := b.cookieHeader(); c != "" {
		r.Header.Set("Cookie", c)
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	return b.do(r)
}

const startPath = "/api/auth/v1/frontend/authflows/signin/start"

// start is the page's same-origin start of a flow, through the SDK's route:
// one request (pontive-spec 52 §14.2).
func (f *fixture) start(asked map[string]any, header ...string) *httptest.ResponseRecorder {
	body := map[string]any{"app_id": clientID, "flow_id": "f1"}
	if asked != nil {
		body["authorization_request"] = asked
	}
	raw, _ := json.Marshal(body)
	if header == nil {
		header = []string{"Sec-Fetch-Site", "same-origin"}
	}
	return f.b.post(startPath, string(raw), append([]string{"Content-Type", "application/json"}, header...)...)
}

// complete has the issuer finish a sign-in whose authorization request
// carried pushed (or authorize's query), and runs its callback.
func (f *fixture) complete(pushed url.Values, extra string) *httptest.ResponseRecorder {
	code := "code_" + pushed.Get("state")[:8]
	f.ts.set(func(ts *tokenServer) {
		ts.challenges[code] = pushed.Get("code_challenge")
		ts.nonces[code] = pushed.Get("nonce")
	})
	return f.b.get("/api/auth/callback?code=" + code + "&state=" + url.QueryEscape(pushed.Get("state")) + extra)
}

// signInEmbedded starts a flow on the app's page, and the flow completes at
// the issuer, which sends the page to the callback with the code.
func (f *fixture) signInEmbedded(t *testing.T, fi *flowIssuer, asked map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	if rec := f.start(asked); rec.Code != http.StatusCreated {
		t.Fatalf("start: %d %s %s", rec.Code, rec.Body.String(), f.logs.String())
	}
	return f.complete(fi.lastPush(t), "&iss="+url.QueryEscape(f.is.URL))
}

func (f *fixture) stored(t *testing.T) storedSession {
	t.Helper()
	var stored storedSession
	if !seal.Unseal(f.b.cookies["pontive_session"], sessionSecret, &stored, f.clock.Now()) {
		t.Fatal("no session cookie")
	}
	return stored
}

func TestEmbeddedSignIn(t *testing.T) {
	t.Run("pushes the app's API as the resource when it signs in for one", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.API = &API{Resource: "api://acme", Scopes: []string{"read"}} })
		fi := newFlowIssuer(f)
		f.start(map[string]any{"return_to": "/projects"})
		pushed := fi.lastPush(t)
		if pushed.Get("resource") != "api://acme" || pushed.Get("scope") != DefaultScopes+" read" {
			t.Fatalf("pushed: %v", pushed)
		}
	})

	t.Run("pushes the authorization request with the secret and starts the flow bound to it", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		f.b.cookies["pontive_session"] = "s0"
		f.b.cookies["__Host-pontive_authflow_session_signin"] = "f0"
		rec := f.start(map[string]any{"return_to": "/projects", "organization_id": "org_1", "login_hint": "jane@acme.test", "invite_token": "inv_1"})

		// The auth server's answer, as it gave it.
		if rec.Code != http.StatusCreated || strings.TrimSpace(rec.Body.String()) != `{"state":"signin-view"}` {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}

		pushes, starts, _, _ := fi.calls()
		if len(pushes) != 1 || pushes[0].header.Get("Authorization") != basic {
			t.Fatalf("pushes: %+v", pushes)
		}
		form := pushes[0].form
		for key, want := range map[string]string{
			"response_type":         "code",
			"client_id":             clientID,
			"redirect_uri":          appOrigin + "/api/auth/callback",
			"scope":                 DefaultScopes,
			"code_challenge_method": "S256",
			"organization_id":       "org_1",
			"login_hint":            "jane@acme.test",
			"invite_token":          "inv_1",
			// Where this route forwards the frontend API: the flow's emailed links land there.
			"auth_base_url": appOrigin + "/api/auth",
		} {
			if form.Get(key) != want {
				t.Errorf("pushed %s = %q, want %q", key, form.Get(key), want)
			}
		}
		for _, key := range []string{"state", "nonce", "code_challenge"} {
			if form.Get(key) == "" {
				t.Errorf("pushed no %s", key)
			}
		}
		// The verifier stays on the server, sealed in the transaction cookie.
		if form.Has("code_verifier") {
			t.Error("the verifier was pushed")
		}

		// The start, sent on bound to the request: the page's values out, request_uri in.
		if len(starts) != 1 || starts[0].target != "/v1/frontend/authflows/signin/start" {
			t.Fatalf("starts: %+v", starts)
		}
		var sent map[string]any
		_ = json.Unmarshal([]byte(starts[0].body), &sent)
		if !reflect.DeepEqual(sent, map[string]any{"app_id": clientID, "flow_id": "f1", "request_uri": "urn:ietf:params:oauth:request_uri:r1"}) {
			t.Fatalf("start sent: %v", sent)
		}
		// By the forwarder's rules: the flow cookie goes, the app's own session does not.
		if got := starts[0].header.Get("Cookie"); got != "__Host-pontive_authflow_session_signin=f0" {
			t.Fatalf("start's cookie: %q", got)
		}

		// The flow cookie the auth server set, untouched, and the sign-in's transaction.
		cookies := rec.Result().Header.Values("Set-Cookie")
		if len(cookies) != 2 || cookies[0] != flowCookie ||
			!strings.HasPrefix(cookies[1], "pontive_session_tx=") || !strings.Contains(cookies[1], "HttpOnly") {
			t.Fatalf("cookies: %q", cookies)
		}
	})

	t.Run("pushes exactly what the hosted sign-in's authorization URL carries, plus auth_base_url", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		hosted := f.b.get("/api/auth/login?organization_id=org_1&login_hint=jane%40acme.test&invite_token=inv_1")
		authorize, _ := url.Parse(hosted.Header().Get("Location"))
		sent := authorize.Query()

		f.start(map[string]any{"organization_id": "org_1", "login_hint": "jane@acme.test", "invite_token": "inv_1"})
		pushed := fi.lastPush(t)

		want := append(slices.Sorted(func(yield func(string) bool) {
			for k := range sent {
				if !yield(k) {
					return
				}
			}
		}), "auth_base_url")
		slices.Sort(want)
		got := slices.Sorted(func(yield func(string) bool) {
			for k := range pushed {
				if !yield(k) {
					return
				}
			}
		})
		if !slices.Contains(want, "invite_token") || !slices.Equal(got, want) {
			t.Fatalf("pushed %v, the hosted sign-in sent %v", got, want)
		}
		for _, key := range []string{"response_type", "client_id", "redirect_uri", "scope", "code_challenge_method", "organization_id", "login_hint", "invite_token"} {
			if pushed.Get(key) != sent.Get(key) {
				t.Errorf("%s: pushed %q, hosted %q", key, pushed.Get(key), sent.Get(key))
			}
		}
	})

	t.Run("takes only the four strings from authorization_request, and nothing that would widen the request", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		f.start(map[string]any{"organization_id": "org_1", "return_to": 5, "scope": "openid admin", "redirect_uri": "https://evil.example/cb"})
		pushed := fi.lastPush(t)
		if pushed.Get("organization_id") != "org_1" || pushed.Get("scope") != DefaultScopes ||
			pushed.Get("redirect_uri") != appOrigin+"/api/auth/callback" {
			t.Fatalf("pushed: %v", pushed)
		}
	})

	t.Run("signs in through the callback, returning to return_to, and the session is the same as a hosted one", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		rec := f.signInEmbedded(t, fi, map[string]any{"return_to": "/projects"})
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != appOrigin+"/projects" {
			t.Fatalf("callback: %d %q %s", rec.Code, rec.Header().Get("Location"), f.logs.String())
		}
		if _, ok := f.b.cookies["pontive_session_tx"]; ok {
			t.Fatal("the transaction cookie outlived the callback")
		}
		s := f.auth.GetSession(f.b.request(http.MethodGet, "/"))
		if s == nil || s.User.ID != "user_alice" || s.SessionID != "sess_1" {
			t.Fatalf("session: %+v", s)
		}
		// Embedded is the SDK's, for logout: sealed, never the app's.
		if stored := f.stored(t); !stored.Embedded || stored.RefreshToken != "rt_0" {
			t.Fatalf("stored: %+v", stored)
		}
		hosted := newFixture(t)
		hosted.signIn(t, "/api/auth/login")
		if hosted.stored(t).Embedded {
			t.Fatal("a hosted sign-in was sealed as embedded")
		}
	})

	t.Run("falls back to AfterSignInPath, and never returns to another origin", func(t *testing.T) {
		for asked, want := range map[string]string{"": appOrigin + "/", "//evil.example/steal": appOrigin + "/", "/\\evil.example": appOrigin + "/"} {
			f := newFixture(t)
			fi := newFlowIssuer(f)
			var a map[string]any
			if asked != "" {
				a = map[string]any{"return_to": asked}
			}
			if got := f.signInEmbedded(t, fi, a).Header().Get("Location"); got != want {
				t.Errorf("return_to %q: %q", asked, got)
			}
		}
	})

	t.Run("lands a failed embedded sign-in on the sign-in page, where the widget says what went wrong", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		f.start(map[string]any{"return_to": "/projects"})
		rec := f.b.get("/api/auth/callback?error=access_denied&state=" + url.QueryEscape(fi.lastPush(t).Get("state")))
		if rec.Header().Get("Location") != appOrigin+"/login?error=access_denied" {
			t.Fatalf("issuer error: %q", rec.Header().Get("Location"))
		}

		f.start(nil)
		pushed := fi.lastPush(t)
		f.ts.set(func(ts *tokenServer) { ts.challenges["code_x"] = "not-the-challenge" })
		rec = f.b.get("/api/auth/callback?code=code_x&state=" + url.QueryEscape(pushed.Get("state")))
		if rec.Header().Get("Location") != appOrigin+"/login?error=exchange_failed" {
			t.Fatalf("refused code: %q", rec.Header().Get("Location"))
		}
	})

	t.Run("pushes once more when the start refuses its request_uri, and the flow is bound to the second", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		fi.set(func(fi *flowIssuer) { fi.refuseRequestURIs = 1 })
		rec := f.start(map[string]any{"return_to": "/projects"})
		if rec.Code != http.StatusCreated {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
		pushes, starts, _, _ := fi.calls()
		var uris []string
		for _, s := range starts {
			var body map[string]any
			_ = json.Unmarshal([]byte(s.body), &body)
			uris = append(uris, body["request_uri"].(string))
		}
		if len(pushes) != 2 || !slices.Equal(uris, []string{"urn:ietf:params:oauth:request_uri:r1", "urn:ietf:params:oauth:request_uri:r2"}) {
			t.Fatalf("pushes %d, starts %v", len(pushes), uris)
		}
		// The transaction is the second request's: its callback signs in.
		if got := f.complete(pushes[1].form, "").Header().Get("Location"); got != appOrigin+"/projects" {
			t.Fatalf("callback: %q %s", got, f.logs.String())
		}
	})

	t.Run("passes a second refusal on, with no transaction", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		fi.set(func(fi *flowIssuer) { fi.refuseRequestURIs = 2 })
		rec := f.start(map[string]any{})
		if rec.Code != http.StatusBadRequest ||
			strings.TrimSpace(rec.Body.String()) != `{"error":{"code":"invalid_request","message":"invalid_request_uri: the request_uri was spent"}}` {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
		pushes, starts, _, _ := fi.calls()
		if len(pushes) != 2 || len(starts) != 2 || len(rec.Result().Header.Values("Set-Cookie")) != 0 {
			t.Fatalf("pushes %d, starts %d, cookies %q", len(pushes), len(starts), rec.Result().Header.Values("Set-Cookie"))
		}
	})

	t.Run("passes any other refusal on as it came, pushing no more and setting no transaction", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		fi.set(func(fi *flowIssuer) {
			fi.startStatus = http.StatusForbidden
			fi.startRefusal = map[string]any{"error": map[string]any{"code": "origin_not_allowed", "message": "the origin is not allowed"}}
		})
		rec := f.start(map[string]any{})
		if rec.Code != http.StatusForbidden ||
			strings.TrimSpace(rec.Body.String()) != `{"error":{"code":"origin_not_allowed","message":"the origin is not allowed"}}` {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
		if pushes, _, _, _ := fi.calls(); len(pushes) != 1 || len(rec.Result().Header.Values("Set-Cookie")) != 0 {
			t.Fatalf("pushes %d, cookies %q", len(pushes), rec.Result().Header.Values("Set-Cookie"))
		}
	})

	t.Run("refuses a start that is not a JSON object, pushing nothing", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		for _, body := range []string{"not json", "[1]", "null", `{"a":1} {}`, ""} {
			if rec := f.b.post(startPath, body, "Sec-Fetch-Site", "same-origin"); rec.Code != http.StatusBadRequest {
				t.Errorf("%q: %d", body, rec.Code)
			}
		}
		if pushes, starts, _, _ := fi.calls(); len(pushes) != 0 || len(starts) != 0 {
			t.Fatalf("pushes %d, starts %d", len(pushes), len(starts))
		}
	})

	t.Run("accepts a matching Origin when the browser sends no Sec-Fetch-Site", func(t *testing.T) {
		f := newFixture(t)
		newFlowIssuer(f)
		if rec := f.start(map[string]any{}, "Origin", appOrigin); rec.Code != http.StatusCreated {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("refuses a request from another site, or one that says nothing, pushing and starting nothing", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		for _, header := range [][]string{
			{"Sec-Fetch-Site", "cross-site"},
			{"Sec-Fetch-Site", "same-site"},
			{"Sec-Fetch-Site", "none"},
			{"Sec-Fetch-Site", "cross-site", "Origin", appOrigin},
			{"Origin", "https://evil.example"},
			{},
		} {
			rec := f.start(map[string]any{}, header...)
			if rec.Code != http.StatusForbidden || len(rec.Result().Header.Values("Set-Cookie")) != 0 {
				t.Errorf("%v: %d", header, rec.Code)
			}
		}
		if pushes, starts, _, _ := fi.calls(); len(pushes) != 0 || len(starts) != 0 {
			t.Fatalf("pushes %d, starts %d", len(pushes), len(starts))
		}
	})

	t.Run("answers 501 with a clear error when the issuer offers no pushed authorization requests", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		f.is.NoPAR.Store(true)
		rec := f.start(map[string]any{})
		var body map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusNotImplemented || body["error"] != "par_unsupported" || len(rec.Result().Header.Values("Set-Cookie")) != 0 {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
		if _, starts, _, _ := fi.calls(); len(starts) != 0 {
			t.Fatal("a flow was started")
		}
	})

	t.Run("passes the issuer's refusal of the push on as a 502, starting nothing", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		fi.set(func(fi *flowIssuer) {
			fi.parStatus = http.StatusBadRequest
			fi.parRefusal = map[string]any{"error": "invalid_request", "error_description": "redirect_uri is not registered"}
		})
		rec := f.start(map[string]any{})
		if rec.Code != http.StatusBadGateway ||
			strings.TrimSpace(rec.Body.String()) != `{"error":"invalid_request","error_description":"redirect_uri is not registered"}` ||
			len(rec.Result().Header.Values("Set-Cookie")) != 0 {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
		if _, starts, _, _ := fi.calls(); len(starts) != 0 || !strings.Contains(f.logs.String(), "invalid_request") {
			t.Fatalf("starts %d, logs %s", len(starts), f.logs.String())
		}
	})

	t.Run("answers 502 server_error when the issuer can't be reached to push", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.HTTPClient = &http.Client{Transport: failing{"/oauth2/par"}} })
		newFlowIssuer(f)
		rec := f.start(map[string]any{})
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"error":"server_error"`) {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("is not offered on a builder preview, which signs in through the hosted preview callback", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.BaseURL = "https://abc.lovableproject.com" })
		fi := newFlowIssuer(f)
		rec := f.b.post(startPath, "{}", "Sec-Fetch-Site", "same-origin")
		if rec.Code != http.StatusNotImplemented || !strings.Contains(rec.Body.String(), `"error":"unsupported_on_preview"`) {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
		if pushes, _, _, _ := fi.calls(); len(pushes) != 0 {
			t.Fatal("pushed on a preview")
		}
	})

	t.Run("has no authorization-request route", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		rec := httptest.NewRecorder()
		f.auth.Handler().ServeHTTP(rec, f.b.request(http.MethodGet, "/api/auth/authorization-request", "Sec-Fetch-Site", "same-origin"))
		if pushes, _, _, _ := fi.calls(); rec.Code != http.StatusNotFound || len(pushes) != 0 {
			t.Fatalf("%d, pushes %d", rec.Code, len(pushes))
		}
	})

	t.Run("logs out by revoking the refresh token with the secret, without the end-session endpoint", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		f.signInEmbedded(t, fi, map[string]any{"return_to": "/projects"})
		rec := f.b.do(f.b.request(http.MethodPost, "/api/auth/logout"))
		if rec.Header().Get("Location") != appOrigin+"/" || len(f.b.cookies) != 1 {
			// Only the flow cookie the auth server set is left: it is not the SDK's.
			t.Fatalf("logout: %q %v", rec.Header().Get("Location"), keys(f.b.cookies))
		}
		_, _, _, revokes := fi.calls()
		if len(revokes) != 1 || revokes[0].header.Get("Authorization") != basic ||
			!reflect.DeepEqual(revokes[0].form, url.Values{"token": {"rt_0"}, "token_type_hint": {"refresh_token"}, "client_id": {clientID}}) {
			t.Fatalf("revokes: %+v", revokes)
		}
	})

	t.Run("revokes the rotated refresh token after a refresh", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		f.ts.set(func(ts *tokenServer) { ts.accessTTL = 30 })
		f.signInEmbedded(t, fi, map[string]any{})
		f.b.get("/projects")
		if !f.stored(t).Embedded {
			t.Fatal("a refresh lost embedded")
		}
		f.b.do(f.b.request(http.MethodPost, "/api/auth/logout"))
		if _, _, _, revokes := fi.calls(); len(revokes) != 1 || revokes[0].form.Get("token") != "rt_1" {
			t.Fatalf("revokes: %+v", revokes)
		}
	})

	t.Run("still signs out locally when the issuer can't be reached to revoke", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.HTTPClient = &http.Client{Transport: failing{"/oauth2/revoke"}} })
		fi := newFlowIssuer(f)
		f.signInEmbedded(t, fi, map[string]any{})
		rec := f.b.do(f.b.request(http.MethodPost, "/api/auth/logout"))
		if _, ok := f.b.cookies["pontive_session"]; rec.Header().Get("Location") != appOrigin+"/" || ok {
			t.Fatalf("logout: %q %v", rec.Header().Get("Location"), keys(f.b.cookies))
		}
		if !strings.Contains(f.logs.String(), "revoke") {
			t.Fatalf("logs: %s", f.logs.String())
		}
	})

	t.Run("leaves a hosted sign-in's logout as it was: the end-session endpoint, no revocation", func(t *testing.T) {
		f := newFixture(t)
		newFlowIssuer(f)
		f.signIn(t, "/api/auth/login")
		rec := f.b.do(f.b.request(http.MethodPost, "/api/auth/logout"))
		if !strings.HasPrefix(rec.Header().Get("Location"), f.is.URL+"/oauth2/logout?") || f.is.RevokeCalls.Load() != 0 {
			t.Fatalf("logout: %q, revokes %d", rec.Header().Get("Location"), f.is.RevokeCalls.Load())
		}
	})
}

// failing is a transport that cannot reach the paths under prefix.
type failing struct{ prefix string }

func (f failing) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasPrefix(r.URL.Path, f.prefix) {
		return nil, errors.New("connection refused")
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestFrontendAPI(t *testing.T) {
	serve := func(f *fixture, method, target, body string, header ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Add(header[i], header[i+1])
		}
		rec := httptest.NewRecorder()
		f.auth.Handler().ServeHTTP(rec, r)
		return rec
	}

	t.Run("forwards a request under {BasePath}/v1/frontend to the issuer, the app's own cookies left behind", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		rec := serve(f, http.MethodPost, "/api/auth/v1/frontend/authflows/signin/events?locale=de", `{"app_id":"app_123"}`,
			"Cookie", "pontive_session=s0; pontive_session.1=s1; pontive_session_tx=t; __Host-pontive_flow=f1; other=1; other=2",
			"Content-Type", "application/json",
			"Origin", appOrigin,
			"X-Forwarded-For", "203.0.113.9",
			"User-Agent", "Mozilla/5.0 (test)",
			"Connection", "keep-alive",
		)
		if rec.Code != http.StatusCreated || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Fatalf("forward: %d %s", rec.Code, rec.Body.String())
		}
		// Each cookie the auth server set comes back as it was set, Expires and all.
		if got := rec.Result().Header.Values("Set-Cookie"); !slices.Equal(got, []string{
			"__Host-pontive_flow=f2; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
			"__Host-pontive_flow_hint=1; Path=/; Secure",
		}) {
			t.Fatalf("Set-Cookie: %q", got)
		}

		pushes, _, upstream, _ := fi.calls()
		// Only a start is bound to an authorization request: this pushes nothing.
		if len(upstream) != 1 || len(pushes) != 0 {
			t.Fatalf("upstream %d, pushes %d", len(upstream), len(pushes))
		}
		sent := upstream[0]
		issuer, _ := url.Parse(f.is.URL)
		for name, want := range map[string]string{
			"Cookie":          "__Host-pontive_flow=f1; other=1; other=2",
			"Origin":          appOrigin,
			"User-Agent":      "Mozilla/5.0 (test)",
			"X-Forwarded-For": "203.0.113.9",
			// Where the browser thinks it is, and the scheme it used.
			"X-Forwarded-Host":  "example.com",
			"X-Forwarded-Proto": "http",
			// The app vouches for its user's address with its credentials (pontive-spec 52 §14.4).
			"X-Pontive-Client-Ip":               "203.0.113.9",
			"X-Pontive-Forwarder-Authorization": basic,
		} {
			if got := sent.header.Get(name); got != want {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
		if sent.method != http.MethodPost || sent.target != "/v1/frontend/authflows/signin/events?locale=de" ||
			sent.body != `{"app_id":"app_123"}` || sent.host != issuer.Host {
			t.Fatalf("sent: %+v", sent)
		}
	})

	t.Run("keeps the scheme and host a proxy in front named", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		serve(f, http.MethodGet, "/api/auth/v1/frontend/runtime-config", "", "X-Forwarded-Proto", "https", "X-Forwarded-Host", "app.example.com")
		_, _, upstream, _ := fi.calls()
		if h := upstream[0].header; h.Get("X-Forwarded-Proto") != "https" || h.Get("X-Forwarded-Host") != "app.example.com" {
			t.Fatalf("forwarded: %v", h)
		}
	})

	t.Run("the user's address, vouched for (pontive-spec 52 §14.4)", func(t *testing.T) {
		forward := func(f *fixture, fi *flowIssuer, header ...string) http.Header {
			t.Helper()
			fi.set(func(fi *flowIssuer) { fi.upstream = nil })
			serve(f, http.MethodPost, "/api/auth/v1/frontend/authflows/signin/events", "{}", header...)
			_, _, upstream, _ := fi.calls()
			if len(upstream) != 1 {
				t.Fatalf("upstream %d", len(upstream))
			}
			return upstream[0].header
		}
		f := newFixture(t)
		fi := newFlowIssuer(f)

		// What the client sent, then what CloudFront and the load balancer appended.
		chain := "198.51.100.66, 203.0.113.7, 130.176.1.2"
		if got := forward(f, fi, "X-Forwarded-For", chain).Get("X-Pontive-Client-Ip"); got != "130.176.1.2" {
			t.Errorf("1 hop: %q", got)
		}
		two := newFixture(t, func(c *Config) { c.ProxyHops = 2 })
		twoIssuer := newFlowIssuer(two)
		if got := forward(two, twoIssuer, "X-Forwarded-For", chain).Get("X-Pontive-Client-Ip"); got != "203.0.113.7" {
			t.Errorf("2 hops: %q", got)
		}
		// Split across header lines, as some proxies write it.
		if got := forward(two, twoIssuer, "X-Forwarded-For", "198.51.100.66, 203.0.113.7", "X-Forwarded-For", "130.176.1.2").Get("X-Pontive-Client-Ip"); got != "203.0.113.7" {
			t.Errorf("2 hops, 2 lines: %q", got)
		}
		// Fewer entries than proxies: the furthest any of them saw.
		if got := forward(two, twoIssuer, "X-Forwarded-For", "203.0.113.7").Get("X-Pontive-Client-Ip"); got != "203.0.113.7" {
			t.Errorf("fewer entries: %q", got)
		}

		// X-Real-IP without a chain, and the port a proxy wrote left off.
		for _, tc := range []struct{ name, value, want string }{
			{"X-Real-Ip", "203.0.113.8", "203.0.113.8"},
			{"X-Forwarded-For", "203.0.113.9:51234", "203.0.113.9"},
			{"X-Forwarded-For", "[2001:db8::1]:443", "2001:db8::1"},
			{"X-Forwarded-For", "2001:db8::2", "2001:db8::2"},
		} {
			sent := forward(f, fi, tc.name, tc.value)
			if got := sent.Get("X-Pontive-Client-Ip"); got != tc.want {
				t.Errorf("%s %s: %q", tc.name, tc.value, got)
			}
			if tc.name == "X-Real-Ip" && sent.Get("X-Forwarded-For") != tc.value {
				t.Errorf("X-Real-IP is not passed on as the chain: %q", sent.Get("X-Forwarded-For"))
			}
		}

		// Whatever the browser sent under the same names is replaced.
		sent := forward(f, fi,
			"X-Forwarded-For", "203.0.113.7",
			"X-Pontive-Client-Ip", "192.0.2.1",
			"X-Pontive-Client-User-Agent", "forged",
			"X-Pontive-Forwarder-Authorization", "Basic Zm9yZ2VkOnNlY3JldA==",
		)
		if sent.Get("X-Pontive-Client-Ip") != "203.0.113.7" || sent.Get("X-Pontive-Client-User-Agent") != "" ||
			sent.Get("X-Pontive-Forwarder-Authorization") != basic {
			t.Errorf("forged: %v", sent)
		}

		// Neither header, the credentials included, when there is no address to vouch for.
		for _, header := range [][]string{
			{},
			{"X-Forwarded-For", "unknown"},
			{"X-Real-Ip", "999.1.1.1"},
			{"X-Forwarded-For", "2001:db8::g"},
			{"X-Forwarded-For", "fe80::1%eth0"},
			{"X-Pontive-Client-Ip", "192.0.2.1"},
		} {
			sent := forward(f, fi, header...)
			if sent.Get("X-Pontive-Client-Ip") != "" || sent.Get("X-Pontive-Forwarder-Authorization") != "" {
				t.Errorf("%v: vouched %v", header, sent)
			}
		}
		if sent := forward(f, fi); len(sent.Values("X-Forwarded-For")) != 0 {
			t.Errorf("an empty chain was sent: %q", sent.Values("X-Forwarded-For"))
		}
	})

	t.Run("form-encodes the credentials, as the token calls do", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.ClientSecret = "csk_a/b+c:d" })
		fi := newFlowIssuer(f)
		serve(f, http.MethodPost, "/api/auth/v1/frontend/authflows/signin/events", "{}", "X-Forwarded-For", "203.0.113.7")
		_, _, upstream, _ := fi.calls()
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":csk_a%2Fb%2Bc%3Ad"))
		if got := upstream[0].header.Get("X-Pontive-Forwarder-Authorization"); got != want {
			t.Fatalf("%q, want %q", got, want)
		}
	})

	t.Run("refuses a ProxyHops that is not a whole number, 1 or more", func(t *testing.T) {
		base := Config{Issuer: "https://issuer.example", ClientID: clientID, ClientSecret: clientSecret, SessionSecret: sessionSecret}
		c := base
		c.ProxyHops = -1
		if _, err := New(c); !errors.Is(err, ErrInvalidProxyHops) {
			t.Errorf("ProxyHops -1: %v", err)
		}
		for _, value := range []string{"0", "-1", "1.5", "two"} {
			t.Setenv("PONTIVE_PROXY_HOPS", value)
			if _, err := New(base); !errors.Is(err, ErrInvalidProxyHops) {
				t.Errorf("PONTIVE_PROXY_HOPS=%s: %v", value, err)
			}
		}
		t.Setenv("PONTIVE_PROXY_HOPS", " 2 ")
		if a, err := New(base); err != nil || a.cfg.proxyHops != 2 {
			t.Errorf("PONTIVE_PROXY_HOPS=2: %v", err)
		}
		c.ProxyHops = 3
		if a, err := New(c); err != nil || a.cfg.proxyHops != 3 {
			t.Errorf("ProxyHops wins over PONTIVE_PROXY_HOPS: %v", err)
		}
		t.Setenv("PONTIVE_PROXY_HOPS", "")
		if a, err := New(base); err != nil || a.cfg.proxyHops != 1 {
			t.Errorf("default: %v", err)
		}
	})

	t.Run("sends no Cookie header when only the app's own cookies were sent", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		serve(f, http.MethodGet, "/api/auth/v1/frontend/instance", "", "Cookie", "pontive_session=s0; pontive_session_tx=t")
		_, _, upstream, _ := fi.calls()
		if len(upstream) != 1 || upstream[0].target != "/v1/frontend/instance" || len(upstream[0].header.Values("Cookie")) != 0 {
			t.Fatalf("upstream: %+v", upstream)
		}
	})

	t.Run("follows no redirect: the browser does", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		rec := serve(f, http.MethodGet, "/api/auth/v1/frontend/moved", "")
		if _, _, upstream, _ := fi.calls(); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/v1/frontend/elsewhere" || len(upstream) != 1 {
			t.Fatalf("%d %q, upstream %d", rec.Code, rec.Header().Get("Location"), len(upstream))
		}
	})

	t.Run("answers 502 when the issuer can't be reached", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.HTTPClient = &http.Client{Transport: failing{"/v1/frontend"}} })
		rec := serve(f, http.MethodGet, "/api/auth/v1/frontend/instance", "")
		if rec.Code != http.StatusBadGateway || !strings.Contains(f.logs.String(), "could not reach the auth server") {
			t.Fatalf("%d %s", rec.Code, f.logs.String())
		}
	})

	t.Run("carries nothing outside the frontend API", func(t *testing.T) {
		f := newFixture(t)
		fi := newFlowIssuer(f)
		for _, p := range []string{
			"/api/auth/v1/frontendx",
			"/api/auth/v1/me/sessions",
			"/api/auth/oauth2/token",
			"/api/auth/v1/frontend/../../oauth2/token",
			"/api/auth/v1/frontend/%2e%2e/%2e%2e/oauth2/token",
			"/api/auth/v1/frontend/..%2f..%2foauth2/token",
			"/v1/frontend/instance",
		} {
			if rec := serve(f, http.MethodGet, p, ""); rec.Code != http.StatusNotFound {
				t.Errorf("%s: %d", p, rec.Code)
			}
		}
		if _, _, upstream, _ := fi.calls(); len(upstream) != 0 {
			t.Fatalf("forwarded: %+v", upstream)
		}

		// A path that stays inside is forwarded resolved.
		serve(f, http.MethodGet, "/api/auth/v1/frontend/x/../instance", "")
		if _, _, upstream, _ := fi.calls(); len(upstream) != 1 || upstream[0].target != "/v1/frontend/instance" {
			t.Fatalf("forwarded: %+v", upstream)
		}
	})

	t.Run("is not served in browser mode, which has the auth proxy", func(t *testing.T) {
		a, err := New(Config{Issuer: "https://issuer.example", ClientID: clientID})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/v1/frontend/instance", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatal(rec.Code)
		}
	})
}

func TestPendingSignIns(t *testing.T) {
	// begin starts a hosted sign-in, its transaction now in the browser.
	begin := func(f *fixture, returnTo string) url.Values {
		rec := f.b.get("/api/auth/login?returnTo=" + url.QueryEscape(returnTo))
		authorize, _ := url.Parse(rec.Header().Get("Location"))
		return authorize.Query()
	}
	complete := func(f *fixture, begun url.Values) string {
		return f.complete(begun, "").Header().Get("Location")
	}

	t.Run("completes an earlier sign-in after a later one began, and then the later one", func(t *testing.T) {
		f := newFixture(t)
		first, second := begin(f, "/first"), begin(f, "/second")
		if got := complete(f, first); got != appOrigin+"/first" {
			t.Fatalf("first: %q %s", got, f.logs.String())
		}
		// Only the ended one is gone: the other is still pending.
		if _, ok := f.b.cookies["pontive_session_tx"]; !ok {
			t.Fatal("the other sign-in went with the first")
		}
		if got := complete(f, second); got != appOrigin+"/second" {
			t.Fatalf("second: %q", got)
		}
		if _, ok := f.b.cookies["pontive_session_tx"]; ok {
			t.Fatal("the transaction cookie outlived the last sign-in")
		}
	})

	t.Run("uses each one once", func(t *testing.T) {
		f := newFixture(t)
		begun := begin(f, "/once")
		if got := complete(f, begun); got != appOrigin+"/once" {
			t.Fatalf("first: %q", got)
		}
		if got := complete(f, begun); got != invalidState {
			t.Fatalf("again: %q", got)
		}
	})

	t.Run("leaves the pending ones alone on a callback whose state is none of theirs", func(t *testing.T) {
		f := newFixture(t)
		begun := begin(f, "/kept")
		forged := f.b.get("/api/auth/callback?code=c1&state=forged")
		if forged.Header().Get("Location") != invalidState || len(forged.Result().Header.Values("Set-Cookie")) != 0 {
			t.Fatalf("forged: %q %q", forged.Header().Get("Location"), forged.Result().Header.Values("Set-Cookie"))
		}
		if got := complete(f, begun); got != appOrigin+"/kept" {
			t.Fatalf("kept: %q", got)
		}
	})

	t.Run("never completes a sign-in from a callback without a state, even with one pending", func(t *testing.T) {
		f := newFixture(t)
		begun := begin(f, "/x")
		f.ts.set(func(ts *tokenServer) {
			ts.challenges["c1"] = begun.Get("code_challenge")
			ts.nonces["c1"] = begun.Get("nonce")
		})
		// Refused, and the page's Try again goes back to where it began.
		if got := f.b.get("/api/auth/callback?code=c1").Header().Get("Location"); got != invalidState+"&returnTo=%2Fx" {
			t.Fatalf("no state: %q", got)
		}
		if f.ts.is.TokenCalls.Load() != 0 {
			t.Fatal("a code was redeemed")
		}
	})

	t.Run("keeps the four newest, the oldest going first", func(t *testing.T) {
		f := newFixture(t)
		var begun []url.Values
		for i := range 5 {
			begun = append(begun, begin(f, "/p"+strconv.Itoa(i)))
		}
		if got := complete(f, begun[0]); got != invalidState {
			t.Fatalf("oldest: %q", got)
		}
		for i := 4; i >= 1; i-- {
			if got := complete(f, begun[i]); got != appOrigin+"/p"+strconv.Itoa(i) {
				t.Fatalf("p%d: %q", i, got)
			}
		}
	})

	t.Run("drops one older than the transaction's ten minutes", func(t *testing.T) {
		f := newFixture(t)
		// Ends at the real time, which the issuer signs its tokens at.
		f.clock.Advance(-11 * time.Minute)
		old := begin(f, "/old")
		f.clock.Advance(9 * time.Minute)
		recent := begin(f, "/recent")
		f.clock.Advance(2 * time.Minute)
		if got := complete(f, old); got != invalidState {
			t.Fatalf("old: %q", got)
		}
		if got := complete(f, recent); got != appOrigin+"/recent" {
			t.Fatalf("recent: %q %s", got, f.logs.String())
		}
	})

	t.Run("stays under a cookie's size, dropping the oldest to keep the newest", func(t *testing.T) {
		f := newFixture(t)
		long := "/" + strings.Repeat("a", 900)
		var begun []url.Values
		for i := range 4 {
			begun = append(begun, begin(f, long+strconv.Itoa(i)))
		}
		if n := len(f.b.cookies["pontive_session_tx"]); n >= transactionCookieBytes {
			t.Fatalf("transaction cookie of %d bytes", n)
		}
		if got := complete(f, begun[3]); got != appOrigin+long+"3" {
			t.Fatalf("newest: %q", got)
		}
		if got := complete(f, begun[0]); got != invalidState {
			t.Fatalf("oldest: %q", got)
		}
	})

	t.Run("completes the sign-in on screen after a start was begun for another page beside it", func(t *testing.T) {
		// The sign-in page's flow, then a start for the sign-up page a switch
		// went to, which the user never took: the sign-in still completes.
		f := newFixture(t)
		fi := newFlowIssuer(f)
		f.start(map[string]any{"return_to": "/signed-in"})
		signin := fi.lastPush(t)
		raw, _ := json.Marshal(map[string]any{"app_id": clientID, "authorization_request": map[string]any{"return_to": "/signed-up"}})
		f.b.post("/api/auth/v1/frontend/authflows/signup/start", string(raw), "Sec-Fetch-Site", "same-origin")
		if got := f.complete(signin, "").Header().Get("Location"); got != appOrigin+"/signed-in" {
			t.Fatalf("sign-in: %q", got)
		}
	})
}

// nodeSealedTransaction and nodeSealedEmbeddedSession were sealed as
// @pontive/server's seal.ts seals (jose 6.2.12) with sessionSecret, exp in
// 2101: the transaction cookie of an embedded sign-in begun at
// nodeTransactionAt, and an embedded session.
const (
	nodeTransactionAt         = 4102444000000
	nodeSealedTransaction     = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..Z3svKorelG_YtYGO.ZmM8RfDYO5f5yraAzNGloIg7v6KnJAhLIArCGiL_B1ilI8WWIlJ9n_ufmiAJKMQontfXK40a9fZ6WxIrwJjKOJNGDjOXte0F2nc0yQ5NikRM6JlmxSNOFnBJZ2od7Q8YsASLy1VMLdYA8MQBieFjaxVkKxdu0q7CJHsOzhJodxmBvtqSaHDy44XlozQqlUmbO0mJA3Q9S3OrcgxkeTWC9MCfE6cc8M6OMpxXvOdsvmf4T9U8wuTVsiH7-RNdBXskf7s7bC_6r9OhQnxDyAItS5JVLXY_bvFJLsh7PZhKOEhBD5PqfOlYaw0Z2d4idwEQIJ4xNNmH6fuHzSaCdcrb4oIgJck.hJaODUr6cFyQuIH7_QqfFw"
	nodeSealedEmbeddedSession = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..67djGbpMJhy2uPs0.MHyYcaLQdf_XOA6fhuJ9XuLjfQdJc7jCi7ziLPsvcVmQcW7sAZ66iv4l0XbKVg0ynGLBpAzOTroWmiXCWf4V0MRmGduGXXJa9VYRe6_u356iNIYAB_cTDFsN1XgoArijDYhIYsoKtqp0IgOmksyWWFQcRR8907fz0Tp1PGUBcDu-0u0mfQ8WbaRrrXnw1KgRMDr42yaHm6KC0YzGs6AeFAjqVh_utgTOlWvDZS8wrWLx_L5HDMgMea39Ikc60367RAJ2o-aQzlc2JedAIAUWJGnxQw.__d3NdInTBU79hXmk-NqAw"
)

func TestReadsWhatTheTypeScriptSDKSealedForEmbeddedSignIn(t *testing.T) {
	f := newFixture(t)
	f.clock.Advance(time.Until(time.UnixMilli(nodeTransactionAt + 1000)))
	pending := f.auth.core.(*serverMode).pendingSignIns(parseCookies("pontive_session_tx=" + nodeSealedTransaction))
	if len(pending) != 1 || pending[0].State != "st_node" || pending[0].Verifier != "vf_node" || pending[0].Nonce != "nc_node" ||
		pending[0].ReturnTo != "/projects" || pending[0].RedirectURI != appOrigin+"/api/auth/callback" || !pending[0].Embedded ||
		pending[0].At != nodeTransactionAt {
		t.Fatalf("pending: %+v", pending)
	}

	var stored storedSession
	if !seal.Unseal(nodeSealedEmbeddedSession, sessionSecret, &stored, time.Now()) || !stored.Embedded || stored.User.ID != "usr_node" {
		t.Fatalf("session: %+v", stored)
	}
}

func TestProviderProps(t *testing.T) {
	f := newFixture(t)
	got := f.auth.ProviderProps()
	want := ProviderProps{
		AppID:     clientID,
		Domain:    "/api/auth",
		Mode:      "server",
		SignInURL: "/login",
		SignUpURL: "/signup",
		Issuer:    f.is.URL,
		Scope:     DefaultScopes,
	}
	if got != want {
		t.Fatalf("server mode: %+v", got)
	}
	b, _ := json.Marshal(got)
	if string(b) != `{"appId":"app_123","domain":"/api/auth","mode":"server","signinUrl":"/login","signupUrl":"/signup",`+
		`"issuer":"`+f.is.URL+`","scope":"`+DefaultScopes+`"}` {
		t.Fatalf("JSON: %s", b)
	}

	own := newFixture(t, func(c *Config) {
		c.BasePath = "/auth/"
		c.SignInPath = "/sign-in"
		c.SignUpPath = "/sign-up"
		c.API = &API{Resource: "api://acme", Scopes: []string{"read"}}
	}).auth.ProviderProps()
	if own.Domain != "/auth" || own.SignInURL != "/sign-in" || own.SignUpURL != "/sign-up" || own.Scope != DefaultScopes+" read" {
		t.Fatalf("configured: %+v", own)
	}

	browser, err := New(Config{Issuer: "https://issuer.example", ClientID: clientID, AuthPath: "/auth-proxy"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(browser.ProviderProps())
	if string(b) != `{"appId":"app_123","domain":"/auth-proxy"}` {
		t.Fatalf("browser mode: %s", b)
	}
}

func TestRequestURIRefused(t *testing.T) {
	for body, want := range map[string]bool{
		`{"error":{"code":"invalid_request_uri","message":"spent"}}`:                   true,
		`{"error":{"code":"invalid_request","message":"invalid_request_uri: spent"}}`:  true,
		`{"code":"invalid_request_uri"}`:                                               true,
		`{"code":"x","message":"invalid_request_uri: spent"}`:                          true,
		`{"error":"invalid_request_uri"}`:                                              true,
		`{"error":"invalid_request","error_description":"invalid_request_uri: spent"}`: true,
		`{"error":{"code":"invalid_request","message":"the request_uri was spent"}}`:   false,
		`{"error":"invalid_request","error_description":"no invalid_request_uri: x"}`:  false,
		`"invalid_request_uri"`: false,
		`not json`:              false,
	} {
		if got := requestURIRefused(http.StatusBadRequest, []byte(body)); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
	if requestURIRefused(http.StatusCreated, []byte(`{"code":"invalid_request_uri"}`)) {
		t.Error("a success was read as a refusal")
	}
}
