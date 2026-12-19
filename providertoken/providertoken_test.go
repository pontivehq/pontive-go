package providertoken

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pontivehq/pontive-go/approval"
)

// The vectors every Pontive server SDK runs (pontive-spec 62 §6, §13).
type vectorsFile struct {
	Issuer        string `json:"issuer"`
	TokenEndpoint string `json:"token_endpoint"`
	Clients       map[string]struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	} `json:"clients"`
	Vectors []struct {
		Name    string            `json:"name"`
		Client  string            `json:"client"`
		Request vectorRequest     `json:"request"`
		Form    map[string]string `json:"form"`
		Answer  answer            `json:"answer"`
		Returns *struct {
			AccessToken        string   `json:"access_token"`
			ExpiresIn          *float64 `json:"expires_in"`
			Scopes             []string `json:"scopes"`
			ConnectedAccountID string   `json:"connected_account_id"`
		} `json:"returns"`
		Throws *struct {
			Type               string   `json:"type"`
			Status             int      `json:"status"`
			Error              string   `json:"error"`
			Reason             string   `json:"reason"`
			InteractionURI     *string  `json:"interaction_uri"`
			MissingScopes      []string `json:"missing_scopes"`
			ApprovalRequestID  *string  `json:"approval_request_id"`
			ApprovalReason     string   `json:"approval_reason"`
			ToolError          string   `json:"tool_error"`
			ElicitationMessage string   `json:"elicitation_message"`
		} `json:"throws"`
	} `json:"vectors"`
	Refused []struct {
		Name    string        `json:"name"`
		Request vectorRequest `json:"request"`
	} `json:"refused"`
	Cache []struct {
		Name  string `json:"name"`
		Steps []struct {
			At      int           `json:"at"`
			Request vectorRequest `json:"request"`
			Asks    bool          `json:"asks"`
			Answer  *answer       `json:"answer"`
			Returns string        `json:"returns"`
			Throws  string        `json:"throws"`
		} `json:"steps"`
	} `json:"cache"`
}

type vectorRequest struct {
	SubjectToken  string   `json:"subject_token"`
	DelegationID  string   `json:"delegation_id"`
	AppID         string   `json:"app_id"`
	Connection    string   `json:"connection"`
	Scopes        []string `json:"scopes"`
	Purpose       string   `json:"purpose"`
	AgentInstance string   `json:"agent_instance"`
}

func (r vectorRequest) request() Request { return Request(r) }

type answer struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

func loadVectors(t *testing.T) *vectorsFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/provider-token-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorsFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

// seen is one request the token endpoint got.
type seen struct {
	form         url.Values
	user, secret string
	basic        bool
}

// issuer plays the instance auth domain at the vectors' issuer: discovery,
// and the token endpoint answering the queued answers in order.
type issuer struct {
	t   *testing.T
	v   *vectorsFile
	mu  sync.Mutex
	got []seen
	// answers are the token endpoint's next answers.
	answers []answer
	// gate, when set, holds every token request until it is closed.
	gate chan struct{}
}

func (is *issuer) RoundTrip(r *http.Request) (*http.Response, error) {
	respond := func(status int, body []byte) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}
	}
	switch {
	case r.Method == http.MethodGet && r.URL.String() == is.v.Issuer+"/.well-known/openid-configuration":
		doc, _ := json.Marshal(map[string]string{
			"issuer":                 is.v.Issuer,
			"authorization_endpoint": is.v.Issuer + "/oauth2/authorize",
			"token_endpoint":         is.v.TokenEndpoint,
			"jwks_uri":               is.v.Issuer + "/oauth2/jwks.json",
		})
		return respond(200, doc), nil
	case r.Method == http.MethodPost && r.URL.String() == is.v.TokenEndpoint:
		if is.gate != nil {
			<-is.gate
		}
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		s := seen{form: r.PostForm}
		if u, p, ok := r.BasicAuth(); ok {
			s.basic = true
			s.user, _ = url.QueryUnescape(u)
			s.secret, _ = url.QueryUnescape(p)
		}
		is.mu.Lock()
		is.got = append(is.got, s)
		if len(is.answers) == 0 {
			is.mu.Unlock()
			is.t.Errorf("an unexpected token request: %v", r.PostForm)
			return respond(500, []byte(`{"error":"server_error"}`)), nil
		}
		a := is.answers[0]
		is.answers = is.answers[1:]
		is.mu.Unlock()
		body := []byte(a.Body)
		var text string
		if json.Unmarshal(a.Body, &text) == nil {
			body = []byte(text) // a body that is not JSON, sent as it is
		}
		return respond(a.Status, body), nil
	}
	is.t.Errorf("an unexpected request: %s %s", r.Method, r.URL)
	return respond(404, nil), nil
}

func (is *issuer) requests() []seen {
	is.mu.Lock()
	defer is.mu.Unlock()
	return slices.Clone(is.got)
}

func (is *issuer) queue(a answer) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.answers = append(is.answers, a)
}

var t0 = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at
}

func newClient(t *testing.T, v *vectorsFile, name string) (*Client, *issuer, *clock) {
	t.Helper()
	is := &issuer{t: t, v: v}
	cred := v.Clients[name]
	c, err := New(Config{Issuer: v.Issuer, ClientID: cred.ClientID, ClientSecret: cred.ClientSecret, HTTPClient: &http.Client{Transport: is}})
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{now: t0}
	c.now = clk.Now
	return c, is, clk
}

func TestVectors(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			c, is, _ := newClient(t, v, vec.Client)
			is.queue(vec.Answer)
			token, err := c.Get(context.Background(), vec.Request.request())

			got := is.requests()
			if len(got) != 1 {
				t.Fatalf("token requests: %d", len(got))
			}
			sent := map[string]string{}
			for k, vs := range got[0].form {
				if len(vs) != 1 {
					t.Fatalf("%s sent %d times", k, len(vs))
				}
				sent[k] = vs[0]
			}
			if !mapsEqual(sent, vec.Form) {
				t.Fatalf("form:\n got %v\nwant %v", sent, vec.Form)
			}
			cred := v.Clients[vec.Client]
			if !got[0].basic || got[0].user != cred.ClientID || got[0].secret != cred.ClientSecret {
				t.Fatalf("basic: %+v", got[0])
			}

			if vec.Returns != nil {
				if err != nil {
					t.Fatal(err)
				}
				r := vec.Returns
				if token.AccessToken != r.AccessToken || token.ConnectedAccountID != r.ConnectedAccountID || !slices.Equal(token.Scopes, r.Scopes) {
					t.Fatalf("token: %+v", *token)
				}
				switch {
				case r.ExpiresIn == nil && !token.ExpiresAt.IsZero():
					t.Fatalf("expires at %s, want none", token.ExpiresAt)
				case r.ExpiresIn != nil && !token.ExpiresAt.Equal(t0.Add(time.Duration(*r.ExpiresIn)*time.Second)):
					t.Fatalf("expires at %s, want in %vs", token.ExpiresAt, *r.ExpiresIn)
				}
				return
			}

			w := vec.Throws
			if err == nil {
				t.Fatalf("released %s, want %s", token, w.Type)
			}
			var body map[string]any
			_ = json.Unmarshal(vec.Answer.Body, &body)
			if d, _ := body["error_description"].(string); d != "" && w.Type == "interaction_required" && strings.Contains(err.Error(), d) {
				t.Fatalf("the error carries the server's words: %v", err)
			}
			switch w.Type {
			case "interaction_required":
				var ie *InteractionRequiredError
				if !errors.As(err, &ie) {
					t.Fatalf("%T %v", err, err)
				}
				uri, apr := "", ""
				if w.InteractionURI != nil {
					uri = *w.InteractionURI
				}
				if w.ApprovalRequestID != nil {
					apr = *w.ApprovalRequestID
				}
				if ie.Status != w.Status || ie.Reason != w.Reason || ie.InteractionURI != uri || ie.ApprovalRequestID != apr ||
					!slices.Equal(nonNil(ie.MissingScopes), nonNil(w.MissingScopes)) ||
					ie.AppID != vec.Request.AppID || ie.Connection != vec.Request.Connection {
					t.Fatalf("%+v", *ie)
				}
				if got := ie.ToolResultText(); got != w.ToolError {
					t.Fatalf("tool error:\n got %q\nwant %q", got, w.ToolError)
				}
				if w.ElicitationMessage != "" && ie.ElicitationMessage() != w.ElicitationMessage {
					t.Fatalf("elicitation message:\n got %q\nwant %q", ie.ElicitationMessage(), w.ElicitationMessage)
				}
				if errors.Is(err, approval.ErrRequired) != (w.Reason == ReasonApprovalRequired) {
					t.Fatalf("errors.Is approval.ErrRequired: %v", err)
				}
				if id := ie.ElicitationID(); apr != "" && id != apr || id == "" {
					t.Fatalf("elicitation id %q", id)
				}
			case "approval_denied", "approval_refused", "oauth":
				var oe *OAuthError
				if !errors.As(err, &oe) {
					t.Fatalf("%T %v", err, err)
				}
				apr := ""
				if w.ApprovalRequestID != nil {
					apr = *w.ApprovalRequestID
				}
				if oe.Status != w.Status || oe.Code != w.Error || oe.ApprovalReason != w.ApprovalReason || oe.ApprovalRequestID != apr {
					t.Fatalf("%+v", *oe)
				}
				denied, expired := errors.Is(err, approval.ErrDenied), errors.Is(err, approval.ErrExpired)
				if w.Type == "approval_denied" {
					if denied != (w.ApprovalReason == approval.ReasonDenied) || expired != (w.ApprovalReason == approval.ReasonExpired) {
						t.Fatalf("errors.Is: denied %v expired %v", denied, expired)
					}
				} else if denied || expired {
					t.Fatalf("errors.Is: denied %v expired %v", denied, expired)
				}
			default:
				t.Fatalf("unknown type %q", w.Type)
			}
			if strings.Contains(err.Error(), vec.Request.SubjectToken) && vec.Request.SubjectToken != "" {
				t.Fatalf("the error carries the subject token: %v", err)
			}
		})
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestRefused(t *testing.T) {
	v := loadVectors(t)
	for _, r := range v.Refused {
		c, is, _ := newClient(t, v, "agent")
		_, err := c.Get(context.Background(), r.Request.request())
		var oe *OAuthError
		if !errors.Is(err, ErrInvalidRequest) || errors.As(err, &oe) || len(is.requests()) != 0 {
			t.Fatalf("%s: %v, %d requests", r.Name, err, len(is.requests()))
		}
	}
}

func TestCache(t *testing.T) {
	v := loadVectors(t)
	for _, tc := range v.Cache {
		t.Run(tc.Name, func(t *testing.T) {
			c, is, clk := newClient(t, v, "agent")
			for i, step := range tc.Steps {
				clk.set(t0.Add(time.Duration(step.At) * time.Second))
				before := len(is.requests())
				if step.Answer != nil {
					is.queue(*step.Answer)
				}
				token, err := c.Get(context.Background(), step.Request.request())
				if asked := len(is.requests()) > before; asked != step.Asks {
					t.Fatalf("step %d at %ds: asked %v, want %v", i, step.At, asked, step.Asks)
				}
				switch {
				case step.Throws != "":
					var ie *InteractionRequiredError
					if step.Throws != "interaction_required" || !errors.As(err, &ie) {
						t.Fatalf("step %d: %v, want %s", i, err, step.Throws)
					}
				case err != nil:
					t.Fatalf("step %d: %v", i, err)
				case token.AccessToken != step.Returns:
					t.Fatalf("step %d: %s, want %s", i, token.AccessToken, step.Returns)
				}
			}
		})
	}
}

func TestConcurrentGetsShareOneRequest(t *testing.T) {
	v := loadVectors(t)
	c, is, _ := newClient(t, v, "agent")
	is.gate = make(chan struct{})
	is.queue(answer{Status: 200, Body: json.RawMessage(`{"access_token":"tok-shared","token_type":"Bearer","expires_in":3600,"scope":"a","connected_account_id":"cac_1"}`)})
	req := v.Vectors[0].Request.request()

	const n = 20
	var wg sync.WaitGroup
	tokens := make([]string, n)
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			tok, err := c.Get(context.Background(), req)
			errs[i] = err
			if tok != nil {
				tokens[i] = tok.AccessToken
				tok.Scopes[0] = "mutated" // a caller's copy is its own
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	close(is.gate)
	wg.Wait()
	for i := range n {
		if errs[i] != nil || tokens[i] != "tok-shared" {
			t.Fatalf("%d: %q %v", i, tokens[i], errs[i])
		}
	}
	if got := len(is.requests()); got != 1 {
		t.Fatalf("%d requests", got)
	}
	tok, err := c.Get(context.Background(), req)
	if err != nil || tok.Scopes[0] != "a" || len(is.requests()) != 1 {
		t.Fatalf("%v %v, %d requests", tok, err, len(is.requests()))
	}
}

func TestACanceledWaiterLeavesTheOthers(t *testing.T) {
	v := loadVectors(t)
	c, is, _ := newClient(t, v, "agent")
	is.gate = make(chan struct{})
	is.queue(answer{Status: 200, Body: json.RawMessage(`{"access_token":"tok-1","token_type":"Bearer","expires_in":3600,"scope":"a","connected_account_id":"cac_1"}`)})
	req := v.Vectors[0].Request.request()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Get(ctx, req)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(is.gate)
	tok, err := c.Get(context.Background(), req)
	if err != nil || tok.AccessToken != "tok-1" || len(is.requests()) != 1 {
		t.Fatalf("%v %v, %d requests", tok, err, len(is.requests()))
	}
}

func TestTheCacheIsBounded(t *testing.T) {
	v := loadVectors(t)
	c, _, clk := newClient(t, v, "agent")
	for i := range maxEntries + 5 {
		c.store(cacheKey{subject: fmt.Sprint(i)}, &Token{AccessToken: "t"})
	}
	if len(c.cache) != maxEntries {
		t.Fatalf("%d entries", len(c.cache))
	}
	if _, ok := c.cached(cacheKey{subject: "0"}); ok {
		t.Fatal("the oldest was kept")
	}
	if _, ok := c.cached(cacheKey{subject: fmt.Sprint(maxEntries + 4)}); !ok {
		t.Fatal("the newest was dropped")
	}
	// Expired entries go first, and all of them.
	clk.set(t0.Add(maxAge))
	c.store(cacheKey{subject: "fresh"}, &Token{AccessToken: "t"})
	if len(c.cache) != 1 {
		t.Fatalf("%d entries", len(c.cache))
	}
}

func TestTheTokenIsNeverShown(t *testing.T) {
	const secret = "ya29.a0Af-secret-value"
	tok := &Token{AccessToken: secret, ExpiresAt: t0, Scopes: []string{"a"}, ConnectedAccountID: "cac_1"}
	var outs []string
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		outs = append(outs, fmt.Sprintf(format, tok), fmt.Sprintf(format, *tok))
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("released", "token", tok, "value", *tok)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("released", "token", tok)
	outs = append(outs, buf.String(), tok.String(), tok.GoString())
	for _, out := range outs {
		if strings.Contains(out, secret) {
			t.Fatalf("shown: %s", out)
		}
		if !strings.Contains(out, "cac_1") {
			t.Fatalf("not described: %s", out)
		}
	}
}

func TestClientAssertion(t *testing.T) {
	v := loadVectors(t)
	is := &issuer{t: t, v: v}
	calls := 0
	c, err := New(Config{Issuer: v.Issuer, ClientID: "agt_calendar", HTTPClient: &http.Client{Transport: is},
		ClientAssertion: func(context.Context) (string, error) { calls++; return fmt.Sprintf("assertion-%d", calls), nil }})
	if err != nil {
		t.Fatal(err)
	}
	is.queue(v.Vectors[0].Answer)
	if _, err := c.Get(context.Background(), v.Vectors[0].Request.request()); err != nil {
		t.Fatal(err)
	}
	got := is.requests()[0]
	if got.basic || got.form.Get("client_assertion") != "assertion-1" || got.form.Get("client_assertion_type") != ClientAssertionTypeJWT || got.form.Get("client_id") != "agt_calendar" {
		t.Fatalf("%+v", got)
	}

	failing, _ := New(Config{Issuer: v.Issuer, ClientID: "agt_calendar", HTTPClient: &http.Client{Transport: is},
		ClientAssertion: func(context.Context) (string, error) { return "", errors.New("no key") }})
	if _, err := failing.Get(context.Background(), v.Vectors[1].Request.request()); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Fatal(err)
	}
}

func TestConfig(t *testing.T) {
	secret := func(context.Context) (string, error) { return "", nil }
	for _, cfg := range []Config{
		{Issuer: "acme", ClientID: "agt_1", ClientSecret: "s"},
		{Issuer: "https://acme.test", ClientID: "app_1", ClientSecret: "s"},
		{Issuer: "https://acme.test", ClientID: "agt_1"},
		{Issuer: "https://acme.test", ClientID: "agt_1", ClientSecret: "s", ClientAssertion: secret},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%+v: %v", cfg, err)
		}
	}
	for _, id := range []string{"agt_1", "sa_1"} {
		if _, err := New(Config{Issuer: "https://acme.test/", ClientID: id, ClientSecret: "s"}); err != nil {
			t.Fatal(err)
		}
	}
}
