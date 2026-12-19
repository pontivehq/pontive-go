package transactions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pontivehq/pontive-go/approval"
	"github.com/pontivehq/pontive-go/internal/holds"
	"github.com/pontivehq/pontive-go/management"
	"github.com/pontivehq/pontive-go/resourceserver"
)

// The shared vectors of pontive-spec 56 §6.1 and §6.2, byte for byte the
// same file in pontkit, pontive-python, pontive-go and pontive-conformance.
type vectorFile struct {
	Principals map[string]vectorPrincipalOf `json:"principals"`
	Vectors    []vector                     `json:"vectors"`
}

type vectorPrincipalOf struct {
	Token    string         `json:"token"`
	Audience string         `json:"audience"`
	Claims   map[string]any `json:"claims"`
}

// vectorCall is a call: options.call, or an MCP tool call's tool.
type vectorCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (c *vectorCall) call() Call {
	if c == nil {
		return Call{}
	}
	return Call{Name: c.Name, Arguments: c.Arguments}
}

type vector struct {
	Name      string      `json:"name"`
	Call      string      `json:"call"`
	Principal string      `json:"principal"`
	Tool      *vectorCall `json:"tool"`
	MCP       *struct {
		SessionID *string         `json:"session_id"`
		RequestID json.RawMessage `json:"request_id"`
	} `json:"mcp"`
	Options    vectorOptions    `json:"options"`
	Remembered []vectorMemory   `json:"remembered"`
	Exchanges  []vectorExchange `json:"exchanges"`
	Then       *vectorThen      `json:"then"`
	Background []vectorExchange `json:"background"`
	Returns    json.RawMessage  `json:"returns"`
	HoldID     *string          `json:"hold_id"`
	Remembers  []vectorMemory   `json:"remembers"`
	Error      map[string]any   `json:"error"`
	HTTP       map[string]any   `json:"http"`
	ToolError  *string          `json:"tool_error"`
}

type vectorOptions struct {
	Permission    string         `json:"permission"`
	Resource      Resource       `json:"resource"`
	Feature       string         `json:"feature"`
	Quantity      string         `json:"quantity"`
	TransactionID string         `json:"transaction_id"`
	Call          *vectorCall    `json:"call"`
	CustomerID    string         `json:"customer_id"`
	EventType     string         `json:"event_type"`
	Properties    map[string]any `json:"properties"`
	Scopes        []string       `json:"scopes"`
	Approval      *struct {
		Summary string `json:"summary"`
		Details any    `json:"details"`
	} `json:"approval"`
	Lines []struct {
		Feature    string         `json:"feature"`
		Quantity   string         `json:"quantity"`
		Estimated  bool           `json:"estimated"`
		EventType  string         `json:"event_type"`
		Properties map[string]any `json:"properties"`
	} `json:"lines"`
	HoldTTL         int64  `json:"hold_ttl"`
	EstimateMargin  string `json:"estimate_margin"`
	DeadlineSeconds int64  `json:"deadline_seconds"`
}

type vectorMemory struct {
	Payer struct {
		Subject *struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"subject"`
		CustomerID string `json:"customer_id"`
	} `json:"payer"`
	OnUnavailable map[string]string `json:"on_unavailable"`
}

func (m vectorMemory) payer() holds.Payer {
	if m.Payer.CustomerID != "" {
		return holds.Payer{CustomerID: m.Payer.CustomerID}
	}
	return holds.Payer{OrgID: m.Payer.Subject.ID}
}

type vectorExchange struct {
	Request struct {
		Method string          `json:"method"`
		Path   string          `json:"path"`
		Body   json.RawMessage `json:"body"`
	} `json:"request"`
	Response struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Body    json.RawMessage   `json:"body"`
	} `json:"response"`
}

type vectorThen struct {
	Settle []struct {
		Feature    string         `json:"feature"`
		Quantity   string         `json:"quantity"`
		Properties map[string]any `json:"properties"`
	} `json:"settle"`
	Release bool `json:"release"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/decision-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	return f
}

// script answers the vector's requests in order, the call's then the
// background's, each checked against what the vector expects.
type script struct {
	t        *testing.T
	mu       sync.Mutex
	expected []vectorExchange
	answered int
}

func (s *script) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.answered == len(s.expected) {
		s.t.Errorf("an unexpected request: %s %s %s", r.Method, r.URL.Path, body)
		return &http.Response{StatusCode: http.StatusTeapot, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}, Request: r}, nil
	}
	x := s.expected[s.answered]
	s.answered++
	if r.Method != x.Request.Method || r.URL.Path != x.Request.Path {
		s.t.Errorf("request %d: %s %s, want %s %s", s.answered, r.Method, r.URL.Path, x.Request.Method, x.Request.Path)
	}
	if len(x.Request.Body) > 0 {
		if !sameJSON(body, x.Request.Body) {
			s.t.Errorf("request %d to %s sent\n%s\nwant\n%s", s.answered, x.Request.Path, body, x.Request.Body)
		}
	} else if len(bytes.TrimSpace(body)) > 0 && string(bytes.TrimSpace(body)) != "{}" {
		s.t.Errorf("request %d to %s sent a body, want none: %s", s.answered, x.Request.Path, body)
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	for k, v := range x.Response.Headers {
		rec.Header().Set(k, v)
	}
	rec.WriteHeader(x.Response.Status)
	_, _ = rec.Write(x.Response.Body)
	return rec.Result(), nil
}

func (s *script) left() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.expected) - s.answered
}

func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func TestSharedVectors(t *testing.T) {
	file := loadVectors(t)
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pr, ok := file.Principals[v.Principal]
				if !ok {
					t.Fatalf("no principal %q", v.Principal)
				}
				p := vectorPrincipal(pr.Token, pr.Claims)
				p.Audience = pr.Audience
				runVector(t, v, p)
			})
		})
	}
}

func vectorPrincipal(token string, claims map[string]any) *resourceserver.Principal {
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	p := &resourceserver.Principal{
		Sub: str(claims, "sub"), ClientID: str(claims, "client_id"), OrgID: str(claims, "org_id"),
		Scopes: strings.Fields(str(claims, "scope")), Token: token, Claims: claims, Kind: resourceserver.KindUser,
	}
	if act, ok := claims["act"].(map[string]any); ok {
		p.Actor = &resourceserver.Actor{Sub: str(act, "sub"), Kind: resourceserver.KindAgent, AgentInstance: str(act, "agent_instance")}
		p.IsDelegated = true
	}
	return p
}

func runVector(t *testing.T, v vector, p *resourceserver.Principal) {
	sc := &script{t: t, expected: append(slices.Clone(v.Exchanges), v.Background...)}
	mc, err := management.New(management.Config{
		Credential: managementKey, ManagementURL: "https://api.us.pontive.com",
		HTTPClient: &http.Client{Transport: sc}, Logger: quiet(),
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := &errorsSeen{}
	c, err := New(Config{Management: mc, Logger: quiet(), OnError: seen.add})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range v.Remembered {
		for f, value := range m.OnUnavailable {
			c.memory.Remember(m.payer(), f, value)
		}
	}

	ctx := t.Context()
	if s := v.Options.DeadlineSeconds; s > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(s)*time.Second)
		defer cancel()
	}
	o := v.Options
	var appr *Approval
	if o.Approval != nil {
		appr = &Approval{Summary: o.Approval.Summary, Details: o.Approval.Details}
	}

	var (
		d    *Decision
		h    *Hold
		cerr error
	)
	switch v.Call {
	case "require_and_consume":
		d, cerr = c.RequireAndConsume(ctx, p, ConsumeRequest{
			Permission: o.Permission, Resource: o.Resource, Feature: o.Feature, Quantity: o.Quantity,
			TransactionID: o.TransactionID, Call: o.Call.call(), EventType: o.EventType, Properties: o.Properties,
			Approval: appr, Scopes: o.Scopes, CustomerID: o.CustomerID,
		})
	case "mcp_tool_call":
		// What the MCP adapters do for a paid tool in consume mode: the
		// transaction id by the order 56 §6.2 gives, the call the tool's
		// name and its arguments as sent.
		if v.Tool == nil || v.MCP == nil || o.Call != nil {
			t.Fatal("an mcp_tool_call names its tool and mcp, and its options no call")
		}
		txn, err := ToolTransactionID(o.TransactionID, v.Tool.Arguments, deref(v.MCP.SessionID), v.MCP.RequestID)
		if err != nil {
			cerr = err
			break
		}
		d, cerr = c.RequireAndConsume(ctx, p, ConsumeRequest{
			Permission: o.Permission, Resource: o.Resource, Feature: o.Feature, Quantity: o.Quantity,
			TransactionID: txn, Call: v.Tool.call(), EventType: o.EventType, Properties: o.Properties,
			Approval: appr, Scopes: o.Scopes, CustomerID: o.CustomerID,
		})
	case "require_and_hold":
		req := HoldRequest{
			Permission: o.Permission, Resource: o.Resource, TransactionID: o.TransactionID, Call: o.Call.call(),
			TTL: time.Duration(o.HoldTTL) * time.Second, EstimateMargin: o.EstimateMargin,
			Approval: appr, Scopes: o.Scopes, CustomerID: o.CustomerID,
		}
		for _, l := range o.Lines {
			req.Lines = append(req.Lines, Line{Feature: l.Feature, Quantity: l.Quantity, Estimated: l.Estimated, EventType: l.EventType, Properties: l.Properties})
		}
		h, cerr = c.RequireAndHold(ctx, p, req)
		if h != nil {
			d = h.Decision
		}
	default:
		t.Fatalf("call %q", v.Call)
	}

	if v.Then != nil && h != nil {
		switch {
		case len(v.Then.Settle) > 0:
			var lines []SettleLine
			for _, l := range v.Then.Settle {
				lines = append(lines, SettleLine{Feature: l.Feature, Quantity: l.Quantity, Properties: l.Properties})
			}
			if err := h.Settle(lines...); err != nil {
				t.Fatalf("Settle: %v", err)
			}
		case v.Then.Release:
			if err := h.Release(); err != nil {
				t.Fatalf("Release: %v", err)
			}
		}
	}
	if err := c.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if n := sc.left(); n != 0 {
		t.Errorf("%d expected requests were not sent", n)
	}
	if errs := seen.all(); len(errs) != 0 {
		t.Errorf("background failures: %v", errs)
	}

	checkReturns(t, v, d, cerr)
	if v.HoldID != nil || h != nil {
		if got, want := holdID(h), deref(v.HoldID); got != want {
			t.Errorf("hold id %q, want %q", got, want)
		}
	}
	for _, m := range v.Remembers {
		for f, want := range m.OnUnavailable {
			if got := c.memory.Of(m.payer(), f); got != want {
				t.Errorf("remembers %s for %s: %q, want %q", f, m.payer().Key(), got, want)
			}
		}
	}
	if v.Error != nil {
		checkError(t, v.Error, cerr)
	}
	if v.HTTP != nil {
		checkHTTP(t, v.HTTP, cerr)
	}
	if v.ToolError != nil {
		if got := ToolResultText("pay_invoice", cerr); got != *v.ToolError {
			t.Errorf("tool error\n%s\nwant\n%s", got, *v.ToolError)
		}
	}
}

func holdID(h *Hold) string {
	if h == nil {
		return ""
	}
	return h.ID
}

func checkReturns(t *testing.T, v vector, d *Decision, err error) {
	t.Helper()
	switch {
	case string(v.Returns) == "null" || len(v.Returns) == 0:
		if d != nil || err == nil {
			t.Fatalf("returned %+v, %v; want an error", d, err)
		}
		return
	case err != nil || d == nil:
		t.Fatalf("returned %v, want a decision", err)
	}
	var want management.Decision
	unavailable := false
	if string(v.Returns) == `"answer"` {
		var last vectorExchange
		for _, x := range v.Exchanges {
			if x.Request.Path == "/v1/transactions/authorize" && x.Response.Status == http.StatusOK {
				last = x
			}
		}
		if err := json.Unmarshal(last.Response.Body, &want); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := json.Unmarshal(v.Returns, &want); err != nil {
			t.Fatal(err)
		}
		var flags struct {
			Unavailable bool `json:"entitlement_unavailable"`
		}
		_ = json.Unmarshal(v.Returns, &flags)
		unavailable = flags.Unavailable
	}
	got := *d.Decision
	for _, x := range []*management.Decision{&got, &want} {
		if isNull(x.Entitlement) {
			x.Entitlement = nil
		} else {
			x.Entitlement = compact(t, x.Entitlement)
		}
	}
	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		t.Errorf("returned\n%s\nwant\n%s", gotJSON, wantJSON)
	}
	if d.Unavailable != unavailable {
		t.Errorf("Unavailable %v, want %v", d.Unavailable, unavailable)
	}
}

func compact(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func num(v any) int64 {
	f, _ := v.(float64)
	return int64(f)
}

func checkError(t *testing.T, want map[string]any, err error) {
	t.Helper()
	str := func(k string) string { s, _ := want[k].(string); return s }
	apiError := func() {
		var apiErr *management.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != int(num(want["status"])) || apiErr.Code != str("code") {
			t.Errorf("%v: want the API's %v %s", err, want["status"], str("code"))
		}
	}
	switch kind := str("kind"); kind {
	case "insufficient_scope":
		var e *InsufficientScopeError
		var be *resourceserver.BearerError
		var missing []string
		for _, s := range want["scopes"].([]any) {
			missing = append(missing, s.(string))
		}
		if !errors.As(err, &e) || !slices.Equal(e.Missing, missing) || !errors.As(err, &be) || !errors.Is(err, resourceserver.ErrInsufficientScope) {
			t.Errorf("%v: want insufficient_scope for %v", err, missing)
		}
	case "transaction_id_required":
		if !errors.Is(err, ErrTransactionIDRequired) || !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%v: want ErrTransactionIDRequired", err)
		}
	case "authorization_refused":
		var e *AuthorizationRefusedError
		if !errors.As(err, &e) || e.Reason != str("reason") || e.RefusedSide != str("refused_side") || deref(e.Decision.RefusedBy) != str("refused_by") {
			t.Errorf("%#v: want %v", err, want)
		}
	case "approval_required", "approval_denied", "approval":
		var e *ApprovalRequiredError
		if !errors.As(err, &e) || e.Reason != str("reason") || deref(e.Decision.RefusedBy) != str("refused_by") {
			t.Fatalf("%#v: want %v", err, want)
		}
		if e.RequestID() != str("approval_request_id") || e.URL() != str("approval_url") || e.RetryAfter != time.Duration(num(want["retry_after"]))*time.Second {
			t.Errorf("the approval error %+v, want %v", e.RequiredError, want)
		}
		sentinel := map[string]error{"approval_required": approval.ErrRequired, "approval_denied": approval.ErrDenied}[kind]
		if sentinel != nil && !errors.Is(err, sentinel) {
			t.Errorf("%v is not %v", err, sentinel)
		}
	case "entitlement_refused":
		var e *EntitlementRefusedError
		if !errors.As(err, &e) || e.Reason != str("reason") || deref(e.Decision.RefusedBy) != str("refused_by") {
			t.Fatalf("%#v: want %v", err, want)
		}
		wantLimit, _ := json.Marshal(want["limit"])
		limit := e.Limit
		if isNull(limit) {
			limit = json.RawMessage("null")
		}
		if !sameJSON(limit, wantLimit) {
			t.Errorf("limit %s, want %s", e.Limit, wantLimit)
		}
	case "consume_busy":
		apiError()
		var apiErr *management.APIError
		if !errors.Is(err, management.ErrConsumeBusy) || !errors.As(err, &apiErr) {
			t.Fatalf("%v: want consume_busy", err)
		}
		if d, ok := apiErr.RetryAfter(); !ok || d != time.Duration(num(want["retry_after"]))*time.Second {
			t.Errorf("Retry-After %v, want %v", d, want["retry_after"])
		}
	case "authorization_unavailable", "entitlement_unavailable":
		apiError()
		sentinel := map[string]error{"authorization_unavailable": ErrAuthorizationUnavailable, "entitlement_unavailable": ErrEntitlementUnavailable}[kind]
		var e *UnavailableError
		if !errors.As(err, &e) || !errors.Is(err, sentinel) {
			t.Errorf("%v: want %v", err, sentinel)
		}
	case "idempotency_key_reused", "idempotency_key_exhausted":
		apiError()
		sentinel := map[string]error{"idempotency_key_reused": ErrIdempotencyKeyReused, "idempotency_key_exhausted": ErrIdempotencyKeyExhausted}[kind]
		if !errors.Is(err, sentinel) {
			t.Errorf("%v: want %v", err, sentinel)
		}
	case "api_error":
		apiError()
	case "invalid_request":
		// With a message, a *CallerError saying it; without one, the
		// server's own ErrInvalidRequest, which is no *CallerError.
		caller := callerError(err)
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%v: want ErrInvalidRequest", err)
		}
		if message, ok := want["message"].(string); ok {
			if caller == nil || caller.Message != message {
				t.Errorf("%#v: want a *CallerError saying %q", err, message)
			}
		} else if caller != nil {
			t.Errorf("%#v: want the server's own ErrInvalidRequest, not a *CallerError", err)
		}
	default:
		t.Fatalf("an error kind this runner does not know: %q", kind)
	}
}

func checkHTTP(t *testing.T, want map[string]any, err error) {
	t.Helper()
	w := httptest.NewRecorder()
	WriteError(w, err)
	if w.Code != int(num(want["status"])) {
		t.Errorf("WriteError status %d, want %v: %s", w.Code, want["status"], w.Body)
	}
	var body struct {
		Error json.RawMessage `json:"error"`
	}
	if jerr := json.Unmarshal(w.Body.Bytes(), &body); jerr != nil {
		t.Fatalf("WriteError body %s: %v", w.Body, jerr)
	}
	var code string
	var obj map[string]json.RawMessage
	if json.Unmarshal(body.Error, &code) != nil {
		if jerr := json.Unmarshal(body.Error, &obj); jerr != nil {
			t.Fatalf("WriteError body %s", w.Body)
		}
		_ = json.Unmarshal(obj["code"], &code)
	}
	if code != want["code"] {
		t.Errorf("WriteError code %q, want %v", code, want["code"])
	}
	if message, ok := want["message"]; ok {
		var got string
		_ = json.Unmarshal(obj["message"], &got)
		if got != message {
			t.Errorf("WriteError message %q, want %v", got, message)
		}
	}
	if headers, ok := want["headers"].(map[string]any); ok {
		for k, v := range headers {
			if got := w.Header().Get(k); got != v {
				t.Errorf("WriteError header %s %q, want %v", k, got, v)
			}
		}
	}
	if limit, ok := want["limit"]; ok {
		wantLimit, _ := json.Marshal(limit)
		got, present := obj["limit"]
		if !present || !sameJSON(got, wantLimit) {
			t.Errorf("WriteError limit %s, want %s", got, wantLimit)
		}
	}
}
