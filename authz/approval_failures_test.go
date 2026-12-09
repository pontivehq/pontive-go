package authz

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
)

func hostAnswering(t *testing.T, status int, body string) *Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	if status == 0 {
		srv.Close()
	} else {
		t.Cleanup(srv.Close)
	}
	c, err := New(Config{ManagementURL: "https://api.us.pontive.com", AuthzURL: srv.URL, Credential: pontive.SecretKey("pontive_sk_us_test")})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// An action check is an approval gate: every way the host fails to answer is
// approval_unavailable. A plain check keeps its documented errors.
func TestActionCheckFailsClosed(t *testing.T) {
	ctx := context.Background()
	inv := Resource{Type: "invoice", ID: "inv42"}
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"401 credential refused", 401, `{"error":{"code":"invalid_token","message":"the secret key is revoked"}}`},
		{"403 no sys:authz:check", 403, `{"error":{"code":"forbidden","message":"missing sys:authz:check"}}`},
		{"404", 404, `404 page not found`},
		{"429", 429, `{"error":{"code":"rate_limited"}}`},
		{"500", 500, `{"error":{"code":"internal"}}`},
		{"503", 503, `<html>Service Unavailable</html>`},
		{"200 not JSON", 200, `<html>a captive portal</html>`},
		{"unreachable", 0, ``},
	} {
		t.Run(c.name, func(t *testing.T) {
			az := hostAnswering(t, c.status, c.body)
			ok, err := az.Check(ctx, agent, "invoice_pay", inv, CheckOptions{Approval: &approval.Context{}})
			var ar *ApprovalRequiredError
			if ok || !errors.As(err, &ar) || !errors.Is(err, approval.ErrUnavailable) || ar.Action != "invoice_pay" || ar.ResourceID != "inv42" {
				t.Fatalf("action check: %v %v", ok, err)
			}
			if _, err := az.Check(ctx, agent, "invoice_pay", inv); err == nil || errors.Is(err, approval.ErrUnavailable) {
				t.Fatalf("plain check: %v", err)
			}
		})
	}

	// The principal's token and the agent's refusals stay *Error.
	for code, sentinel := range map[string]error{"invalid_token": ErrInvalidToken, "actor_refused": ErrActorRefused, "actor_invalid": ErrActorInvalid} {
		az := hostAnswering(t, 400, `{"error":{"code":"`+code+`","message":"no"}}`)
		_, err := az.Check(ctx, agent, "invoice_pay", inv, CheckOptions{Approval: &approval.Context{}})
		var e *Error
		if !errors.Is(err, sentinel) || !errors.As(err, &e) {
			t.Fatalf("%s: %v", code, err)
		}
	}

	// A context that ends is the context's error.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := hostAnswering(t, 200, `{}`).Check(cctx, agent, "invoice_pay", inv, CheckOptions{Approval: &approval.Context{}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

// retry_after at the top of the context, with no request (rate limited).
func TestRetryAfterWithoutARequest(t *testing.T) {
	az := hostAnswering(t, 200, `{"decision":false,"context":{"reason":"approval_rate_limited","retry_after":30}}`)
	_, err := az.Check(context.Background(), agent, "invoice_pay", Resource{Type: "invoice", ID: "i"}, CheckOptions{Approval: &approval.Context{}})
	var ar *ApprovalRequiredError
	if !errors.As(err, &ar) || !errors.Is(err, approval.ErrRateLimited) || ar.Request != nil || ar.RetryAfter != 30*time.Second {
		t.Fatalf("%v %+v", err, ar)
	}
}
