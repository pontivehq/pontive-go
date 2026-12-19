package transactions

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/pontivehq/pontive-go/internal/respond"
	"github.com/pontivehq/pontive-go/resourceserver"
)

type decisionKey struct{}

type holdKey struct{}

// WithDecision returns ctx carrying d.
func WithDecision(ctx context.Context, d *Decision) context.Context {
	return context.WithValue(ctx, decisionKey{}, d)
}

// DecisionFrom is the decision ConsumeMiddleware or HoldMiddleware made for
// the request, or nil.
func DecisionFrom(ctx context.Context) *Decision {
	if d, ok := ctx.Value(decisionKey{}).(*Decision); ok {
		return d
	}
	if h := HoldFrom(ctx); h != nil {
		return h.Decision
	}
	return nil
}

// WithHold returns ctx carrying h.
func WithHold(ctx context.Context, h *Hold) context.Context {
	return context.WithValue(ctx, holdKey{}, h)
}

// HoldFrom is the hold HoldMiddleware made for the request, or nil. The
// handler settles it with what the call used.
func HoldFrom(ctx context.Context) *Hold {
	h, _ := ctx.Value(holdKey{}).(*Hold)
	return h
}

// ConsumeMiddleware holds a route to one paid call: before the handler runs,
// it decides the call with RequireAndConsume, for the principal
// resourceserver's RequireBearer verified, from the request build makes of
// the HTTP request. The handler runs only when the decision allowed it,
// with the decision in its context (DecisionFrom). A refusal is answered as
// WriteError does: 403 for authorization and approval, 402 for the
// entitlement, 422 for a transaction id that cannot be replayed, 429 for
// consume_busy after its retries, and 400 invalid_request for a call its
// caller can fix, a *CallerError, with its Message: a query that does not
// decode, or a transaction id that is not 1 to 128 printable ASCII
// characters. An error from build is 400 invalid_request too: its Message
// when it holds a *CallerError, so return one to tell the caller what to
// change, and otherwise "The call could not be decided as sent.". Each is
// logged, and no answer carries an error's text. A request without a
// verified principal is 500: mount RequireBearer first.
//
// The call is the route's ([RouteCall]): a Call whose Name build leaves
// empty is named by the request's method and the path template of the
// http.ServeMux pattern it matched, "POST /invoices/{id}/pay", and one whose
// Arguments build leaves nil takes the path parameters and the query. Set
// Arguments to bind a replay to more of the call, such as its body. A
// request no pattern matched, served by another router, needs the Name from
// build, or is answered 500.
//
//	pay := d.ConsumeMiddleware(func(r *http.Request) (transactions.ConsumeRequest, error) {
//		return transactions.ConsumeRequest{
//			Permission:    "invoice_pay",
//			Resource:      transactions.Resource{Type: "invoice", ID: r.PathValue("id")},
//			Feature:       "ai_credits",
//			Quantity:      "12",
//			TransactionID: r.Header.Get("Idempotency-Key"),
//			Approval:      &transactions.Approval{Summary: "Pay invoice " + r.PathValue("id")},
//		}, nil
//	})
//	mux.Handle("POST /invoices/{id}/pay", rs.RequireBearer()(pay(handler)))
func (c *Client) ConsumeMiddleware(build func(*http.Request) (ConsumeRequest, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := principal(w, r)
			if !ok {
				return
			}
			req, err := build(r)
			if err != nil {
				c.writeInvalid(w, r, err)
				return
			}
			if req.Call, err = routeCallOf(r, req.Call); err != nil {
				c.writeCallError(w, r, err)
				return
			}
			d, err := c.RequireAndConsume(r.Context(), p, req)
			if err != nil {
				c.writeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithDecision(r.Context(), d)))
		})
	}
}

// HoldMiddleware holds a route to one paid call priced after it runs:
// before the handler runs, it decides the call with RequireAndHold, from the
// request build makes, names the call and answers a refusal as
// ConsumeMiddleware does. The handler gets the hold in its context
// (HoldFrom) and settles it with what the call used. Once the handler
// returns, a hold it neither settled nor released is released when the
// handler failed before acting, by a panic or a status of 400 or more, and
// settled at its held lines otherwise, since the call ran and reported
// nothing.
func (c *Client) HoldMiddleware(build func(*http.Request) (HoldRequest, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := principal(w, r)
			if !ok {
				return
			}
			req, err := build(r)
			if err != nil {
				c.writeInvalid(w, r, err)
				return
			}
			if req.Call, err = routeCallOf(r, req.Call); err != nil {
				c.writeCallError(w, r, err)
				return
			}
			h, err := c.RequireAndHold(r.Context(), p, req)
			if err != nil {
				c.writeError(w, r, err)
				return
			}
			rec := &statusRecorder{ResponseWriter: w}
			defer func() {
				if v := recover(); v != nil {
					c.finish(h, true)
					panic(v)
				}
				c.finish(h, rec.status >= http.StatusBadRequest)
			}()
			next.ServeHTTP(rec, r.WithContext(WithHold(r.Context(), h)))
		})
	}
}

// finish closes a hold its handler left open: released when the handler
// failed, settled at its held lines otherwise.
func (c *Client) finish(h *Hold, failed bool) {
	if h.Closed() {
		return
	}
	op, err := OpRelease, error(nil)
	if failed {
		err = h.Release()
	} else {
		c.logger.Warn(warnPrefix+"the handler reported no usage; the hold is settled at its held lines", "hold_id", h.ID, "transaction_id", h.TransactionID)
		op, err = OpSettle, h.SettleHeld()
	}
	if err != nil {
		c.report(&BackgroundError{Op: op, HoldID: h.ID, TransactionID: h.TransactionID, Err: err})
	}
}

// routeCallOf is given, its empty Name and nil Arguments the route's.
func routeCallOf(r *http.Request, given Call) (Call, error) {
	if given.Name != "" && given.Arguments != nil {
		return given, nil
	}
	if given.Name == "" {
		template, _, ok := routeTemplate(r.Pattern)
		if !ok {
			return Call{}, ErrNoRoutePattern
		}
		given.Name = strings.ToUpper(r.Method) + " " + template
	}
	if given.Arguments == nil {
		args, err := RouteArguments(r)
		if err != nil {
			return Call{}, err
		}
		given.Arguments = args
	}
	return given, nil
}

// writeCallError answers a request whose call cannot be named: a query
// that does not decode is the caller's, 400 with a *CallerError's words; a
// route with no pattern the server's, 500. Each is logged.
func (c *Client) writeCallError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrInvalidRequest) {
		c.writeInvalid(w, r, err)
		return
	}
	c.logger.ErrorContext(r.Context(), warnPrefix+"a paid call could not be named", "error", err)
	internalError().Write(w)
}

// writeError answers a refused request, logging what is not a refusal: a
// call its caller can fix as writeInvalid answers it, anything else no
// refusal explains 500.
func (c *Client) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if callerError(err) != nil {
		c.writeInvalid(w, r, err)
		return
	}
	rec := &statusRecorder{ResponseWriter: w}
	WriteError(rec, err)
	if rec.status >= http.StatusInternalServerError {
		c.logger.ErrorContext(r.Context(), warnPrefix+"a paid call could not be decided", "error", err)
	}
}

// principal is the verified principal RequireBearer put in the request's
// context; without one the route is answered 500, since the middleware is
// mounted without RequireBearer before it.
func principal(w http.ResponseWriter, r *http.Request) (*resourceserver.Principal, bool) {
	p := resourceserver.PrincipalFrom(r.Context())
	if p == nil {
		respond.JSON(http.StatusInternalServerError, map[string]any{"error": map[string]any{
			"code": "internal_error", "message": "The route is not behind RequireBearer, so its caller is not verified.",
		}}).Write(w)
		return nil, false
	}
	return p, true
}

// writeInvalid answers a request that cannot be decided as sent, 400
// invalid_request with the Message of the *CallerError err holds, or in
// the same words whatever else err says, and logs err: what build
// returned, what the call's naming found wrong, or what the decision
// refused before sending.
func (c *Client) writeInvalid(w http.ResponseWriter, r *http.Request, err error) {
	c.logger.WarnContext(r.Context(), warnPrefix+"a paid call could not be decided as sent; it is refused invalid_request", "error", err)
	invalidRequest(callerError(err)).Write(w)
}

// statusRecorder notes the status a handler answers with.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 && code >= http.StatusOK {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the writer beneath.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
