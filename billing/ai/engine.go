package ai

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/management"
)

const (
	// retryHeader is the attempt number the OpenAI and Anthropic SDKs send,
	// 0 on a call's first attempt.
	retryHeader = "X-Stainless-Retry-Count"
	// releaseWait bounds how long a retry waits for its failed attempt's
	// release before it holds under a fresh transaction id instead.
	releaseWait = time.Second
	// callMemory is how long a failed or refused attempt is remembered for
	// the SDK's retry of it.
	callMemory = 2 * time.Minute
	// maxCalls bounds the attempts a binding remembers.
	maxCalls   = 1000
	warnPrefix = "[pontive] "
)

// The reasons a hold is refused for an amount, after which a count may
// let a call through that the estimate refused (pontive-spec 57 §7.4).
var forAnAmount = map[string]bool{
	management.ReasonAllowanceExhausted: true,
	management.ReasonBalanceExhausted:   true,
	management.ReasonActorLimitReached:  true,
}

// transport meters LLM calls through base.
type transport struct {
	base    http.RoundTripper
	strict  bool
	logger  *slog.Logger
	warned  sync.Once
	noCount sync.Map // base URL → struct{}: answered 404 to a count
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	k := kindOf(req)
	if k == kindNone {
		return t.base.RoundTrip(req)
	}
	b := bindingFrom(req.Context())
	if b == nil {
		if t.strict {
			closeBody(req)
			return nil, ErrUnbound
		}
		t.warned.Do(func() {
			t.logger.Warn(warnPrefix+"an LLM call without ai.Bind was sent unmetered; bind the call's context, or use ai.Strict to refuse it",
				"path", req.URL.Path)
		})
		return t.base.RoundTrip(req)
	}
	if b.err != nil {
		closeBody(req)
		return nil, b.err
	}
	raw, err := readBody(req)
	if err != nil {
		return nil, err
	}
	r, ok := parseRequest(k, raw, req.URL, b)
	if !ok {
		// Not the format's: the provider refuses it, or it is not a call.
		return t.base.RoundTrip(withBody(req, raw))
	}

	fp := fingerprint(req, raw)
	st := b.calls.begin(req, fp)
	if st.refusal != nil {
		b.calls.keep(fp, st)
		return nil, st.refusal
	}
	t.afterRelease(req.Context(), st)
	h, err := t.decide(req, r, b, st)
	if err != nil {
		if mayHaveLanded(err) {
			// Billing did not answer a hold it may have made all the same.
			t.releaseTransaction(b, st)
		}
		if deterministic(err) {
			st.refusal = err
			b.calls.keep(fp, st)
		}
		return nil, err
	}

	res, err := t.base.RoundTrip(withBody(req, r.body))
	if err != nil || res.StatusCode < 200 || res.StatusCode > 299 {
		// The provider charges only for an answered call: the hold is freed
		// for the SDK's retry, under the same transaction id.
		t.release(h, st)
		b.calls.keep(fp, st)
		return res, err
	}
	stream := r.stream
	if ct, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err == nil {
		stream = ct == "text/event-stream"
	}
	res.Body = &meteredBody{
		rc: res.Body, meter: newMeter(r.kind, stream),
		settle: func(m *meter) { t.settle(h, b, r, st, m, res.Header) },
	}
	return res, nil
}

// decide holds the call's worst case: the estimate, or a count where it
// matters (pontive-spec 57 §7.4, step 2). It answers the hold to settle,
// or the refusal, after releasing anything it still holds.
func (t *transport) decide(req *http.Request, r *request, b *binding, st *call) (*billing.Hold, error) {
	ctx := req.Context()
	input, counted := r.estimate, false
	switch {
	case st.counted:
		input, counted = st.count, true
	case b.count == CountAlways:
		if n, ok := t.count(ctx, req, r); ok {
			input, counted = n, true
		}
	}
	st.count, st.counted = input, counted

	h, err := b.ents.Hold(ctx, b.hold(r, st.txid, input, !counted))
	if err != nil || h.Unavailable {
		return h, err
	}
	canCount := !counted && b.count != CountNever && r.countable
	switch {
	case !h.Allowed:
		if !canCount || !forAnAmount[h.Reason] {
			return nil, refused(h)
		}
		n, ok := t.count(ctx, req, r)
		if !ok || n >= input {
			return nil, refused(h)
		}
		st.count, st.counted = n, true
		again, err := b.ents.Hold(ctx, b.hold(r, st.txid, n, false))
		switch {
		case err != nil:
			return nil, err
		case !again.Allowed:
			return nil, refused(again)
		}
		return again, nil
	case h.NearLimit && canCount:
		n, ok := t.count(ctx, req, r)
		if !ok || n == input {
			return h, nil
		}
		// A re-hold under the same transaction id replaces the estimate in
		// place; refused, the estimate's hold stands and is released. One
		// billing did not answer leaves the estimate's hold, which the
		// settle replaces.
		again, err := b.ents.Hold(ctx, b.hold(r, st.txid, n, false))
		if err != nil || again.Unavailable {
			t.logger.Debug(warnPrefix+"the counted re-hold was not answered; the estimate's hold stands", "transaction_id", st.txid, "error", err)
			return h, nil
		}
		st.count, st.counted = n, true
		if !again.Allowed {
			t.release(h, st)
			return nil, refused(again)
		}
		return again, nil
	}
	return h, nil
}

// hold is the hold of a call's worst case: the input, the output at its
// maximum, and the cached and cache-write input at a token each, so the
// settle may name them (pontive-spec 57 §7.4).
func (b *binding) hold(r *request, transactionID string, input int64, estimated bool) billing.HoldRequest {
	props := make(map[string]any, len(b.properties)+2)
	for k, v := range b.properties {
		props[k] = v
	}
	props["provider"], props["model"] = r.kind.provider(), r.model
	f := b.features
	line := func(feature string, quantity int64) billing.HoldLine {
		return billing.HoldLine{Feature: feature, Quantity: strconv.FormatInt(max(1, quantity), 10), EventType: f.EventType, Properties: props}
	}
	in := line(f.Input, input)
	in.Estimated = estimated
	lines := []billing.HoldLine{in}
	if r.kind != kindEmbeddings {
		lines = append(lines, line(f.Output, r.maxOutput))
		if f.CachedInput != "" {
			lines = append(lines, line(f.CachedInput, 1))
		}
		if f.CacheWrite != "" {
			lines = append(lines, line(f.CacheWrite, 1))
		}
	}
	return billing.HoldRequest{Lines: lines, TransactionID: transactionID, TTL: b.ttl, EstimateMargin: b.margin}
}

// settle settles the call from the usage the response reported, off the
// response path, once its body ended or was closed (pontive-spec 57 §7.4,
// steps 4 and 5).
func (t *transport) settle(h *billing.Hold, b *binding, r *request, st *call, m *meter, header http.Header) {
	tk, reported := m.tokens(st.count)
	if !reported {
		// A JSON answer without its usage, or one closed before it was read:
		// the provider charged it, at most what was held.
		if err := h.SettleHeld(); err != nil {
			t.logger.Error(warnPrefix+"an LLM call's settle was not sent", "transaction_id", st.txid, "error", err)
		}
		return
	}
	f := b.features
	props := func(estimated bool) map[string]any {
		p := map[string]any{}
		if m.model != "" {
			p["model"] = m.model
		}
		if id := requestID(header, m.id); id != "" {
			p["request_id"] = id
		}
		if estimated {
			p["estimated"] = true
		}
		return p
	}
	input := tk.input
	var lines []billing.SettleLine
	add := func(feature string, quantity int64, estimated bool) {
		if quantity > 0 {
			lines = append(lines, billing.SettleLine{Feature: feature, Quantity: strconv.FormatInt(quantity, 10), Properties: props(estimated)})
		}
	}
	cachedOwn := f.CachedInput != "" && r.kind != kindEmbeddings
	writeOwn := f.CacheWrite != "" && r.kind != kindEmbeddings
	if !cachedOwn {
		input += tk.cached
	}
	if !writeOwn {
		input += tk.cacheWrite
	}
	add(f.Input, input, tk.inputEstimated)
	if r.kind != kindEmbeddings {
		add(f.Output, tk.output, tk.outputEstimated)
	}
	if cachedOwn {
		add(f.CachedInput, tk.cached, false)
	}
	if writeOwn {
		add(f.CacheWrite, tk.cacheWrite, false)
	}
	var err error
	if len(lines) == 0 {
		err = h.Release()
	} else {
		err = h.Settle(lines...)
	}
	if err != nil {
		t.logger.Error(warnPrefix+"an LLM call's settle was not sent", "transaction_id", st.txid, "error", err)
	}
}

// requestID is the provider's id of the call: its request-id header, else
// the response's id.
func requestID(h http.Header, id string) string {
	for _, k := range [...]string{"Request-Id", "X-Request-Id"} {
		if v := h.Get(k); v != "" {
			return v
		}
	}
	return id
}

// release releases an attempt's hold in the background, for the SDK's
// retry of it.
func (t *transport) release(h *billing.Hold, st *call) {
	if err := h.Release(); err != nil {
		t.logger.Error(warnPrefix+"an LLM call's release was not sent", "transaction_id", st.txid, "error", err)
		return
	}
	st.released = h.Done()
}

// afterRelease waits for the release of the attempt a retry repeats, so
// its hold under the same transaction id is a new one, not the one being
// released. A release that has not landed within releaseWait leaves the
// retry a fresh transaction id, unless the caller fixed it.
func (t *transport) afterRelease(ctx context.Context, st *call) {
	if st.released == nil {
		return
	}
	released := st.released
	st.released = nil
	if st.fixed {
		select {
		case <-released:
		case <-ctx.Done():
		}
		return
	}
	timer := time.NewTimer(releaseWait)
	defer timer.Stop()
	select {
	case <-released:
	case <-timer.C:
		st.txid = newTransactionID()
	case <-ctx.Done():
	}
}

// releaseTransaction releases the call's hold by its transaction id in the
// background; a retry of the call waits for it as for any release.
func (t *transport) releaseTransaction(b *binding, st *call) {
	done, err := b.ents.ReleaseHold(st.txid)
	if err != nil {
		t.logger.Error(warnPrefix+"an LLM call's release was not sent", "transaction_id", st.txid, "error", err)
		return
	}
	st.released = done
}

// deterministic reports whether an attempt's error would be the same on
// the SDK's retry, answered again at once rather than asked again: a
// refusal, an unresolved payer, an invalid hold, and billing unavailable,
// which the billing client already retried.
func deterministic(err error) bool {
	var refusal *RefusedError
	return errors.As(err, &refusal) || errors.Is(err, billing.ErrCustomerUnresolved) ||
		errors.Is(err, billing.ErrInvalidRequest) || errors.Is(err, billing.ErrUnavailable)
}

// mayHaveLanded reports whether a hold that failed may have been made all
// the same: billing did not answer it, or its context ended.
func mayHaveLanded(err error) bool {
	var apiErr *management.APIError
	switch {
	case errors.Is(err, billing.ErrUnavailable), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return true
	case errors.As(err, &apiErr):
		return apiErr.StatusCode >= http.StatusInternalServerError
	}
	var connErr *management.ConnectionError
	return errors.As(err, &connErr)
}

// call is a call's state across the attempts the SDK makes of it.
type call struct {
	txid     string
	fixed    bool // txid came from WithTransactionID
	refusal  error
	released <-chan struct{}
	count    int64
	counted  bool
	at       time.Time
}

// calls remembers a binding's failed and refused attempts, by the
// request's fingerprint, for the SDK's retries of them.
type calls struct {
	mu sync.Mutex
	m  map[[sha256.Size]byte]*call
}

// begin is an attempt's call: the one a retry repeats, taken from the
// remembered, or a new one.
func (c *calls) begin(req *http.Request, fp [sha256.Size]byte) *call {
	if retry, _ := strconv.Atoi(req.Header.Get(retryHeader)); retry > 0 {
		c.mu.Lock()
		st, ok := c.m[fp]
		delete(c.m, fp) // taken: an identical call's retry beside it starts afresh
		c.mu.Unlock()
		if ok && time.Since(st.at) <= callMemory {
			return st
		}
	}
	if id := transactionIDFrom(req.Context()); id != "" {
		return &call{txid: id, fixed: true, at: time.Now()}
	}
	return &call{txid: newTransactionID(), at: time.Now()}
}

func (c *calls) keep(fp [sha256.Size]byte, st *call) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[[sha256.Size]byte]*call{}
	}
	now := time.Now()
	if len(c.m) >= maxCalls {
		for k, v := range c.m {
			if now.Sub(v.at) > callMemory || len(c.m) >= maxCalls {
				delete(c.m, k)
			}
		}
	}
	st.at = now
	c.m[fp] = st
}

// fingerprint tells a call's attempts apart from other calls: its method,
// URL and body.
func fingerprint(req *http.Request, body []byte) [sha256.Size]byte {
	h := sha256.New()
	_, _ = io.WriteString(h, req.Method+" "+req.URL.String()+"\n")
	_, _ = h.Write(body)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// newTransactionID is a call's transaction id when the caller fixed none.
func newTransactionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "llm_" + hex.EncodeToString(b[:])
}

// meteredBody passes a response body through untouched, reading its usage
// as it goes, and settles once it ends or is closed.
type meteredBody struct {
	rc     io.ReadCloser
	settle func(m *meter)

	mu    sync.Mutex
	meter *meter
	once  sync.Once
}

func (b *meteredBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		b.mu.Lock()
		b.meter.write(p[:n])
		b.mu.Unlock()
	}
	if errors.Is(err, io.EOF) {
		b.end()
	}
	return n, err
}

func (b *meteredBody) Close() error {
	err := b.rc.Close()
	b.end()
	return err
}

func (b *meteredBody) end() {
	b.once.Do(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.meter.end()
		b.settle(b.meter)
	})
}

// readBody reads and closes the request's body.
func readBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	defer req.Body.Close()
	return io.ReadAll(req.Body)
}

// withBody is the request with body in place of its own.
func withBody(req *http.Request, body []byte) *http.Request {
	out := req.Clone(req.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	out.ContentLength = int64(len(body))
	return out
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}
