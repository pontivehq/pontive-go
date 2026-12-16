package ai

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	// retryWindow is how long a failed or refused attempt is remembered for
	// the SDK's retry of it.
	retryWindow = time.Minute
	// maxRemembered bounds the attempts a binding remembers.
	maxRemembered = 256
	// eventType is every line's usage event type, before any KeyPrefix
	// (pontive-spec 57 §7.4).
	eventType = "llm_call"
	// callProperty marks the one line of a call that the llm_calls count
	// meter counts: the hold's first line, always above zero, so an expired
	// hold records it once, and the settle's first line above zero, since a
	// line of zero records no event.
	callProperty = "call"
	warnPrefix   = "[pontive] "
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
	base      http.RoundTripper
	strict    bool
	logger    *slog.Logger
	warned    sync.Map // warning key → struct{}: given once per process
	uncounted sync.Map // count URL → struct{}: answered 404 or 405
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	k := kindOf(req)
	if k == kindNone {
		return t.base.RoundTrip(req)
	}
	b := bindingFrom(req.Context())
	if b == nil {
		return t.unmetered(req, nil, "its context has no ai.Bind")
	}
	if b.err != nil {
		closeBody(req)
		return nil, b.err
	}
	raw, err := readBody(req)
	if err != nil {
		return nil, err
	}
	r, why := parseRequest(k, raw, req.URL, b)
	if why != "" {
		return t.unmetered(req, raw, why)
	}

	fp := fingerprint(req, raw)
	if retry, _ := strconv.Atoi(req.Header.Get(retryHeader)); retry > 0 {
		// The SDK's retry of a call refused before the provider: the same
		// answer, billing not asked again.
		if err := b.calls.final(fp); err != nil {
			return nil, err
		}
	}
	res, err := t.attempt(req, b, r, fp)
	if err != nil && final(err) {
		b.calls.keepFinal(fp, err)
	}
	return res, err
}

// unmetered sends a call the transport cannot meter, with a warning the
// first time, or refuses it on a Strict transport.
func (t *transport) unmetered(req *http.Request, raw []byte, why string) (*http.Response, error) {
	where := req.URL.Scheme + "://" + req.URL.Host + req.URL.Path
	if t.strict {
		closeBody(req)
		return nil, &UnmeteredError{Why: why, URL: where}
	}
	t.warnOnce("unmetered:"+why, "an LLM call was sent unmetered: "+why, "url", where)
	if raw != nil {
		return t.base.RoundTrip(withBody(req, raw))
	}
	return t.base.RoundTrip(req)
}

func (t *transport) warnOnce(key, msg string, args ...any) {
	if _, seen := t.warned.LoadOrStore(key, struct{}{}); !seen {
		t.logger.Warn(warnPrefix+msg, args...)
	}
}

// attempt is one attempt of a metered call: the hold, the provider's call,
// and its settle or release off the response path.
func (t *transport) attempt(req *http.Request, b *binding, r *request, fp [sha256.Size]byte) (*http.Response, error) {
	txid, err := b.calls.transactionID(b.transactionID, fp)
	if err != nil {
		return nil, err
	}
	st := &held{txid: txid, input: r.estimate, estimated: r.estimated}
	h, err := t.decide(req, r, b, st, fp)
	if err != nil {
		if mayHaveLanded(err) {
			// Billing did not answer a hold it may have made all the same:
			// released by its transaction id, which the SDK's retry keeps
			// once that lands.
			b.calls.failed(fp, txid, t.releaseTransaction(b, txid))
		}
		return nil, err
	}
	if h.Closed() {
		// A replay of a transaction already settled or expired: it was paid
		// for, and is not paid again.
		t.warnOnce("closed:"+txid, fmt.Sprintf("transaction %s was already %s; the call is sent and not paid again", txid, h.Status))
		res, err := t.base.RoundTrip(withBody(req, r.body))
		if err != nil || res.StatusCode < 200 || res.StatusCode > 299 {
			b.calls.failed(fp, txid, nil)
		}
		return res, err
	}

	res, err := t.base.RoundTrip(withBody(req, r.body))
	if err != nil || res.StatusCode < 200 || res.StatusCode > 299 {
		// The provider charges only for an answered call: the hold is freed,
		// and the SDK's retry holds again under the same transaction id once
		// the release lands.
		b.calls.failed(fp, txid, t.release(h, txid))
		return res, err
	}
	b.calls.succeeded(fp)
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

// held is what an attempt held: its transaction id, and the input, an
// estimate or a count.
type held struct {
	txid      string
	input     int64
	estimated bool
}

// decide holds the call's worst case: the estimate, or a count where it
// matters (pontive-spec 57 §7.4, step 2). It answers the hold to settle,
// or the refusal, after releasing anything it still holds.
func (t *transport) decide(req *http.Request, r *request, b *binding, st *held, fp [sha256.Size]byte) (*billing.Hold, error) {
	ctx := req.Context()
	countable := func() bool {
		return st.estimated && b.count != CountNever && r.countable && !t.noCount(countKey(req.URL, r.kind))
	}
	if b.count == CountAlways && countable() {
		if n, ok := t.count(ctx, req, r); ok {
			st.input, st.estimated = n, false
		}
	}

	h, err := b.ents.Hold(ctx, b.hold(r, st.txid, st.input, st.estimated))
	if err != nil || h.Unavailable {
		return h, err
	}
	nearOrShort := h.NearLimit
	if !h.Allowed {
		nearOrShort = forAnAmount[h.Reason]
	}
	if nearOrShort && countable() {
		if n, ok := t.count(ctx, req, r); ok {
			exact := b.hold(r, st.txid, n, false)
			switch {
			case h.Allowed:
				// A re-hold in place: the count replaces the estimate. Refused,
				// the estimate's hold stands, and is released; not answered,
				// it stands and is settled.
				again, err := b.ents.Hold(ctx, exact)
				switch {
				case err == nil && !again.Unavailable && !again.Allowed:
					t.release(h, st.txid)
					return nil, refused(again)
				case err == nil && !again.Unavailable:
					h = again
				}
				st.input, st.estimated = n, false
			case n < st.input:
				// A count at or above the refused estimate would be refused
				// again, and is not asked (pontive-spec 57 §7.4).
				again, err := b.ents.Hold(ctx, exact)
				if err != nil || again.Unavailable {
					if err == nil || mayHaveLanded(err) {
						// Not answered, it may have been made: released by the
						// transaction id, as a lost first hold is.
						b.calls.failed(fp, st.txid, t.releaseTransaction(b, st.txid))
					}
					return nil, refused(h)
				}
				h = again
				st.input, st.estimated = n, false
			}
		}
	}
	if !h.Allowed {
		return nil, refused(h)
	}
	return h, nil
}

// hold is the hold of a call's worst case, a line for each feature the
// binding meters, in this order: the input, the cached and cache-write
// input at a token each, marked estimated, so the settle may name them,
// the output at its maximum, and the request (pontive-spec 57 §7.4). The
// first line carries the call property.
func (b *binding) hold(r *request, transactionID string, input int64, estimated bool) billing.HoldRequest {
	props := make(map[string]any, len(b.properties)+2)
	for k, v := range b.properties {
		props[k] = v
	}
	if _, own := props["provider"]; !own {
		props["provider"] = r.kind.provider()
	}
	// The call marker is the transport's own: a caller's would mark every
	// line.
	delete(props, callProperty)
	props["model"] = r.model
	line := func(feature string, quantity int64, estimated bool) billing.HoldLine {
		return billing.HoldLine{Feature: feature, Quantity: strconv.FormatInt(max(1, quantity), 10), EventType: b.eventType, Properties: props, Estimated: estimated}
	}
	f := b.features
	var lines []billing.HoldLine
	if f.Input != "" {
		lines = append(lines, line(f.Input, input, estimated))
	}
	if f.CachedInput != "" {
		lines = append(lines, line(f.CachedInput, 1, true))
	}
	if f.CacheWrite != "" {
		lines = append(lines, line(f.CacheWrite, 1, true))
	}
	if f.Output != "" && r.maxOutput > 0 {
		lines = append(lines, line(f.Output, r.maxOutput, false))
	}
	if f.Requests != "" {
		lines = append(lines, line(f.Requests, 1, false))
	}
	if len(lines) > 0 {
		first := make(map[string]any, len(props)+1)
		for k, v := range props {
			first[k] = v
		}
		first[callProperty] = true
		lines[0].Properties = first
	}
	return billing.HoldRequest{Lines: lines, TransactionID: transactionID, TTL: b.ttl, EstimateMargin: b.margin}
}

// settle settles the call from the usage the response reported, off the
// response path, once its body ended or was closed (pontive-spec 57 §7.4,
// steps 4 and 5): one line per held token type above zero, in the hold's
// order, the first carrying the call property. An answer that reported no
// usage settles the input as held and the most output, marked estimated.
func (t *transport) settle(h *billing.Hold, b *binding, r *request, st *held, m *meter, header http.Header) {
	tk, reported := m.tokens(st.input, st.estimated)
	if !reported {
		tk = tokens{input: st.input, inputEstimated: st.estimated, output: r.maxOutput, outputEstimated: true}
	}
	model := m.model
	if model == "" {
		model = r.model
	}
	requestID := requestID(header, m.id)
	f := b.features
	// A token type without a feature of its own is billed as input.
	input := tk.input
	if f.CachedInput == "" {
		input += tk.cached
	}
	if f.CacheWrite == "" {
		input += tk.cacheWrite
	}
	type role struct {
		feature   string
		quantity  int64
		estimated bool
		tokens    bool // a token type, not the request
		held      bool // the hold has its line
	}
	// The hold's lines, in its order.
	var held []role
	for _, l := range [...]role{
		{f.Input, input, tk.inputEstimated, true, true},
		{f.CachedInput, tk.cached, false, true, true},
		{f.CacheWrite, tk.cacheWrite, false, true, true},
		{f.Output, tk.output, tk.outputEstimated, true, r.maxOutput > 0},
		{f.Requests, 1, false, false, true},
	} {
		if l.feature != "" && l.held {
			held = append(held, l)
		}
	}
	var lines []billing.SettleLine
	tokensHeld, tokensUsed := false, false
	for _, l := range held {
		tokensHeld = tokensHeld || l.tokens
		if l.quantity <= 0 {
			continue
		}
		tokensUsed = tokensUsed || l.tokens
		props := map[string]any{"model": model}
		if requestID != "" {
			props["request_id"] = requestID
		}
		if l.estimated {
			props["estimated"] = true
		}
		lines = append(lines, billing.SettleLine{Feature: l.feature, Quantity: strconv.FormatInt(l.quantity, 10), Properties: props})
	}
	if tokensHeld && !tokensUsed {
		// A call that recorded no tokens is no call: released, its request
		// line included.
		lines = nil
	}
	if len(lines) > 0 {
		// lines come from held, so it has a first line.
		markCall(lines, held[0].feature)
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

// markCall puts the call marker on one line of the settle: its first, unless
// it has a line of the hold's first line's feature. Billing gives each
// settle line the first held line of its feature not yet taken, with that
// held line's properties under it, so such a line takes the marker the
// hold's first line carries; marking it alone keeps one marked event a
// call.
func markCall(lines []billing.SettleLine, first string) {
	target := 0
	for i, l := range lines {
		if l.Feature == first {
			target = i
			break
		}
	}
	lines[target].Properties[callProperty] = true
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

// release releases an attempt's hold in the background; the channel is
// closed once the release lands or is given up, nil when none was sent.
func (t *transport) release(h *billing.Hold, txid string) <-chan struct{} {
	if err := h.Release(); err != nil {
		t.logger.Error(warnPrefix+"an LLM call's release was not sent", "transaction_id", txid, "error", err)
		return nil
	}
	return h.Done()
}

// releaseTransaction releases the call's hold by its transaction id in the
// background, for a hold billing may have made without answering.
func (t *transport) releaseTransaction(b *binding, txid string) <-chan struct{} {
	done, err := b.ents.ReleaseHold(txid)
	if err != nil {
		t.logger.Error(warnPrefix+"an LLM call's release was not sent", "transaction_id", txid, "error", err)
		return nil
	}
	return done
}

// final reports whether an attempt's error would be the same on the SDK's
// retry, answered again at once rather than asked again: a refusal, an
// unresolved payer, a hold billing refused as invalid, an invalid binding,
// and billing unavailable, which the billing client already retried.
func final(err error) bool {
	var refusal *RefusedError
	var unmetered *UnmeteredError
	var apiErr *management.APIError
	switch {
	case errors.As(err, &refusal), errors.As(err, &unmetered),
		errors.Is(err, billing.ErrCustomerUnresolved), errors.Is(err, billing.ErrInvalidRequest),
		errors.Is(err, billing.ErrUnavailable), errors.Is(err, ErrInvalidBinding):
		return true
	case errors.As(err, &apiErr):
		s := apiErr.StatusCode
		return s >= 400 && s < 500 && s != http.StatusRequestTimeout && s != http.StatusTooManyRequests
	}
	return false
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

// calls are a binding's calls: the transaction ids it numbered, and the
// attempts it remembers for the SDK's retries, by the request's
// fingerprint.
type calls struct {
	mu       sync.Mutex
	sequence int
	failures map[[sha256.Size]byte]*failure
	finals   map[[sha256.Size]byte]finalAnswer
}

// failure is a failed attempt, kept for its SDK's retry.
type failure struct {
	callID   string          // the call's transaction id
	lastID   string          // the failed attempt's: the call's, or {callID}-r{n}
	released <-chan struct{} // closed once its release landed or was given up
	retries  int
	at       time.Time
}

// freed reports whether the attempt's hold is freed, so a new hold under
// its id is decided afresh.
func (f *failure) freed() bool {
	if f.released == nil {
		return true
	}
	select {
	case <-f.released:
		return true
	default:
		return false
	}
}

// finalAnswer is an answer retrying cannot change, kept so the SDK's
// retries of the call get it at once.
type finalAnswer struct {
	err error
	at  time.Time
}

// transactionID is the attempt's transaction id. A retry of a failed
// attempt keeps the call's, which the release freed (pontive-spec 57 §7.4,
// step 3); while that release is still on its way, the retry takes
// {id}-r{n}, so it never meets the hold being released. A new call takes
// the binding's TransactionID, numbered {id}.2, {id}.3 after the first, or
// one made up.
func (c *calls) transactionID(fixed string, fp [sha256.Size]byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(time.Now())
	if f, ok := c.failures[fp]; ok {
		if f.freed() {
			return f.lastID, nil
		}
		f.retries++
		return fmt.Sprintf("%s-r%d", f.callID, f.retries), nil
	}
	c.sequence++
	switch {
	case fixed == "":
		return newTransactionID(), nil
	case c.sequence == 1:
		return fixed, nil
	}
	id := fixed + "." + strconv.Itoa(c.sequence)
	if !validTransactionID(id) {
		return "", fmt.Errorf("%w: the transaction id %s is over %d characters", ErrInvalidBinding, id, maxTransactionID)
	}
	return id, nil
}

// failed remembers a failed attempt for its SDK's retry, which keeps the
// transaction id once released is closed.
func (c *calls) failed(fp [sha256.Size]byte, txid string, released <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failures == nil {
		c.failures = map[[sha256.Size]byte]*failure{}
	}
	f := &failure{callID: txid, lastID: txid, released: released, at: time.Now()}
	if prev, ok := c.failures[fp]; ok {
		f.callID, f.retries = prev.callID, prev.retries
	}
	c.failures[fp] = f
}

func (c *calls) succeeded(fp [sha256.Size]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.failures, fp)
}

func (c *calls) final(fp [sha256.Size]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(time.Now())
	return c.finals[fp].err
}

func (c *calls) keepFinal(fp [sha256.Size]byte, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finals == nil {
		c.finals = map[[sha256.Size]byte]finalAnswer{}
	}
	c.finals[fp] = finalAnswer{err: err, at: time.Now()}
}

// prune forgets attempts past the retry window, and the oldest past the
// bound.
func (c *calls) prune(now time.Time) {
	pruneMap(c.failures, now, func(f *failure) time.Time { return f.at })
	pruneMap(c.finals, now, func(f finalAnswer) time.Time { return f.at })
}

func pruneMap[V any](m map[[sha256.Size]byte]V, now time.Time, at func(V) time.Time) {
	for fp, v := range m {
		if now.Sub(at(v)) > retryWindow {
			delete(m, fp)
		}
	}
	for len(m) > maxRemembered {
		var oldest [sha256.Size]byte
		var first time.Time
		for fp, v := range m {
			if first.IsZero() || at(v).Before(first) {
				oldest, first = fp, at(v)
			}
		}
		delete(m, oldest)
	}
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

// newTransactionID is a call's transaction id when the binding fixed none.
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
