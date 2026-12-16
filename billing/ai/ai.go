package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pontivehq/pontive-go/billing"
	"github.com/pontivehq/pontive-go/management"
)

// The defaults of a binding (pontive-spec 57 §7.4, OD-11).
const (
	// DefaultMaxOutputTokens is the output held for an OpenAI request that
	// names no maximum.
	DefaultMaxOutputTokens = 4096
	// DefaultCountMargin is the estimate margin: a hold is final without a
	// count only when 1 + DefaultCountMargin times the estimated input
	// would fit.
	DefaultCountMargin = 0.5
	// DefaultEstimateDivisor divides the UTF-8 bytes of a request's text
	// into its estimated input tokens.
	DefaultEstimateDivisor = 3
	// DefaultPartAllowance is the input tokens an image, audio or file part
	// is estimated at.
	DefaultPartAllowance = 1600
)

// PresetStarter is the ai_credits_starter catalog template's token
// features (pontive-spec 57 §7.1): llm_input_tokens,
// llm_cached_input_tokens, llm_cache_write_tokens and llm_output_tokens.
// Its ai_requests is left out, since a plan without that feature would
// refuse every call not_entitled; add it with Features after the preset.
const PresetStarter = "ai_credits_starter"

// maxTransactionID is the longest transaction id a call takes, so that
// {id}:{n} fits billing's 128 characters.
const maxTransactionID = 120

var presets = map[string]FeatureKeys{
	PresetStarter: {
		Input:       "llm_input_tokens",
		CachedInput: "llm_cached_input_tokens",
		CacheWrite:  "llm_cache_write_tokens",
		Output:      "llm_output_tokens",
	},
}

// ErrInvalidBinding is wrapped by the error of a call whose binding is
// invalid: no entitlements, an unknown preset, no feature, or an option
// out of range. Nothing was sent.
var ErrInvalidBinding = errors.New("ai: invalid binding")

// UnmeteredError is a call on a metered path the transport could not
// meter, refused on a [Strict] transport: its context has no binding, its
// body is not a JSON object, or it names no model. Nothing was sent.
// Without Strict such a call is sent unmetered, with a warning the first
// time.
type UnmeteredError struct {
	// Why is why the call could not be metered.
	Why string
	// URL is the call's, without its query.
	URL string
}

func (e *UnmeteredError) Error() string {
	return fmt.Sprintf("ai: strict: the LLM call to %s was not sent: %s", e.URL, e.Why)
}

// RefusedError is a call billing refused before the provider was called
// (pontive-spec 57 §8): its hold was refused for not_entitled,
// allowance_exhausted, balance_exhausted, actor_limit_reached and the
// like, after a count where one could help. Nothing is held, and the
// provider was not called.
type RefusedError struct {
	// Reason is the refusal's reason, one of management's Reason* constants.
	Reason string
	// Feature is the refusing line's feature.
	Feature string
	// Limit is the refusing line's limit as it came; read it with
	// ActorLimitReached and MeteredLimit.
	Limit json.RawMessage
	// Warnings list attribution billing dropped.
	Warnings []management.SchemaIssue
	// Hold is billing's answer.
	Hold *billing.Hold
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("ai: the LLM call was refused: %s on %s", e.Reason, e.Feature)
}

// ActorLimitReached is the actor limit that refused, on
// actor_limit_reached; nil otherwise.
func (e *RefusedError) ActorLimitReached() *management.ActorLimitReached {
	r := management.CheckEntitlementResponse{Reason: &e.Reason, Limit: e.Limit}
	return r.ActorLimitReached()
}

// MeteredLimit is the refusing line's metered limit, when the reason is not
// an actor limit's; nil otherwise.
func (e *RefusedError) MeteredLimit() *management.MeteredEntitlement {
	r := management.CheckEntitlementResponse{Reason: &e.Reason, Limit: e.Limit}
	return r.MeteredLimit()
}

func refused(h *billing.Hold) *RefusedError {
	return &RefusedError{Reason: h.Reason, Feature: h.Feature, Limit: h.Limit, Warnings: h.Warnings, Hold: h}
}

// FeatureKeys are the metered features a call is held and settled on, by
// token type, each line on the usage event type llm_call. A type with no
// key is not a line: cached and cache-write input fold into Input, and
// output or requests not named are not metered. At least one of Input,
// Output and Requests is needed.
type FeatureKeys struct {
	// Input is the feature of uncached input tokens.
	Input string
	// Output is the feature of output tokens, reasoning included.
	Output string
	// CachedInput is the feature of input tokens read from the provider's
	// prompt cache.
	CachedInput string
	// CacheWrite is the feature of input tokens written to it.
	CacheWrite string
	// Requests is a feature on a count meter, one per call: ai_requests in
	// the starter template, which Free allows 50 a month.
	Requests string
}

// CountMode says when the provider's count endpoint is called before a
// hold (pontive-spec 57 §7.4).
type CountMode string

// The count modes.
const (
	// CountNearLimit counts when the hold is refused for an amount, or
	// allowed but near a limit, and holds again with the count: the
	// default.
	CountNearLimit CountMode = "near_limit"
	// CountAlways counts before every hold where it can, skipping the
	// estimate: a round trip before every call.
	CountAlways CountMode = "always"
	// CountNever keeps the estimate.
	CountNever CountMode = "never"
)

// Option configures a binding.
type Option func(*binding)

// Preset takes the feature keys of a catalog template, PresetStarter. A
// binding with neither Preset nor Features takes PresetStarter's.
func Preset(key string) Option {
	return func(b *binding) {
		if _, ok := presets[key]; !ok {
			b.fail("unknown preset %q", key)
			return
		}
		b.preset = key
	}
}

// Features takes your own feature keys; with Preset, merged over the
// preset's, so a key left empty keeps the preset's. They are taken as
// given, without the KeyPrefix.
func Features(f FeatureKeys) Option {
	return func(b *binding) { b.own = f }
}

// KeyPrefix is the key_prefix the catalog template was rendered with, so
// the preset's feature keys and the lines' event type are the keys billing
// rendered: {prefix}_{key}, one trailing underscore of the prefix dropped,
// or the key alone when the prefix is empty. Keys given with Features are
// taken as given. A prefix is checked as billing checks the template's
// parameter: empty, or 1 to 16 lowercase letters, digits and underscores
// starting with a letter.
func KeyPrefix(prefix string) Option {
	return func(b *binding) {
		if prefix != "" && !keyPrefixPattern.MatchString(prefix) {
			b.fail("KeyPrefix is empty, or 1 to 16 lowercase letters, digits and underscores starting with a letter")
			return
		}
		b.keyPrefix = prefix
	}
}

// keyPrefixPattern is billing's check of a template's key_prefix parameter.
var keyPrefixPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)

// joinKey is a key under a catalog template's key_prefix, as billing
// renders it.
func joinKey(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return strings.TrimSuffix(prefix, "_") + "_" + name
}

// resolve is the binding's feature keys, from its Preset, KeyPrefix and
// Features, and its lines' event type.
func (b *binding) resolve() {
	if b.preset == "" && b.own == (FeatureKeys{}) {
		b.preset = PresetStarter
	}
	b.eventType = joinKey(b.keyPrefix, eventType)
	b.features = presets[b.preset]
	for _, k := range [...]*string{
		&b.features.Input, &b.features.Output, &b.features.CachedInput, &b.features.CacheWrite, &b.features.Requests,
	} {
		if *k != "" {
			*k = joinKey(b.keyPrefix, *k)
		}
	}
	for _, k := range [...]struct {
		to *string
		v  string
	}{
		{&b.features.Input, b.own.Input}, {&b.features.Output, b.own.Output}, {&b.features.CachedInput, b.own.CachedInput},
		{&b.features.CacheWrite, b.own.CacheWrite}, {&b.features.Requests, b.own.Requests},
	} {
		if k.v != "" {
			*k.to = k.v
		}
	}
}

// TransactionID is the binding's first call's transaction id, which its
// hold is keyed on and its usage events are named after, {id}:{n}; a
// binding that makes more calls numbers the rest {id}.2, {id}.3 and so on.
// The SDK's retry of a call keeps the call's id. At most 120 printable
// ASCII characters. Default: one made up per call.
func TransactionID(id string) Option {
	return func(b *binding) {
		if !validTransactionID(id) {
			b.fail("TransactionID is 1 to %d printable ASCII characters", maxTransactionID)
			return
		}
		b.transactionID = id
	}
}

// validTransactionID reports whether id is 1 to 120 printable ASCII
// characters.
func validTransactionID(id string) bool {
	if len(id) == 0 || len(id) > maxTransactionID {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// Properties are added to every line's usage event properties. Their
// provider replaces the call's, for a gateway; model is always the call's,
// and call, the transport's marker of one line a call, is dropped.
func Properties(p map[string]any) Option {
	return func(b *binding) { b.properties = p }
}

// HoldTTL is how long a call's hold lives unsettled before it expires and
// charges its held amounts, 30 seconds to an hour; billing's default, 10
// minutes, otherwise. Set it above the longest call, stream included.
func HoldTTL(d time.Duration) Option {
	return func(b *binding) { b.ttl = d }
}

// DefaultMaxOutput is the output held for an OpenAI request that names no
// maximum; DefaultMaxOutputTokens otherwise.
func DefaultMaxOutput(tokens int64) Option {
	return func(b *binding) {
		if tokens <= 0 {
			b.fail("DefaultMaxOutput is %d; it is above zero", tokens)
			return
		}
		b.defaultMaxOutput = tokens
	}
}

// CountTokens says when the provider's count endpoint is called:
// CountNearLimit, the default, CountAlways or CountNever.
func CountTokens(m CountMode) Option {
	return func(b *binding) {
		switch m {
		case CountNearLimit, CountAlways, CountNever:
			b.count = m
		default:
			b.fail("unknown CountTokens mode %q", m)
		}
	}
}

// CountMargin is the estimate margin, at or above zero; DefaultCountMargin
// otherwise.
func CountMargin(m float64) Option {
	return func(b *binding) {
		if !(m >= 0) {
			b.fail("CountMargin is %v; it is at or above zero", m)
			return
		}
		b.margin = strconv.FormatFloat(m, 'f', -1, 64)
	}
}

// Estimate sets the input estimate: the UTF-8 bytes of the text divided by
// divisor, plus allowance tokens per image, audio or file part;
// DefaultEstimateDivisor and DefaultPartAllowance otherwise.
func Estimate(divisor float64, allowance int64) Option {
	return func(b *binding) {
		if !(divisor > 0) || allowance < 0 {
			b.fail("Estimate takes a divisor above zero and an allowance at or above zero")
			return
		}
		b.divisor, b.allowance = divisor, allowance
	}
}

// binding is what Bind put on a context.
type binding struct {
	ents             *billing.TokenEntitlements
	preset           string
	keyPrefix        string
	own              FeatureKeys
	features         FeatureKeys
	eventType        string
	properties       map[string]any
	ttl              time.Duration
	defaultMaxOutput int64
	count            CountMode
	margin           string
	divisor          float64
	allowance        int64
	transactionID    string
	err              error
	calls            calls
}

func (b *binding) fail(format string, args ...any) {
	if b.err == nil {
		b.err = fmt.Errorf("%w: "+format, append([]any{ErrInvalidBinding}, args...)...)
	}
}

type bindingKey struct{}

// Bind returns a context whose LLM calls through a [Transport] are metered
// for the principal ents was made from: held before the provider is
// called, settled after, and attributed as ents attributes them
// (pontive-spec 57 §7.3). The OpenAI and Anthropic Go SDKs hand the
// context of each call to the transport, so bind the request's context
// and pass it to the call. Without options it meters on PresetStarter's
// features.
func Bind(ctx context.Context, ents *billing.TokenEntitlements, opts ...Option) context.Context {
	b := &binding{
		ents:             ents,
		defaultMaxOutput: DefaultMaxOutputTokens,
		count:            CountNearLimit,
		margin:           strconv.FormatFloat(DefaultCountMargin, 'f', -1, 64),
		divisor:          DefaultEstimateDivisor,
		allowance:        DefaultPartAllowance,
	}
	for _, o := range opts {
		o(b)
	}
	b.resolve()
	switch {
	case ents == nil:
		b.fail("Bind needs the entitlements of a verified principal")
	case b.features.Input == "" && b.features.Output == "" && b.features.Requests == "":
		b.fail("the feature keys need an Input, an Output or Requests")
	case b.ttl != 0 && (b.ttl < 30*time.Second || b.ttl > time.Hour || b.ttl%time.Second != 0):
		b.fail("HoldTTL is 30s to 1h, in whole seconds")
	}
	return context.WithValue(ctx, bindingKey{}, b)
}

func bindingFrom(ctx context.Context) *binding {
	b, _ := ctx.Value(bindingKey{}).(*binding)
	return b
}

// TransportOption configures a [Transport].
type TransportOption func(*transport)

// Strict refuses, with an *UnmeteredError, a call on a metered path the
// transport cannot meter, rather than send it unmetered with a warning the
// first time: one whose context has no binding, whose body is not a JSON
// object, or that names no model.
func Strict() TransportOption {
	return func(t *transport) { t.strict = true }
}

// Logger receives the transport's warnings: a call sent unmetered, a
// replayed transaction not paid again, and a settle or release that could
// not be queued. slog.Default() otherwise.
func Logger(l *slog.Logger) TransportOption {
	return func(t *transport) { t.logger = l }
}

// Transport returns an http.RoundTripper that meters the LLM calls sent
// through base, http.DefaultTransport when nil: a POST to a path ending in
// /chat/completions, /responses, /messages or /embeddings, under any base
// URL, other than OpenAI's /threads/{id}/messages. Every other request is
// sent through unchanged. Give it to the provider SDK's HTTP client:
//
//	hc := &http.Client{Transport: ai.Transport(nil)}
//	client := openai.NewClient(option.WithHTTPClient(hc))
func Transport(base http.RoundTripper, opts ...TransportOption) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	t := &transport{base: base}
	for _, o := range opts {
		o(t)
	}
	if t.logger == nil {
		t.logger = slog.Default()
	}
	return t
}
