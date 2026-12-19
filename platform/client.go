package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/internal/mgmt"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

// The platform API's host, unless overridden (pontive-spec 48).
const DefaultURL = "https://api.pontive.com"

// The environment variables New reads.
const (
	// EnvWorkspaceKey holds a workspace secret key, pontive_wsk_….
	EnvWorkspaceKey = "PONTIVE_WORKSPACE_KEY"
	// EnvAccessToken holds a personal access token, pontive_pat_….
	EnvAccessToken = "PONTIVE_ACCESS_TOKEN"
	// EnvPlatformURL overrides the platform API's base.
	EnvPlatformURL = "PONTIVE_PLATFORM_URL"
)

// Config configures a [Client]. Every field is optional: a blank one falls
// back to its environment variable, so New(Config{}) works with
// PONTIVE_WORKSPACE_KEY or PONTIVE_ACCESS_TOKEN set.
type Config struct {
	// Credential authenticates every call: a [pontive.SecretKey] holding a
	// workspace secret key (pontive_wsk_…) or a personal access token
	// (pontive_pat_…), or a [pontive.TokenFunc] the caller manages. Default:
	// PONTIVE_WORKSPACE_KEY, then PONTIVE_ACCESS_TOKEN.
	Credential pontive.Credential
	// URL overrides the platform API's base, https://api.pontive.com.
	// Default: PONTIVE_PLATFORM_URL.
	URL string
	// MaxRetries is how many times a failed call is retried: a 429, a 5xx or a
	// network error, for a call that is safe to repeat. 0 means 2; a negative
	// value turns retries off.
	MaxRetries int
	// HTTPClient sends the requests. Default: a client with a 60-second timeout.
	HTTPClient *http.Client
	// Logger receives warnings. Default: slog.Default().
	Logger *slog.Logger
}

const (
	defaultMaxRetries = 2
	maxRetryWait      = 60 * time.Second
	maxResponseBytes  = 64 << 20
)

// New returns a platform API client: the workspace, its projects, instances,
// members, domains and webhooks, and the instances' secret keys. A workspace
// secret key or personal access token reaches one workspace with its role
// there.
func New(cfg Config) (*Client, error) {
	env := func(name string) string { return strings.TrimSpace(os.Getenv(name)) }
	if cfg.Credential == nil {
		if key := env(EnvWorkspaceKey); key != "" {
			cfg.Credential = pontive.SecretKey(key)
		} else if token := env(EnvAccessToken); token != "" {
			cfg.Credential = pontive.SecretKey(token)
		}
	}
	if cfg.Credential == nil {
		return nil, fmt.Errorf("%w: no credential: set Credential, %s or %s", ErrInvalidConfig, EnvWorkspaceKey, EnvAccessToken)
	}
	if _, ok := cfg.Credential.(pontive.ClientCredentials); ok {
		return nil, fmt.Errorf("%w: the platform API takes a workspace secret key or a personal access token, not client credentials", ErrInvalidConfig)
	}
	if cfg.URL == "" {
		cfg.URL = env(EnvPlatformURL)
	}
	if cfg.URL == "" {
		cfg.URL = DefaultURL
	}
	base := mgmt.Base(cfg.URL)
	if _, ok := urlx.ParseAbsolute(base); !ok {
		return nil, fmt.Errorf("%w: URL %q is not an absolute http(s) URL", ErrInvalidConfig, cfg.URL)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	retries := cfg.MaxRetries
	switch {
	case retries == 0:
		retries = defaultMaxRetries
	case retries < 0:
		retries = 0
	}
	c := &core{
		hosts:      map[host]string{hostAPI: base},
		tokens:     mgmt.NewTokenSource(cfg.Credential, base, "", client, logger),
		client:     client,
		maxRetries: retries,
		sleep:      sleepCtx,
	}
	cl := &Client{core: c}
	cl.init()
	return cl, nil
}

type host int

const hostAPI host = 0

func (h host) missing() error {
	return fmt.Errorf("%w: no platform URL", ErrInvalidConfig)
}

// request is one call, as a generated method describes it.
type request struct {
	host       host
	method     string
	path       string
	query      url.Values
	header     http.Header
	body       any
	idempotent bool // the operation takes X-Idempotency-Key
	binary     bool // the result is a file, not JSON
}

type core struct {
	hosts      map[host]string
	tokens     *mgmt.TokenSource
	client     *http.Client
	instanceID string
	maxRetries int
	sleep      func(context.Context, time.Duration) error
}

// do sends a request, retrying what is safe to retry, and decodes a 2xx
// answer into out: a pointer to the result type, *[]byte for a file, or nil.
func (c *core) do(ctx context.Context, r *request, out any, opts []RequestOption) error {
	o := requestOptions{maxRetries: -1}
	for _, opt := range opts {
		opt(&o)
	}
	retries := c.maxRetries
	if o.maxRetries >= 0 {
		retries = o.maxRetries
	}
	if o.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}

	var body []byte
	if r.body != nil {
		var err error
		if body, err = json.Marshal(r.body); err != nil {
			return fmt.Errorf("pontive: encoding the request body: %w", err)
		}
	}
	idemKey := o.idempotencyKey
	if idemKey == "" && r.idempotent {
		idemKey = newIdempotencyKey()
	}
	// A call is safe to repeat when its method is, or when it carries an
	// idempotency key, which makes the API answer a repeat from its record.
	repeatable := r.method != http.MethodPost || idemKey != ""

	if c.hosts[r.host] == "" {
		return r.host.missing()
	}
	u := c.hosts[r.host] + r.path
	if len(r.query) > 0 {
		u += "?" + r.query.Encode()
	}

	reauthed := false
	for attempt := 0; ; attempt++ {
		token, err := c.tokens.Token(ctx)
		if err != nil {
			return fmt.Errorf("pontive: getting a token: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, r.method, u, bytes.NewReader(body))
		if err != nil {
			return err
		}
		if body == nil {
			req.Body = http.NoBody
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, vs := range r.header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		for k, v := range o.header {
			req.Header.Set(k, v)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", pontive.UserAgent)
		if r.binary {
			req.Header.Set("Accept", "*/*")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("X-Idempotency-Key", idemKey)
		}
		if c.instanceID != "" {
			req.Header.Set("X-Pontive-Instance-ID", c.instanceID)
		}

		res, err := c.client.Do(req)
		if err != nil {
			if ctx.Err() != nil || !repeatable || attempt >= retries {
				return &ConnectionError{Err: err}
			}
			if err := c.sleep(ctx, backoff(attempt, nil)); err != nil {
				return err
			}
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
		_ = res.Body.Close()
		for _, f := range o.onResponse {
			res.Body = io.NopCloser(bytes.NewReader(raw))
			f(res)
		}
		if readErr != nil {
			return &ConnectionError{Err: readErr}
		}
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			return decode(res, raw, out)
		}
		if res.StatusCode == http.StatusUnauthorized && !reauthed && c.tokens.Invalidate() {
			// A cached client-credentials token the API no longer accepts: exchange again, once.
			reauthed = true
			attempt--
			continue
		}
		apiErr := newAPIError(res, raw)
		if attempt < retries && retryable(res.StatusCode, repeatable) {
			if err := c.sleep(ctx, backoff(attempt, res.Header)); err != nil {
				return err
			}
			continue
		}
		return apiErr
	}
}

func decode(res *http.Response, raw []byte, out any) error {
	switch v := out.(type) {
	case nil:
		return nil
	case *[]byte:
		*v = raw
		return nil
	}
	if len(bytes.TrimSpace(raw)) == 0 || res.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("pontive: decoding the %d response: %w", res.StatusCode, err)
	}
	return nil
}

// retryable: a 429 was not executed, so it is always retried; a 408 or 5xx
// is retried only when the call is safe to repeat.
func retryable(status int, repeatable bool) bool {
	switch status {
	case http.StatusTooManyRequests:
		return true
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return repeatable
	}
	return false
}

// backoff honours Retry-After (seconds or an HTTP date, at most a minute),
// else waits 0.5s doubling per attempt, at most 8s, with jitter.
func backoff(attempt int, h http.Header) time.Duration {
	if h != nil {
		if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
			if secs, err := strconv.ParseFloat(ra, 64); err == nil && secs >= 0 {
				return min(time.Duration(secs*float64(time.Second)), maxRetryWait)
			}
			if t, err := http.ParseTime(ra); err == nil {
				return min(max(time.Until(t), 0), maxRetryWait)
			}
		}
	}
	d := 0.5 * math.Pow(2, float64(attempt))
	d = math.Min(d, 8)
	jitter := 0.75 + mrand.Float64()*0.5 //nolint:gosec // jitter, not a secret
	return time.Duration(d * jitter * float64(time.Second))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// valueOr reads an optional field, for generated iterators over a list whose
// pagination fields are optional.
//
//nolint:unused // used by generated code only when such a list exists
func valueOr[T any](p *T, zero T) T {
	if p == nil {
		return zero
	}
	return *p
}

// Ptr returns a pointer to v, for the optional fields of request bodies:
// management.Ptr("Acme").
func Ptr[T any](v T) *T { return &v }

// ErrInvalidConfig is wrapped by every configuration error New returns.
var ErrInvalidConfig = errors.New("pontive: invalid management client config")
