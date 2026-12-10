package resourceserver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	pontive "github.com/pontivehq/pontive-go"
	"github.com/pontivehq/pontive-go/approval"
)

// On MCP 2026-07-28 a server sends the client no request during a call: a
// tool that needs the client's input answers input required, and the client
// calls again with its answers and the result's requestState, a new request
// each round (SEP-2322). Each round of a gated call would then be gated
// again: a one-call approval, spent on the first round, would be asked for
// anew on the next. So a call the gate let through carries a continuation in
// its requestState, which the MCP spec has the client echo exactly: an
// HMAC-SHA256 over this API, the principal, the tool, the digest of the
// call's arguments, an expiry and a nonce, then the tool's own state. A round
// echoing a valid one skips the approval gate, once.

const (
	// continuationPrefix begins a continuation:
	// pontive_call.{expiry}.{nonce}.{mac}.{the tool's state}
	continuationPrefix = "pontive_call."
	// ContinuationTTL is how long a round's continuation is good for: the
	// client has that long to answer the tool and call again.
	ContinuationTTL = 5 * time.Minute

	continuationLabel = "pontive-go resourceserver: MCP tool call continuation v1"
	nonceBytes        = 16
)

// ContinuationStore records the continuations of gated MCP tool calls that
// have been used (ResourceServer.ContinueToolCall), so each lets one round
// through. Use reports whether id is new and records it as used until
// expires; an error is taken as used, and the round is checked again.
type ContinuationStore interface {
	Use(ctx context.Context, id string, expires time.Time) (bool, error)
}

// continuations is how continuations are sealed and spent.
type continuations struct {
	key []byte
	// shared is false for a key of this process alone.
	shared bool
	store  ContinuationStore
}

func newContinuations(credential pontive.Credential, store ContinuationStore, now func() time.Time) continuations {
	c := continuations{store: store}
	if c.store == nil {
		c.store = &memoryContinuations{now: now}
	}
	var secret string
	switch cred := credential.(type) {
	case pontive.SecretKey:
		secret = string(cred)
	case pontive.ClientCredentials:
		if cred.ClientSecret != "" {
			secret = cred.ClientID + "\x00" + cred.ClientSecret
		}
	}
	if secret == "" {
		// A TokenFunc, or no credential: nothing every replica shares.
		c.key = make([]byte, sha256.Size)
		_, _ = rand.Read(c.key)
		return c
	}
	m := hmac.New(sha256.New, []byte(secret))
	_, _ = io.WriteString(m, continuationLabel)
	c.key, c.shared = m.Sum(nil), true
	return c
}

// memoryContinuations is the default ContinuationStore: this process's
// memory, swept of expired ids at most once a minute.
type memoryContinuations struct {
	now func() time.Time

	mu    sync.Mutex
	used  map[string]time.Time
	sweep time.Time
}

func (m *memoryContinuations) Use(_ context.Context, id string, expires time.Time) (bool, error) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.After(m.sweep) {
		for k, until := range m.used {
			if !now.Before(until) {
				delete(m.used, k)
			}
		}
		m.sweep = now.Add(time.Minute)
	}
	if _, seen := m.used[id]; seen {
		return false, nil
	}
	if m.used == nil {
		m.used = map[string]time.Time{}
	}
	m.used[id] = expires
	return true, nil
}

// continuation is a parsed continuation, not yet verified.
type continuation struct {
	expiry int64
	nonce  string
	mac    []byte
	state  string
}

func parseContinuation(s string) (continuation, bool) {
	rest, ok := strings.CutPrefix(s, continuationPrefix)
	if !ok {
		return continuation{}, false
	}
	parts := strings.SplitN(rest, ".", 4)
	if len(parts) != 4 {
		return continuation{}, false
	}
	expiry, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return continuation{}, false
	}
	if nonce, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil || len(nonce) != nonceBytes {
		return continuation{}, false
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(mac) != sha256.Size {
		return continuation{}, false
	}
	return continuation{expiry: expiry, nonce: parts[1], mac: mac, state: parts[3]}, true
}

// ToolCallState is the tool's own state in the requestState an MCP retry
// echoes: what ContinueToolCall sealed, or requestState itself when it is no
// continuation. Hand it to the tool. It is the client's input, verified or
// not: a tool whose state decides anything protects it itself, as the MCP
// spec requires of every requestState.
func ToolCallState(requestState string) string {
	if c, ok := parseContinuation(requestState); ok {
		return c.state
	}
	return requestState
}

// ContinueToolCall is the requestState for an input-required result a tool
// returns (MCP 2026-07-28) on a call AuthorizeTool let through; state is the
// tool's own, or "". When the call is gated (a scope it reaches the tool
// through is in approval_scopes), it seals state in a continuation bound to
// this API, the principal, the tool and the digest of its arguments (as sent,
// {} for none), good for ContinuationTTL and for one round. The client
// echoes it when it calls again; in ToolCallOptions.RequestState it lets that
// round through without another approval check (its scopes are still tested),
// so one approval covers every round of the call. For any other call it
// returns state as it is. mcpsdk.ToolScopes calls it for you.
//
// Call it only for a call that was let through: a continuation skips the
// approval gate.
func (rs *ResourceServer) ContinueToolCall(ctx context.Context, p *Principal, name string, arguments json.RawMessage, state string) (string, error) {
	held, err := rs.toolScopes(ctx, p, name)
	if err != nil {
		return "", err
	}
	if gatedScope(p, held) == "" {
		return state, nil
	}
	digest, err := approval.DigestJSON(arguments)
	if err != nil {
		return "", fmt.Errorf("resourceserver: the arguments of the call to %s: %w", name, err)
	}
	if !rs.approvals.continuations.shared {
		rs.warnOnce("continuations", "a gated MCP tool call's continuation is sealed with a key of this process alone, the approvals credential holding no secret to derive a shared one from: a later round another replica takes is checked again")
	}
	var nonce [nonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	n := base64.RawURLEncoding.EncodeToString(nonce[:])
	expiry := rs.now().Add(ContinuationTTL).Unix()
	mac := rs.continuationMAC(p, name, digest, expiry, n, state)
	return continuationPrefix + strconv.FormatInt(expiry, 10) + "." + n + "." + base64.RawURLEncoding.EncodeToString(mac) + "." + state, nil
}

// continues reports whether requestState is a continuation ContinueToolCall
// sealed for this principal, tool and arguments, unexpired and unused, and
// uses it.
func (rs *ResourceServer) continues(ctx context.Context, p *Principal, name string, arguments json.RawMessage, requestState string) bool {
	c, ok := parseContinuation(requestState)
	if !ok || arguments == nil {
		return false
	}
	expires := time.Unix(c.expiry, 0)
	if !rs.now().Before(expires) {
		return false
	}
	digest, err := approval.DigestJSON(arguments)
	if err != nil {
		return false
	}
	if !hmac.Equal(c.mac, rs.continuationMAC(p, name, digest, c.expiry, c.nonce, c.state)) {
		return false
	}
	fresh, err := rs.approvals.continuations.store.Use(ctx, c.nonce, expires)
	if err != nil {
		rs.logger.Warn(warnPrefix+"the continuation store failed; the call's round is checked again", "tool", name, "error", err)
		return false
	}
	return fresh
}

// continuationMAC is the HMAC of a continuation: every field length-prefixed,
// so no two calls write the same bytes.
func (rs *ResourceServer) continuationMAC(p *Principal, name, digest string, expiry int64, nonce, state string) []byte {
	iss, _ := p.ClaimString("iss")
	var actor, actorInstance string
	if p.Actor != nil {
		actor, actorInstance = p.Actor.Sub, p.Actor.AgentInstance
	}
	m := hmac.New(sha256.New, rs.approvals.continuations.key)
	for _, field := range []string{
		continuationLabel, rs.resource,
		iss, p.Sub, p.ClientID, p.OrgID, p.AgentInstance, actor, actorInstance,
		name, digest, strconv.FormatInt(expiry, 10), nonce, state,
	} {
		writeField(m, field)
	}
	return m.Sum(nil)
}

func writeField(h hash.Hash, s string) {
	var n [binary.MaxVarintLen64]byte
	_, _ = h.Write(n[:binary.PutUvarint(n[:], uint64(len(s)))])
	_, _ = io.WriteString(h, s)
}
