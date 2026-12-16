package holds

import (
	"sync"

	"github.com/pontivehq/pontive-go/management"
)

// The values of a feature's on_unavailable (pontive-spec 39, Latency,
// freshness and failure).
const (
	Allow = "allow"
	Deny  = "deny"
)

// maxRemembered bounds the memory.
const maxRemembered = 10_000

// Memory is what this process last saw of each payer's features while
// billing answered (the build plan's U2): each feature's on_unavailable,
// per payer as the request named it, the Customer passed or the token's
// organization. A feature never seen is refused while billing does not
// answer.
type Memory struct {
	mu            sync.Mutex
	onUnavailable map[string]string // payer key, NUL, feature → allow or deny
}

// NewMemory returns an empty memory.
func NewMemory() *Memory {
	return &Memory{onUnavailable: map[string]string{}}
}

// Learn keeps what an answer said of the payer's features: each one's
// on_unavailable, nil when billing named none, which forgets it.
func (m *Memory) Learn(payer Payer, seen map[string]*string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for f, v := range seen {
		key := payer.Key() + "\x00" + f
		if v == nil || (*v != Allow && *v != Deny) {
			delete(m.onUnavailable, key)
			continue
		}
		m.remember(key, *v)
	}
}

// LearnHold keeps what a hold's answer said of its lines' features.
func (m *Memory) LearnHold(payer Payer, res *management.CreateHoldResponse, features []string) {
	seen := make(map[string]*string, len(features))
	for _, f := range features {
		if v, ok := res.OnUnavailable[f]; ok {
			seen[f] = &v
		} else {
			seen[f] = nil
		}
	}
	m.Learn(payer, seen)
}

// Remember sets the feature's on_unavailable for the payer, as an answer
// would.
func (m *Memory) Remember(payer Payer, feature, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remember(payer.Key()+"\x00"+feature, value)
}

// Of is the feature's on_unavailable as last seen for the payer: allow,
// deny, or "" when never seen.
func (m *Memory) Of(payer Payer, feature string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.onUnavailable[payer.Key()+"\x00"+feature]
}

// Refusing is the first of features whose on_unavailable, as last seen for
// the payer, is not allow, with that value; ok is true when every one is
// allow, so a call may go ahead while billing does not answer.
func (m *Memory) Refusing(payer Payer, features []string) (feature, value string, ok bool) {
	for _, f := range features {
		if v := m.Of(payer, f); v != Allow {
			return f, v, false
		}
	}
	return "", "", true
}

// remember sets key, making room by forgetting any one entry when full.
func (m *Memory) remember(key, value string) {
	if _, ok := m.onUnavailable[key]; !ok && len(m.onUnavailable) >= maxRemembered {
		for k := range m.onUnavailable {
			delete(m.onUnavailable, k)
			break
		}
	}
	m.onUnavailable[key] = value
}
