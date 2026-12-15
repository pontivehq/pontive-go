package management

import (
	"bytes"
	"encoding/json"
)

// Nullable is a request's optional field where null clears something, such
// as an update's field the API resets when it is null. Its three states are
// read apart: the zero value leaves the field out of the request, so the API
// keeps what it has; [Null] sends null, which clears it; [Value] sends a
// value. A pointer has one empty state and cannot send null, which is why
// every other optional field is a pointer set with [Ptr]: there null would
// mean the same as leaving the field out.
//
//	client.Agents.Update(ctx, id, &management.UpdateAgentRequest{
//		JWKSURI: management.Null[string](), // clears it
//	})
//	client.Billing.ActorLimits.Update(ctx, id, &management.UpdateActorLimitRequest{
//		WarnAt: management.Value([]int64{50, 80}),
//	})
//
// A Nullable decoded from JSON is null when the field was null, and its zero
// value when the field was absent.
type Nullable[T any] struct {
	value T
	state nullableState
}

type nullableState uint8

const (
	nullableUnset nullableState = iota
	nullableNull
	nullableSet
)

// Value is a Nullable that sends v.
func Value[T any](v T) Nullable[T] { return Nullable[T]{value: v, state: nullableSet} }

// Null is a Nullable that sends null.
func Null[T any]() Nullable[T] { return Nullable[T]{state: nullableNull} }

// Get is the value and true, or the zero value and false when it is null or
// left out.
func (n Nullable[T]) Get() (T, bool) { return n.value, n.state == nullableSet }

// Or is the value, or fallback when it is null or left out.
func (n Nullable[T]) Or(fallback T) T {
	if n.state == nullableSet {
		return n.value
	}
	return fallback
}

// IsNull reports whether it is null.
func (n Nullable[T]) IsNull() bool { return n.state == nullableNull }

// IsZero reports whether it is left out: encoding/json's omitzero leaves out
// the field.
func (n Nullable[T]) IsZero() bool { return n.state == nullableUnset }

// MarshalJSON writes the value, or null.
func (n Nullable[T]) MarshalJSON() ([]byte, error) {
	if n.state != nullableSet {
		return []byte("null"), nil
	}
	return json.Marshal(n.value)
}

// UnmarshalJSON reads null as [Null] and anything else as [Value].
func (n *Nullable[T]) UnmarshalJSON(b []byte) error {
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		*n = Null[T]()
		return nil
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*n = Value(v)
	return nil
}
