package holds

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/pontivehq/pontive-go/management"
)

// Late writes the usage of a call let through while billing did not answer,
// once it does (pontive-spec 56 §5.8, the build plan's U2): the decisions
// package's consume-mode and hold-mode calls, and the billing package's
// holds, which the metered LLM client makes. Each method is one attempt,
// run in the background by a Queue and retried there.
//
// This file is the one place the late write is made.
//
// RECORD-ONLY SWITCH. The interim path below writes the usage by a consume,
// or by a hold and then its settle, under the call's transaction id. Billing
// can still refuse that write once it answers, which is reported as a
// *Refused and leaves the usage unrecorded. Once billing-svc and
// management-api release billing's record-only consume, which records
// without deciding and replays a write that landed, Consume and Settle each
// become one record-only consume per line: under {TransactionID}:{n}, n the
// line's place from 1, as a settle writes, and for Consume under the id a
// landed consume's event has, the transaction id itself, confirmed against
// billing at the switch (the build plan's WP19 and WP21). Nothing outside
// this file changes.
type Late struct {
	API           *management.Client
	Payer         Payer
	Attribution   Attribution
	TransactionID string
}

// Refused is billing refusing a late write once it answered: the usage is
// not recorded.
type Refused struct {
	Reason  string
	Feature string
	Limit   json.RawMessage
}

func (r *Refused) Error() string {
	return fmt.Sprintf("billing refused the usage of %s once it answered: %s", r.Feature, r.Reason)
}

// Consume writes a consume-mode call's usage: the consume it would have
// made, which replays one that did land.
func (l Late) Consume(ctx context.Context, line management.HoldLineInput) error {
	body := l.Payer.Consume(l.TransactionID)
	body.Feature, body.Quantity, body.EventType, body.Properties = line.Feature, line.Quantity, line.EventType, line.Properties
	l.Attribution.OnConsume(body)
	res, err := l.API.Billing.Entitlements.Consume(ctx, body, management.WithMaxRetries(0))
	if err != nil {
		return err
	}
	if !res.Allowed {
		return &Refused{Reason: deref(res.Reason), Feature: deref(line.Feature), Limit: res.Limit}
	}
	return nil
}

// Settle writes a hold-mode call's actual usage: the held lines held under
// the transaction id, which replays a hold that did land, then settled
// with settle. ttl is the hold's, in seconds; nil for billing's default.
func (l Late) Settle(ctx context.Context, held []management.HoldLineInput, ttl *int64, settle *management.SettleHoldRequest) error {
	hold := l.Payer.Hold(l.TransactionID)
	hold.Lines, hold.TTL = held, ttl
	l.Attribution.OnHold(hold)
	res, err := l.API.Billing.Entitlements.Holds.Create(ctx, hold, management.WithMaxRetries(0))
	if err != nil {
		return err
	}
	if !res.Allowed || res.Hold == nil {
		r := &Refused{Reason: deref(res.Reason), Feature: deref(res.Feature), Limit: res.Limit}
		if r.Feature == "" && len(held) > 0 {
			r.Feature = deref(held[0].Feature)
		}
		return r
	}
	if res.Replayed && res.Hold.Status == "settled" {
		return nil // an earlier attempt settled it
	}
	return Settle(ctx, l.API, res.Hold.HoldID, settle)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
