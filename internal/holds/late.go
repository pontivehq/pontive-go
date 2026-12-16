package holds

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/pontivehq/pontive-go/management"
)

// Late writes the usage of a call let through while billing did not answer,
// once it does (pontive-spec 56 §5.8, the build plan's U2): the decisions
// package's consume-mode and hold-mode calls, and the billing package's
// holds, which the metered LLM client makes. Each method is one attempt,
// run in the background by a Queue and retried there.
//
// This file is the one place the late write is made. It is billing's
// record-only consume (pontive-spec 39, Check, list, consume, Record-only):
// it records the usage without deciding, so the allowance, balance, budget
// and actor limits never refuse a call that already ran, and it is
// idempotent on its transaction id. Each record takes the id a write that
// landed would have stored its event under, so it never counts twice:
//   - consume mode, one under the call's transaction id, which a consume
//     that landed recorded its event under;
//   - hold mode, one per settle line above zero under {TransactionID}:{n},
//     n the place from 1 of the held line billing's settle gives that line,
//     which a settle or an expiry of a hold that landed recorded, or
//     records later, its line's event under. A settle or an expiry finding
//     the line's event stored stores nothing again and answers that event.
type Late struct {
	API           *management.Client
	Payer         Payer
	Attribution   Attribution
	TransactionID string
}

// Line is one line of a call's usage: a held line, a settle line, or a
// consume-mode call's feature.
type Line struct {
	Feature string
	// Quantity is a decimal; "" sends none, which a consume takes as 1.
	Quantity   string
	EventType  string
	Properties map[string]any
}

// ErrNotRecorded is billing answering a record-only consume with allowed
// false: the usage was not recorded. Billing 1.68.0 and later never does.
var ErrNotRecorded = errors.New("billing did not record the usage")

// Consume records a consume-mode call's usage: one record-only consume
// under the transaction id.
func (l Late) Consume(ctx context.Context, line Line) error {
	return l.record(ctx, l.TransactionID, line)
}

// Settle records a hold-mode call's actual usage, as a settle of the hold
// the call would have made records it: each settle line is given the first
// held line of its feature not yet taken, in order, n its place from 1, and
// is recorded with that held line's event type and properties, its own
// merged over them, under {TransactionID}:{n}. A line of zero records
// nothing, as a settle's does. A settle line no held line is left for
// records nothing, and is an error before anything is sent.
//
// Every line is sent: a line billing refuses, as a validation error does,
// is reported once the rest are sent. A failure a repeat could fix ends the
// attempt at once, and the retry records again the lines sent before it,
// which billing answers as replayed.
func (l Late) Settle(ctx context.Context, held, settled []Line) error {
	type record struct {
		id   string
		line Line
	}
	taken := make([]bool, len(held))
	records := make([]record, 0, len(settled))
	for _, s := range settled {
		n := -1
		for i, h := range held {
			if !taken[i] && h.Feature == s.Feature {
				n = i
				break
			}
		}
		if n < 0 {
			return fmt.Errorf("the hold has no line of %s left to settle", s.Feature)
		}
		taken[n] = true
		if zero(s.Quantity) {
			continue
		}
		records = append(records, record{
			id: l.TransactionID + ":" + strconv.Itoa(n+1),
			line: Line{
				Feature: s.Feature, Quantity: s.Quantity, EventType: held[n].EventType,
				Properties: merged(held[n].Properties, s.Properties),
			},
		})
	}
	var refused []error
	for _, r := range records {
		if err := l.record(ctx, r.id, r.line); err != nil {
			if Retryable(err) {
				return err
			}
			refused = append(refused, err)
		}
	}
	return errors.Join(refused...)
}

// record sends one record-only consume.
func (l Late) record(ctx context.Context, transactionID string, line Line) error {
	body := l.Payer.Consume(transactionID)
	body.Feature, body.RecordOnly = management.Ptr(line.Feature), management.Ptr(true)
	if line.Quantity != "" {
		body.Quantity = management.Ptr(line.Quantity)
	}
	if line.EventType != "" {
		body.EventType = management.Ptr(line.EventType)
	}
	if len(line.Properties) > 0 {
		body.Properties = line.Properties
	}
	l.Attribution.OnConsume(body)
	res, err := l.API.Billing.Entitlements.Consume(ctx, body, management.WithMaxRetries(0))
	if err != nil {
		return err
	}
	if !res.Allowed {
		reason := ""
		if res.Reason != nil {
			reason = *res.Reason
		}
		return fmt.Errorf("%w of %s under %s: %s", ErrNotRecorded, line.Feature, transactionID, reason)
	}
	return nil
}

// merged is over's properties set over base's; nil when both are empty.
func merged(base, over map[string]any) map[string]any {
	if len(base) == 0 && len(over) == 0 {
		return nil
	}
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}

// zero reports whether a decimal quantity is zero.
func zero(q string) bool {
	r, ok := new(big.Rat).SetString(q)
	return ok && r.Sign() == 0
}
