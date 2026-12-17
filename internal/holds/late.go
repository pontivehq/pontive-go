package holds

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"

	"github.com/pontivehq/pontive-go/management"
)

// Late writes the usage of a call let through while billing did not answer,
// once it does (pontive-spec 56 §5.8, the build plan's U2): the decisions
// package's consume-mode and hold-mode calls, and the billing package's
// holds, which the metered LLM client makes. Consume, and a SettleWrite's
// Attempt, are one attempt, run in the background by a Queue and retried
// there.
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
//     Once every line is recorded the hold is released by its transaction
//     id, so a hold that landed does not expire at its held amounts.
type Late struct {
	API           *management.Client
	Payer         Payer
	Attribution   Attribution
	TransactionID string
	// CallDigest is the call's call_digest, sent on each record-only
	// consume: billing compares it with the digest a write that landed
	// kept, as it compares a replay's, though the record-only consume is
	// exempt from the replay window and count (pontive-spec 39, Replay
	// bounds). "" sends none, as the metered client's holds send none.
	CallDigest string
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

// ErrHoldLinesInvalid is a settle line the hold has no line left for: a
// feature it does not hold, or more lines of one than it holds. Billing's
// settle refuses such lines, hold_lines_invalid, and so does the late
// write, which then records nothing.
var ErrHoldLinesInvalid = errors.New("hold_lines_invalid")

// SettleWrite is a hold-mode call's late write, planned by Late.Settle and
// sent by its Attempt, which a Queue retries.
type SettleWrite struct {
	late     Late
	records  []record
	sent     []bool
	refused  []error
	released bool
}

type record struct {
	id   string
	line Line
}

// Settle plans the record of a hold-mode call's actual usage, as a settle
// of the hold the call would have made records it: each settle line is
// given the first held line of its feature not yet taken, in order, n its
// place from 1, and is recorded with that held line's event type and
// properties, its own merged over them, under {TransactionID}:{n}. A line
// of zero records nothing, as a settle's does. A settle line no held line
// is left for is ErrHoldLinesInvalid, and nothing is planned.
func (l Late) Settle(held, settled []Line) (*SettleWrite, error) {
	taken := make([]bool, len(held))
	w := &SettleWrite{late: l}
	for _, s := range settled {
		n := -1
		for i, h := range held {
			if !taken[i] && h.Feature == s.Feature {
				n = i
				break
			}
		}
		if n < 0 {
			return nil, fmt.Errorf("%w: the hold has no line of %s left to settle", ErrHoldLinesInvalid, s.Feature)
		}
		taken[n] = true
		if zero(s.Quantity) {
			continue
		}
		w.records = append(w.records, record{
			id: l.TransactionID + ":" + strconv.Itoa(n+1),
			line: Line{
				Feature: s.Feature, Quantity: s.Quantity, EventType: held[n].EventType,
				Properties: merged(held[n].Properties, s.Properties),
			},
		})
	}
	w.sent = make([]bool, len(w.records))
	return w, nil
}

// Attempt sends the planned records in order, one request each, then
// releases the call's hold by its transaction id. A line recorded is not
// sent again when Attempt is retried; a line billing refuses is not sent
// again either, and the rest are still recorded. A failure a repeat could
// fix ends the attempt at once, for the queue to retry.
//
// The release closes a hold that landed while its answer was lost, once
// every line above zero is recorded: it frees its held amounts at once, and
// its expiry would record the held lines the call did not, at their held
// amounts, the first with the call marker. hold_not_found, no hold landed,
// and hold_closed, one already settled or expired, leave nothing to
// release. When a line was refused the hold is left to expire, the
// backstop, and Attempt returns the refusals joined.
func (w *SettleWrite) Attempt(ctx context.Context) error {
	for i, r := range w.records {
		if w.sent[i] {
			continue
		}
		if err := w.late.record(ctx, r.id, r.line); err != nil {
			if Retryable(err) {
				return err
			}
			w.refused = append(w.refused, err)
		}
		w.sent[i] = true
	}
	if len(w.refused) > 0 {
		return errors.Join(w.refused...)
	}
	if !w.released {
		if err := ReleaseByTransaction(ctx, w.late.API, w.late.Payer.Release(w.late.TransactionID)); err != nil && !closed(err) {
			return err
		}
		w.released = true
	}
	return nil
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
	if l.CallDigest != "" {
		body.CallDigest = management.Ptr(l.CallDigest)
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

// closed is a release by transaction id of a hold already settled or
// expired.
func closed(err error) bool {
	var apiErr *management.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.Code == codeHoldClosed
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
