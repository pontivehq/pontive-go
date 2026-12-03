package management

import (
	"context"
	"iter"
)

// pages walks a list by page number, from start (1 when 0), until a page
// says it is the last or comes back empty.
func pages[Item, Body any](
	ctx context.Context, start int,
	fetch func(ctx context.Context, page int) (*Body, error),
	items func(*Body) ([]Item, bool),
) iter.Seq2[Item, error] {
	return func(yield func(Item, error) bool) {
		page := max(start, 1)
		for {
			b, err := fetch(ctx, page)
			if err != nil {
				var zero Item
				yield(zero, err)
				return
			}
			data, more := items(b)
			for _, it := range data {
				if !yield(it, nil) {
					return
				}
			}
			if !more || len(data) == 0 {
				return
			}
			page++
		}
	}
}

// cursors walks a list by cursor, from after, until the answer has no next
// cursor.
func cursors[Item, Body any](
	ctx context.Context, after string,
	fetch func(ctx context.Context, after string) (*Body, error),
	items func(*Body) ([]Item, string),
) iter.Seq2[Item, error] {
	return func(yield func(Item, error) bool) {
		for {
			b, err := fetch(ctx, after)
			if err != nil {
				var zero Item
				yield(zero, err)
				return
			}
			data, next := items(b)
			for _, it := range data {
				if !yield(it, nil) {
					return
				}
			}
			if next == "" || next == after || len(data) == 0 {
				return
			}
			after = next
		}
	}
}
