package flight

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedCallSurvivesTheCallerThatStartedIt(t *testing.T) {
	var g Group[string, int]
	var calls atomic.Int32
	release := make(chan struct{})
	fn := func(ctx context.Context) (int, error) {
		calls.Add(1)
		<-release
		return 42, ctx.Err()
	}

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := g.Do(ctx, "k", fn); first <- err }()
	time.Sleep(10 * time.Millisecond)

	var wg sync.WaitGroup
	results := make([]int, 10)
	for i := range results {
		wg.Add(1)
		go func() { defer wg.Done(); results[i], _ = g.Do(context.Background(), "k", fn) }()
	}
	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled caller: %v", err)
	}
	close(release)
	wg.Wait()
	for _, r := range results {
		if r != 42 {
			t.Fatalf("a waiter got %d", r)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("%d calls", calls.Load())
	}
}

func TestPanicIsAnError(t *testing.T) {
	var g Group[int, int]
	if _, err := g.Do(context.Background(), 1, func(context.Context) (int, error) { panic("boom") }); err == nil {
		t.Fatal("no error")
	}
}
