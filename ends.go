package main

import (
	"context"
	"time"
)

// endCheck is how often a wait for an end looks at the clock: Go's timers stand still while the Mac sleeps, so
// something still open ends this soon after the Mac wakes.
const endCheck = 10 * time.Second

// timeLeft is how long until end, 0 or less once it has passed. It passes on whichever comes first: the wall clock,
// which the owner was shown, or the time the Mac was awake (Go's monotonic clock, which stops during sleep), so a
// clock set back doesn't extend an approval. Compare every end of an approval with it, not with Before or After.
func timeLeft(now, end time.Time) time.Duration {
	return min(end.Sub(now), end.Round(0).Sub(now.Round(0)))
}

// atEnd calls f once end has passed, unless stop is called first. f may still run while stop is called.
func (b *Broker) atEnd(end time.Time, f func()) (stop func()) {
	now := b.now
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer cancel()
		for left := timeLeft(now(), end); left > 0; left = timeLeft(now(), end) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(left, endCheck)):
			}
		}
		if ctx.Err() == nil { // a stop at the moment of the last look
			f()
		}
	}()
	return cancel
}
