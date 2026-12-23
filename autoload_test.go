package main

import (
	"bytes"
	"log"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	signingRef = "op://Agents/opgate signing key/private key"
	lateRef    = "op://Agents/opgate late key/private key"
)

// startAutoload runs check while the start's autoload loop runs, on a fake clock. signingRef and lateRef are listed,
// lateRef can't be read until check has returned; reads counts the reads from 1Password. The loop must have ended an hour
// after check.
func startAutoload(t *testing.T, check func(e *env, reads *atomic.Int64)) {
	t.Helper()
	e := newEnv(t) // outside the bubble: its server would keep the fake clock from moving
	e.b.stBox = &memBlobs{}
	e.store.set(signingRef, testKeyPEM(t))
	e.store.set(autoloadRef, signingRef+"\n"+lateRef)
	late := testKeyPEM(t)
	var reads atomic.Int64
	e.store.resolve = func() { reads.Add(1) }
	synctest.Test(t, func(t *testing.T) {
		done := false
		go func() { e.b.autoloadLoop(); done = true }()
		synctest.Wait()
		if !e.b.keys.HasRef(signingRef) || e.b.keys.HasRef(lateRef) || done {
			t.Errorf("after the first round: %v, done %v", e.b.keys.Keys(), done)
		}
		check(e, &reads)
		e.store.set(lateRef, late)
		time.Sleep(time.Hour)
		synctest.Wait()
		if k, ok := e.b.keys.LoadedRef(lateRef); !ok || !k.Until.IsZero() {
			t.Errorf("the late key isn't loaded for good: %v", e.b.keys.Keys())
		}
		if !done {
			t.Error("the loop goes on although every key is loaded or revoked")
			e.store.set(autoloadRef, signingRef) // lets it end
			time.Sleep(time.Hour)
		}
	})
}

func TestAutoloadRetriesAKeyThatCouldNotBeRead(t *testing.T) {
	startAutoload(t, func(*env, *atomic.Int64) {})
}

func TestAutoloadRetryKeepsARevokedKeyOff(t *testing.T) {
	var e *env
	startAutoload(t, func(started *env, _ *atomic.Int64) {
		e = started
		k, _ := e.b.keys.LoadedRef(signingRef)
		act := e.b.recordUse("daily", Activity{Kind: "daily", Title: "Signing key", Ref: signingRef, KeyFP: k.FP}, Use{Time: time.Now()})
		if _, _, err := e.b.Revoke(act.Tag, false); err != nil {
			t.Error(err)
		}
	})
	if e.b.keys.HasRef(signingRef) {
		t.Error("the retry loaded the revoked key again")
	}
}

// An approval for the missing key ends; the retry must still load the key for good.
func TestAutoloadRetryOutlastsAnApproval(t *testing.T) {
	startAutoload(t, func(e *env, _ *atomic.Int64) {
		if err := e.b.keys.AddKey(testKeyPEM(t), lateRef, 15*time.Minute, nil); err != nil {
			t.Error(err)
		}
		time.Sleep(time.Hour)
	})
}

// A key that never becomes readable is logged once and read at most every 10 minutes.
func TestAutoloadRetryStaysQuiet(t *testing.T) {
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(old)
	startAutoload(t, func(_ *env, reads *atomic.Int64) {
		time.Sleep(time.Hour)
		before := reads.Load()
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		if n, most := reads.Load()-before, int64(2*24*6); n == 0 || n > most { // the field and the key, each round
			t.Errorf("%d reads from 1Password in a day, want 1 to %d", n, most)
		}
		if n := strings.Count(out.String(), "autoload "+lateRef); n != 1 {
			t.Errorf("the failing key is logged %d times:\n%s", n, out.String())
		}
	})
}
