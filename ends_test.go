package main

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"
)

// wallMoved is t with its wall clock moved by whole seconds and its monotonic reading left alone, as after the Mac
// slept (forward) or its clock was set back. No function of package time gives such a time: they move both. The
// wall seconds are in Time's first word above 30 bits of nanoseconds, with the monotonic flag in the top bit.
func wallMoved(t *testing.T, at time.Time, d time.Duration) time.Time {
	t.Helper()
	moved := at
	*(*uint64)(unsafe.Pointer(&moved)) += uint64(int64(d/time.Second)) << 30
	if moved.Sub(at) != 0 || moved.Round(0).Sub(at.Round(0)) != d {
		t.Fatalf("moving the wall clock by %s: package time's layout changed", d)
	}
	return moved
}

// sleeper sets b's clock to one whose wall clock can be moved: the returned function lets the Mac sleep for d.
func sleeper(t *testing.T, b *Broker) func(d time.Duration) {
	var slept atomic.Int64
	b.now = func() time.Time { return wallMoved(t, time.Now(), time.Duration(slept.Load())) }
	return func(d time.Duration) { slept.Add(int64(d)) }
}

func TestTimeLeftTakesTheClockThatPassesFirst(t *testing.T) {
	now := time.Now()
	end := now.Add(15 * time.Minute)
	for _, c := range []struct {
		name string
		now  time.Time
		want time.Duration
	}{
		{"awake", now.Add(5 * time.Minute), 10 * time.Minute},
		{"slept, not past the end", wallMoved(t, now, 10*time.Minute), 5 * time.Minute},
		{"slept past the end", wallMoved(t, now, 20*time.Minute), -5 * time.Minute},
		{"clock set back", wallMoved(t, now, -9*time.Hour), 15 * time.Minute},
		{"clock set back, awake past the end", wallMoved(t, now.Add(16*time.Minute), -9*time.Hour), -time.Minute},
		{"no monotonic reading", now.Round(0).Add(20 * time.Minute), -5 * time.Minute},
	} {
		if got := timeLeft(c.now, end); got != c.want {
			t.Errorf("%s: %s left, want %s", c.name, got, c.want)
		}
	}
}

func TestKeyApprovalEndsWhileTheMacSleeps(t *testing.T) {
	a := newAgent("/nonexistent")
	p, pk := edPEM(t, "server")
	addKey(t, a, p, 15*time.Minute, nil)
	if !signsOn(t, a, pk, nil) {
		t.Fatal("the approved key doesn't sign")
	}
	fp := a.Loaded()[0].FP
	a.mu.Lock()
	m := a.approvals[fp][0]
	m.Until = wallMoved(t, m.Until, -9*time.Hour) // 9 h of sleep: the wall clock is past the end, the monotonic isn't
	a.mu.Unlock()
	if signsOn(t, a, pk, nil) || len(a.ownKeys()) != 0 {
		t.Fatal("the key still signs after the end the owner was shown")
	}
}

func TestGrantEndsWhileTheMacSleeps(t *testing.T) {
	e := newEnv(t)
	sleep := sleeper(t, e.b)
	r := e.ask(cfReq)
	e.b.decide(r, Result{Status: "approved", By: "test", Grant: 30 * time.Minute})
	if again := e.ask(cfReq); e.b.get(again.ID) != nil {
		t.Fatal("the grant doesn't answer the same request")
	}
	sleep(9 * time.Hour)
	if n := len(e.b.activeNow(e.b.now())); n != 0 {
		t.Errorf("the overview lists %d active approvals after the end", n)
	}
	if again := e.ask(cfReq); e.b.get(again.ID) == nil {
		t.Fatal("the grant still answers after the end the owner was shown")
	}
}

func TestRequestCannotBeApprovedAfterSleepingPastItsEnd(t *testing.T) {
	e := newEnv(t)
	sleep := sleeper(t, e.b)
	r := e.ask(cfReq)
	sleep(9 * time.Hour)
	if e.b.decide(r, Result{Status: "approved", By: "test"}) {
		t.Fatal("an expired request was approved")
	}
	if res := e.b.Wait(context.Background(), r); res.Status != "expired" || res.Secrets != nil {
		t.Fatalf("status %q, want expired without secrets", res.Status)
	}
}

func TestAtEndRunsSoonAfterTheMacWakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var slept atomic.Int64 // times in a synctest bubble have no monotonic reading: only the timers miss the sleep
		b := &Broker{now: func() time.Time { return time.Now().Add(time.Duration(slept.Load())) }}
		var ran, stopped atomic.Bool
		b.atEnd(b.now().Add(time.Hour), func() { ran.Store(true) })
		stop := b.atEnd(b.now().Add(time.Hour), func() { stopped.Store(true) })
		time.Sleep(time.Minute)
		stop()
		if ran.Load() {
			t.Fatal("ran before the end")
		}
		slept.Add(int64(9 * time.Hour))
		time.Sleep(endCheck + time.Second)
		if !ran.Load() || stopped.Load() {
			t.Fatalf("after waking: ran %v (want true), the stopped one ran %v (want false)", ran.Load(), stopped.Load())
		}
	})
}

func TestProxyEndsWhileTheMacSleeps(t *testing.T) {
	for _, conn := range []string{"new connection", "open connection"} {
		t.Run(conn, func(t *testing.T) {
			e, _, _, _ := proxyEnvTest(t)
			sleep := sleeper(t, e.b)
			g := startSession(t, e, upgradeSpec)
			ca := x509.NewCertPool()
			ca.AppendCertsFromPEM([]byte(g.CA))
			client := proxyClient(g, ca)
			get := func() (string, error) {
				req, _ := http.NewRequest("GET", "https://api.example.test/", nil)
				req.Header.Set("X-Api-Key", g.Placeholders[proxyRef])
				resp, err := client.Do(req)
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				return string(body), err
			}
			if body, err := get(); err != nil || !strings.Contains(body, proxySecret) {
				t.Fatalf("before the end: %q, %v", body, err)
			}
			if conn == "new connection" {
				client.CloseIdleConnections()
			}
			sleep(48 * time.Hour)
			if body, err := get(); err == nil {
				t.Fatalf("the proxy still answers after its end: %q", body)
			}
			if s := e.b.proxyStatus(); len(s) != 0 {
				t.Fatalf("the session is still open: %v", s)
			}
			wantNoProxyGoroutines(t)
		})
	}
}

func TestUnlockEndsWhileTheMacSleeps(t *testing.T) {
	e := newEnv(t)
	sleep := sleeper(t, e.b)
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(e.unlocked())
	if e.b.unlockedUntil(req).IsZero() {
		t.Fatal("not unlocked")
	}
	sleep(9 * time.Hour)
	if !e.b.unlockedUntil(req).IsZero() {
		t.Fatal("still unlocked after the end the owner was shown")
	}
}
