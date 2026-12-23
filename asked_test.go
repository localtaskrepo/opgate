package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// askLimit is how long whenAsked waits for a request before its test fails.
const askLimit = 45 * time.Second

// whenAsked calls decide with the next pending request, however late it comes. When none came within askLimit, or
// decide left it open, it fails the test and hangs up on the clients (env.serve): the test would wait for the
// request's own end otherwise, which is hours away. It stops with the test.
func whenAsked(t testing.TB, b *Broker, decide func(*Request)) {
	stop, stopped := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(stop); <-stopped })
	fail := func(format string, args ...any) {
		t.Errorf(format, args...)
		if n, ok := b.notify.(*fakeNotify); ok && n.hangUp != nil {
			n.hangUp()
		}
	}
	go func() {
		defer close(stopped)
		limit := time.After(askLimit)
		for {
			if p := b.Pending(); len(p) > 0 {
				decide(p[0])
				if slices.Contains(b.Pending(), p[0]) {
					fail("the request to decide is still open: %s", summary(p[0]))
				}
				return
			}
			select {
			case <-stop:
				return
			case <-limit:
				fail("no request to decide came within %v", askLimit)
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
}

// approveWhenAsked approves the next pending request without a passkey (the passkey path has its own tests).
func approveWhenAsked(t testing.TB, b *Broker) {
	whenAsked(t, b, func(r *Request) { b.decide(r, Result{Status: "approved", By: "test"}) })
}

// serve is serveSocket until the test ends, with connections that fakeNotify.hangUp can end: those open now and
// those that come later.
func (e *env) serve(sock string) {
	l, err := listenRequests(sock)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var conns []net.Conn
	hungUp := false
	e.note.hangUp = func() {
		mu.Lock()
		defer mu.Unlock()
		hungUp = true
		for _, c := range conns {
			c.Close()
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			if hungUp {
				c.Close()
			}
			mu.Unlock()
			go e.b.handleClient(c)
		}
	}()
}

// On a busy Mac the request comes late: it is approved all the same.
func TestApproveWhenAskedLate(t *testing.T) {
	e := newEnv(t)
	synctest.Test(t, func(t *testing.T) {
		approveWhenAsked(t, e.b)
		time.Sleep(20 * time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if res := e.b.Wait(ctx, e.ask(cfReq)); res.Status != "approved" {
			t.Fatalf("a request after 20 s: %+v", res)
		}
	})
}

// failures keeps what a helper reports instead of failing the test.
type failures struct {
	testing.TB
	got []string
}

func (f *failures) Errorf(format string, args ...any) {
	f.got = append(f.got, fmt.Sprintf(format, args...))
}

// Without a request, or with one that stays open, the helper fails its test within a minute and hangs up on the
// client. synctest also fails a test whose helper still runs after it.
func TestWhenAskedFailsInsteadOfHanging(t *testing.T) {
	for name, want := range map[string]string{"no request": "no request to decide came within", "left open": "still open"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			synctest.Test(t, func(t *testing.T) {
				hungUp := make(chan struct{})
				e.note.hangUp = func() { close(hungUp) }
				if name == "left open" {
					r := e.ask(cfReq)
					defer e.b.decide(r, Result{Status: "denied", By: "test"})
				}
				f := &failures{TB: t}
				whenAsked(f, e.b, func(*Request) {})
				select {
				case <-hungUp:
				case <-time.After(time.Minute):
					t.Fatal("the client still waits after a minute")
				}
				if len(f.got) != 1 || !strings.Contains(f.got[0], want) {
					t.Errorf("reported %q, want one with %q", f.got, want)
				}
			})
		})
	}
	t.Run("test ends first", func(t *testing.T) {
		e := newEnv(t)
		synctest.Test(t, func(t *testing.T) { approveWhenAsked(t, e.b) })
	})
}

// hangUp ends a client's wait, also one that connects afterwards.
func TestServeHangUp(t *testing.T) {
	e := newEnv(t)
	sock := filepath.Join(t.TempDir(), "s.sock")
	e.serve(sock)
	for _, when := range []string{"open", "later"} {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		if when == "open" {
			whenAsked(t, e.b, func(r *Request) { e.note.hangUp(); e.b.decide(r, Result{Status: "denied", By: "test"}) })
		}
		_, err = requestOn(c, cfReq, "")
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) || strings.Contains(err.Error(), "denied") {
			t.Errorf("%s: want a closed connection, got %v", when, err)
		}
	}
}
