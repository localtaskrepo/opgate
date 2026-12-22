package main

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

var upgradeSpec = ProxySpec{Hosts: []string{"api.example.test"}, Headers: []string{"x-api-key"}}

// upgrade opens a WebSocket to the approved host through g: the command's side and the upstream's.
func upgrade(t *testing.T, g *ProxyGrant, srv *proxyUpstream) (cmd io.ReadWriteCloser, up net.Conn) {
	t.Helper()
	ca := x509.NewCertPool()
	ca.AppendCertsFromPEM([]byte(g.CA))
	req, _ := http.NewRequest("GET", "https://api.example.test/v1/realtime", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("X-Api-Key", g.Placeholders[proxyRef])
	req.Header.Set("X-Other", g.Placeholders[proxyRef])
	resp, err := proxyClient(g, ca).Transport.RoundTrip(req) // not Do: its timeout wraps the upgraded body
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %s", resp.Status)
	}
	if got := resp.Header.Get("Got-Key"); got != proxySecret {
		t.Fatalf("the approved header reached the upstream as %q", got)
	}
	if got := resp.Header.Get("Got-Other"); got != g.Placeholders[proxyRef] {
		t.Fatalf("another header reached the upstream as %q", got)
	}
	cmd, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatalf("the 101's body is a %T", resp.Body)
	}
	up = <-srv.upgraded
	t.Cleanup(func() { up.Close() })
	return cmd, up
}

// within fails the test when f takes longer than a few seconds.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: still waiting after 5 s", what)
	}
}

// pass sends msg from one side and wants it unchanged on the other.
func pass(t *testing.T, from io.Writer, to io.Reader, msg string) {
	t.Helper()
	within(t, "message "+msg, func() {
		if _, err := io.WriteString(from, msg); err != nil {
			t.Errorf("send %q: %v", msg, err)
			return
		}
		buf := make([]byte, len(msg))
		if n, err := io.ReadFull(to, buf); err != nil || string(buf) != msg {
			t.Errorf("sent %q, got %q, %v", msg, buf[:n], err)
		}
	})
	if t.Failed() {
		t.FailNow()
	}
}

func wantEnded(t *testing.T, side string, r io.Reader) {
	t.Helper()
	within(t, side+" side", func() { _, _ = io.Copy(io.Discard, r) })
}

// wantNoProxyGoroutines waits until no connection is being handled any more.
func wantNoProxyGoroutines(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	var stacks string
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		stacks = string(buf[:runtime.Stack(buf, true)])
		if !strings.Contains(stacks, "(*proxySession).handle") && !strings.Contains(stacks, "switchProtocolCopier") &&
			!strings.Contains(stacks, "handleUpgradeResponse") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutines of a closed connection still run:\n%s", stacks)
}

func TestProxyUpgradePassesMessagesBothWays(t *testing.T) {
	e, _, srv, _ := proxyEnvTest(t)
	g := startSession(t, e, upgradeSpec)
	cmd, up := upgrade(t, g, srv)
	pass(t, cmd, up, "hello from the command")
	pass(t, up, cmd, "hello from the upstream")
	pass(t, cmd, up, "a placeholder stays one: "+g.Placeholders[proxyRef])
	audit, _ := os.ReadFile(e.b.audit.path)
	if !strings.Contains(string(audit), "GET https://api.example.test/v1/realtime (X-Api-Key)") {
		t.Fatalf("the handshake isn't in the audit log:\n%s", audit)
	}
}

// One side closes: the other side's connection ends too, and nothing of it stays in the open session.
func TestProxyUpgradeEndsWhenEitherSideCloses(t *testing.T) {
	for _, side := range []string{"command", "upstream"} {
		t.Run(side, func(t *testing.T) {
			e, _, srv, _ := proxyEnvTest(t)
			cmd, up := upgrade(t, startSession(t, e, upgradeSpec), srv)
			// the last message before the close still arrives; the other side never closes its own end
			if side == "command" {
				pass(t, cmd, up, "bye")
				cmd.Close()
				wantNoProxyGoroutines(t)
				wantEnded(t, "upstream", up)
			} else {
				pass(t, up, cmd, "bye")
				up.Close()
				wantNoProxyGoroutines(t)
				wantEnded(t, "command", cmd)
			}
			s := e.b.proxySessions()
			if len(s) != 1 {
				t.Fatalf("%d sessions open, want the one", len(s))
			}
			s[0].mu.Lock()
			defer s[0].mu.Unlock()
			if n := len(s[0].conns); n != 0 {
				t.Fatalf("the session still holds %d connections", n)
			}
		})
	}
}

// Whatever ends the session ends an open upgraded connection on both sides.
func TestProxyStopEndsUpgradedConnections(t *testing.T) {
	check := func(t *testing.T, e *env, srv *proxyUpstream, g *ProxyGrant, end func()) {
		t.Helper()
		cmd, up := upgrade(t, g, srv)
		pass(t, cmd, up, "open")
		end()
		wantEnded(t, "command", cmd)
		wantEnded(t, "upstream", up)
		wantNoProxyGoroutines(t)
		if s := e.b.proxyStatus(); len(s) > 0 {
			t.Fatalf("proxy still open: %v", s)
		}
	}
	revoke := func(t *testing.T, e *env) {
		t.Helper()
		for _, it := range e.b.activeNow(time.Now()) {
			if it.Kind == "Secrets · proxied command" {
				if _, _, err := e.b.Revoke(it.Tag, false); err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatal("no proxy session to revoke")
	}
	t.Run("revoked", func(t *testing.T) {
		e, _, srv, _ := proxyEnvTest(t)
		check(t, e, srv, startSession(t, e, upgradeSpec), func() { revoke(t, e) })
	})
	t.Run("time is up", func(t *testing.T) {
		e, _, srv, _ := proxyEnvTest(t)
		spec := upgradeSpec
		r := e.ask(RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}, Reason: "call the API through the proxy", Proxy: &spec})
		e.b.decide(r, Result{Status: "approved", By: "test", Grant: time.Second})
		check(t, e, srv, e.b.Wait(context.Background(), r).Proxy, func() {})
	})
	t.Run("the command exited", func(t *testing.T) {
		e, sock, srv, _ := proxyEnvTest(t)
		approveWhenAsked(t, e.b)
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		spec := upgradeSpec
		res, err := requestOn(c, RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}, Reason: "call the API through the proxy",
			Proxy: &spec}, "")
		if err != nil {
			t.Fatal(err)
		}
		check(t, e, srv, res.Proxy, func() { c.Close() }) // what the client does when the command exits
	})
	// An upstream that stopped reading leaves opgate blocked in a write, where it can't see the command's side close.
	t.Run("revoked while the upstream reads nothing", func(t *testing.T) {
		e, _, srv, _ := proxyEnvTest(t)
		cmd, _ := upgrade(t, startSession(t, e, upgradeSpec), srv)
		wrote := make(chan struct{}, 1)
		go func() {
			for chunk := make([]byte, 64<<10); ; {
				if _, err := cmd.Write(chunk); err != nil {
					return
				}
				select {
				case wrote <- struct{}{}:
				default:
				}
			}
		}()
		for stalled := false; !stalled; {
			select {
			case <-wrote:
			case <-time.After(300 * time.Millisecond):
				stalled = true
			}
		}
		revoke(t, e)
		wantNoProxyGoroutines(t)
	})
}
