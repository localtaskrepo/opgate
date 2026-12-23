package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serveStoppable serves b's requests on sock until the returned func stops it as the service does on SIGTERM.
func serveStoppable(t *testing.T, b *Broker, sock string) (stop func()) {
	l, err := listenRequests(sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go b.handleClient(c)
		}
	}()
	return func() { b.stop(); l.Close() }
}

func waitPending(t *testing.T, b *Broker) *Request {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if p := b.Pending(); len(p) > 0 {
			return p[0]
		}
	}
	t.Fatal("no request arrived")
	return nil
}

// An install restarts the service while an agent's command waits: the command asks the new service again and gets the
// value there, for the rest of its wait, and the first request has an outcome in the audit log.
func TestWaitingRequestSurvivesRestart(t *testing.T) {
	if args := os.Getenv("OPGATE_TEST_CLI_ARGS"); args != "" { // the child: run the real command line
		os.Args = append([]string{"opgate"}, strings.Split(args, "\x1f")...)
		main()
		os.Exit(0) // print nothing but the command's output
	}
	const ref = "local://Agents/Cloudflare/credential"
	for name, args := range map[string][]string{
		"read":  {"read", "--reason", "deploy the site", ref},
		"proxy": {"run", "--proxy", "--host", "api.example.test", "--reason", "deploy the site", "--env", "KEY=" + ref, "--", "/bin/echo", "ran"},
	} {
		t.Run(name, func(t *testing.T) {
			sock := filepath.Join(os.TempDir(), "opgate-stop-"+randomID(4)+".sock")
			t.Cleanup(func() { os.Remove(sock) })
			log := filepath.Join(t.TempDir(), "audit.jsonl")
			service := func() *Broker {
				e := newEnv(t)
				e.store.set(ref, "the-value")
				e.b.audit, e.b.cfg.AuditLog = &Audit{path: log}, log
				return e.b
			}
			old := service()
			var waited atomic.Int64
			old.now = func() time.Time { return time.Now().Add(time.Duration(waited.Load())) }
			stop := serveStoppable(t, old, sock)

			cmd := exec.Command(os.Args[0], "-test.run=^TestWaitingRequestSurvivesRestart$")
			cmd.Env = append(os.Environ(), "OPGATE_TEST_CLI_ARGS="+strings.Join(args, "\x1f"), "OPGATE_SOCKET="+sock,
				"OPGATE_WAIT=40m", "HOME="+t.TempDir())
			var stdout, stderr strings.Builder
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			first := waitPending(t, old)
			waited.Store(int64(10 * time.Minute))
			stop()
			data, _ := os.ReadFile(log)
			if !strings.Contains(string(data), restartedDetail) {
				t.Errorf("no outcome in the audit log when the service has stopped:\n%s", data)
			}

			fresh := service()
			stop = serveStoppable(t, fresh, sock)
			defer stop()
			second := waitPending(t, fresh)
			if left := second.Expires.Sub(second.Created); left > 30*time.Minute || left < 29*time.Minute {
				t.Errorf("asks again for %v, want the 30m left", left)
			}
			if second.ID == first.ID || second.Reason != first.Reason {
				t.Errorf("asked again as %s %q, first %s %q", second.ID, second.Reason, first.ID, first.Reason)
			}
			fresh.decide(second, Result{Status: "approved", By: "test"})
			if err := cmd.Wait(); err != nil {
				t.Fatalf("%v: %s", err, stderr.String())
			}
			want := map[string]string{"read": "the-value\n", "proxy": "ran\n"}[name]
			if stdout.String() != want || !strings.Contains(stderr.String(), "asking again") {
				t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
			}
			if h := fresh.searchHistory(histQuery{}); len(h.Items) != 2 || h.Items[1].Status != "cancelled" {
				t.Errorf("history: %+v", h.Items)
			}
		})
	}
}

// A decision in progress when the service stops is finished and logged first; new requests are refused.
func TestStopFinishesDecisions(t *testing.T) {
	e := newEnv(t)
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	e.b.audit = &Audit{path: log}
	in := RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/Cloudflare/credential"}, Reason: "deploy the site"}
	r, err := e.b.Submit(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	slow := &slowStore{SecretStore: e.b.store, reading: make(chan struct{}), release: make(chan struct{})}
	e.b.store = slow
	go e.b.decide(r, Result{Status: "approved", By: "test"})
	<-slow.reading
	stopped := make(chan struct{})
	go func() { e.b.stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stopped while an approval was being delivered")
	case <-time.After(100 * time.Millisecond):
	}
	close(slow.release)
	<-stopped
	if data, _ := os.ReadFile(log); !strings.Contains(string(data), `"event":"approved"`) {
		t.Errorf("the approval isn't logged:\n%s", data)
	}
	if _, err := e.b.Submit(in, nil); !errors.Is(err, errStopping) {
		t.Errorf("a request while stopping: %v", err)
	}
}

// slowStore holds a read until release is closed.
type slowStore struct {
	SecretStore
	reading, release chan struct{}
}

func (s *slowStore) Resolve(ctx context.Context, ref string) (string, error) {
	close(s.reading)
	<-s.release
	return s.SecretStore.Resolve(ctx, ref)
}
