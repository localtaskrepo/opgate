package main

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

// signsOn says whether the key signs a login to host on a connection bound to it; no host: on an unbound connection.
func signsOn(t *testing.T, a *Agent, key ssh.PublicKey, host ssh.Signer) bool {
	t.Helper()
	s, sid := newSession(a, nil), randomSessionID()
	if host != nil {
		if err := s.bind.bind(sessionBind(t, host, host, sid, false)); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.Sign(key, userauth(sid, key))
	return err == nil
}

func limitTo(name string, host ssh.Signer) *hostLimit {
	return &hostLimit{Name: name, Keys: []ssh.PublicKey{host.PublicKey()}}
}

const serverKeyRef = "op://Agents/opgate server key/private key"

// addKey loads the pem under serverKeyRef.
func addKey(t *testing.T, a *Agent, pem string, ttl time.Duration, host *hostLimit) {
	t.Helper()
	if err := a.AddKey(pem, serverKeyRef, ttl, host); err != nil {
		t.Fatal(err)
	}
}

func TestShorterApprovalKeepsTheLongerOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAgent("/nonexistent")
		p, pk := edPEM(t, "server")
		addKey(t, a, p, 4*time.Hour, nil)
		addKey(t, a, p, 15*time.Minute, nil)
		time.Sleep(16 * time.Minute)
		if !signsOn(t, a, pk, nil) || len(a.Loaded()) != 1 {
			t.Fatalf("the 4 h approval ended with the 15 min one: %v", a.Keys())
		}
		time.Sleep(4 * time.Hour)
		if signsOn(t, a, pk, nil) || len(a.ownKeys()) != 0 {
			t.Fatal("the key is still loaded after its last approval ended")
		}
	})
}

func TestApprovalsForTwoHostsEndOnTheirOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAgent("/nonexistent")
		p, pk := edPEM(t, "server")
		hostA, hostB, other := newSigner(t), newSigner(t), newSigner(t)
		addKey(t, a, p, 4*time.Hour, limitTo("a", hostA))
		addKey(t, a, p, 15*time.Minute, limitTo("b", hostB))
		if !signsOn(t, a, pk, hostA) || !signsOn(t, a, pk, hostB) {
			t.Fatal("refused on an approved host")
		}
		var mu sync.Mutex
		var refused []string
		a.OnRefuse = func(_ keyMeta, _ string, _ []proc, why string) {
			mu.Lock()
			refused = append(refused, why)
			mu.Unlock()
		}
		if signsOn(t, a, pk, other) {
			t.Fatal("signed on a host nobody approved")
		}
		synctest.Wait()
		if len(refused) != 1 || !strings.Contains(refused[0], "only to a") || !strings.Contains(refused[0], "only to b") {
			t.Fatalf("refusals %q, want one that names both hosts", refused)
		}
		time.Sleep(16 * time.Minute)
		if !signsOn(t, a, pk, hostA) || signsOn(t, a, pk, hostB) {
			t.Fatal("after 16 min the key must sign on a and not on b")
		}
	})
}

func TestUnlimitedApprovalDoesNotLiftTheLimitAfterItsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAgent("/nonexistent")
		p, pk := edPEM(t, "server")
		hostA, other := newSigner(t), newSigner(t)
		addKey(t, a, p, 4*time.Hour, limitTo("a", hostA))
		addKey(t, a, p, 15*time.Minute, nil)
		if !signsOn(t, a, pk, other) {
			t.Fatal("refused while the approval without a host limit runs")
		}
		time.Sleep(16 * time.Minute)
		if signsOn(t, a, pk, other) || !signsOn(t, a, pk, hostA) {
			t.Fatal("after 16 min the key must sign on a only")
		}
	})
}

// A use counts for one approval: the one for the connection's host, on an unbound connection the one without a limit,
// and of several alike the one that ends last.
func TestUseCountsForTheClosestApproval(t *testing.T) {
	a := newAgent("/nonexistent")
	p, pk := edPEM(t, "server")
	hostA, other := newSigner(t), newSigner(t)
	addKey(t, a, p, time.Hour, limitTo("a", hostA))
	addKey(t, a, p, 2*time.Hour, limitTo("a", hostA))
	addKey(t, a, p, 4*time.Hour, nil)
	addKey(t, a, p, 3*time.Hour, nil)
	for _, c := range []struct {
		host ssh.Signer
		want []int
	}{{hostA, []int{0, 1, 0, 0}}, {other, []int{0, 1, 1, 0}}, {nil, []int{0, 1, 2, 0}}} {
		if !signsOn(t, a, pk, c.host) {
			t.Fatal("refused")
		}
		var uses []int
		for _, k := range a.Loaded() {
			uses = append(uses, k.Uses)
		}
		if !slices.Equal(uses, c.want) {
			t.Fatalf("uses %v, want %v", uses, c.want)
		}
	}
}

// Restoring an autoloaded key while an approval for it runs loads it for good again.
func TestAutoloadReplacesApprovals(t *testing.T) {
	a := newAgent("/nonexistent")
	p, _ := edPEM(t, "server")
	addKey(t, a, p, time.Hour, limitTo("a", newSigner(t)))
	addKey(t, a, p, 0, nil)
	if l := a.Loaded(); len(l) != 1 || !l[0].Until.IsZero() || l[0].Host != nil {
		t.Fatalf("not loaded for good: %v", a.Keys())
	}
}

// Two approvals of one key, asked for and approved on the page: status and overview list both, and Revoke on the page
// of one leaves the other.
func TestRevokeEndsOneApproval(t *testing.T) {
	e := newEnv(t)
	auth := newAuthenticator("approve.example")
	e.enroll(auth)
	hosts := map[string]ssh.Signer{"a": newSigner(t), "b": newSigner(t)}
	e.b.hosts = func(name string) (*hostLimit, error) { return limitTo(name, hosts[name]), nil }
	p, pk := edPEM(t, "server")
	e.store.set(serverKeyRef, p)
	approve := func(host string, ttl time.Duration) {
		t.Helper()
		r := e.ask(RequestIn{Kind: KindSSH, Refs: []string{serverKeyRef}, TTL: ttl, Reason: "check the web server", Host: host}, claudeChain...)
		e.approve(auth, r, "", 0x05)
		if res := e.b.Wait(context.Background(), r); res.Status != "approved" {
			t.Fatalf("%+v", res)
		}
	}
	approve("a", time.Hour)
	approve("b", 15*time.Minute)

	_, page := e.getPage("/")
	status := strings.Join(e.b.keys.Keys(), "\n")
	tags := map[string]string{}
	for _, k := range e.b.keys.Loaded() {
		if want := "until " + k.Until.Format(time.TimeOnly) + ", only " + k.Host.Name; !strings.Contains(status, want) {
			t.Errorf("status lacks %q: %s", want, status)
		}
		for _, want := range []string{"Server key, only " + k.Host.Name, "until " + k.Until.Local().Format("15:04")} {
			if !strings.Contains(page, want) {
				t.Errorf("overview lacks %q", want)
			}
		}
	}
	for _, it := range e.b.activeNow(time.Now()) {
		tags[it.Title] = it.Tag
	}
	if len(tags) != 2 {
		t.Fatalf("active now: %v, want both approvals", tags)
	}
	revoke := func(host string) {
		t.Helper()
		if code, body := e.post("/u/"+tags["Server key, only "+host]+"/revoke", nil); code != 200 {
			t.Fatalf("revoke: %d %s", code, body)
		}
	}
	revoke("a")
	if signsOn(t, e.b.keys, pk, hosts["a"]) || !signsOn(t, e.b.keys, pk, hosts["b"]) {
		t.Fatal("after revoking a the key must sign on b only")
	}
	revoke("b")
	if len(e.b.keys.ownKeys()) != 0 {
		t.Fatal("the key is still loaded after both approvals were revoked")
	}
}
