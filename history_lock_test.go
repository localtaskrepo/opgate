package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// lacks reports each of the texts that page shows.
func lacks(t *testing.T, what, page string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if strings.Contains(page, s) || strings.Contains(page, template_escape(s)) {
			t.Errorf("%s shows %q", what, s)
		}
	}
}

// has reports each of the texts that page doesn't show.
func has(t *testing.T, what, page string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if !strings.Contains(page, s) && !strings.Contains(page, template_escape(s)) {
			t.Errorf("%s lacks %q", what, s)
		}
	}
}

// pastEnv has a history of one request that failed twice, one that was used, and a failed notification.
func pastEnv(t *testing.T) *env {
	e := overviewEnv(t)
	line := func(ago time.Duration, id, event, item, detail string) string {
		return fmt.Sprintf(`{"time":%q,"id":%q,"event":%q,"kind":"secrets","refs":["op://Agents/%s/key"],"reason":"past reason","detail":%q,"caller":["opgate read","past-command --all","claude"]}`,
			time.Now().Add(-ago).Format(time.RFC3339), id, event, item, detail) + "\n"
	}
	log := line(5*time.Hour, "u", "asked", "Used item", "") + line(5*time.Hour, "u", "approved", "Used item", "") +
		line(3*time.Hour, "a", "error", "Failed item", "no field with that name") +
		line(2*time.Hour, "b", "error", "Other item", "no field with that name") +
		line(time.Hour, "c", "notify-failed", "Failed item", "no route")
	if err := os.WriteFile(e.b.cfg.AuditLog, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

var pastFacts = []string{"Used item", "Failed item", "Other item", "past reason", "past-command", "no field with that name", "By agent", "Most used"}

func TestLockedOverviewHidesTheHistory(t *testing.T) {
	e := pastEnv(t)
	open := e.ask(RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/x/y"}, Reason: "still waiting for the owner"})
	c := e.unlocked()
	expired := e.unlocked()
	e.b.mu.Lock()
	e.b.views[expired.Value] = e.b.now().Add(-time.Second)
	e.b.mu.Unlock()
	for what, cookies := range map[string][]*http.Cookie{"no unlock": nil, "expired unlock": {expired}} {
		_, page := e.getPage("/", cookies...)
		lacks(t, what, page, append(pastFacts, `class="ev"`, `id="q"`, `id="pager"`, `id="count"`, `data-key="error:`)...)
		has(t, what, page, "Unlock with passkey: history", "Unlock with passkey: past failures", "Unlock with passkey: agents and items",
			"2 past requests or scheduled runs failed", `data-key="notify" data-locked="1"`, "/r/"+open.ID, "still waiting for the owner",
			"key uses without a prompt")
		for _, q := range []string{"", "?q=past", "?routine=1&page=2"} {
			if code, body := e.getPage("/history/items"+q, cookies...); code != http.StatusForbidden || strings.Contains(body, "html") {
				t.Errorf("%s: /history/items%s: %d %s", what, q, code, body)
			}
		}
	}
	_, page := e.getPage("/", c)
	has(t, "unlocked overview", page, append(pastFacts, `class="ev"`, `id="q"`, `data-key="error:Failed item"`)...)
	lacks(t, "unlocked overview", page, "Unlock with passkey", "past requests or scheduled runs failed")
	if code, _ := e.getPage("/history/items?q=past", c); code != 200 {
		t.Errorf("unlocked /history/items: %d", code)
	}
}

// Each page and its state agree, and they differ between locked and unlocked: a page left open reloads locked.
func TestOverviewStateFollowsTheLock(t *testing.T) {
	e := pastEnv(t)
	sigs := map[string]bool{}
	for _, cookies := range [][]*http.Cookie{nil, {e.unlocked()}} {
		_, body := e.getPage("/overview/state", cookies...)
		var j struct{ Sig string }
		if err := json.Unmarshal([]byte(body), &j); err != nil || j.Sig == "" {
			t.Fatalf("state %s: %v", body, err)
		}
		if _, page := e.getPage("/", cookies...); !strings.Contains(page, `data-sig="`+j.Sig+`"`) {
			t.Error("page and state disagree")
		}
		sigs[j.Sig] = true
	}
	if len(sigs) != 2 {
		t.Error("the same signature locked and unlocked")
	}
}

func TestLockedFinishedRequestShowsTheOutcomeOnly(t *testing.T) {
	e := newEnv(t)
	a := newAuthenticator("approve.example")
	e.enroll(a)
	yes, no := e.ask(cfReq), e.ask(RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/Denied item/key"}, Reason: "denied reason"})
	_, page := e.getPage("/r/" + no.ID)
	has(t, "open request", page, "Denied item", "denied reason")
	if code, body := e.approve(a, yes, "0s", 0x05); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	if code, body := e.post("/r/"+no.ID+"/deny", nil); code != 200 {
		t.Fatalf("deny without the unlock: %d %s", code, body)
	}
	for r, want := range map[*Request]string{yes: "approved", no: "denied"} {
		e.b.Wait(context.Background(), r)
		_, page := e.getPage("/r/" + r.ID)
		lacks(t, want+" request", page, "Cloudflare", "list the zones", "Denied item", "denied reason", "cf-dns.sh")
		has(t, want+" request", strings.ToLower(page), want)
	}
}

// A same-again grant is readable while it lasts; once it ended, its page names neither the item nor the uses.
func TestLockedActivityOfAGrant(t *testing.T) {
	for _, revoke := range []bool{true, false} {
		e := newEnv(t)
		a := newAuthenticator("approve.example")
		e.enroll(a)
		r := e.ask(cfReq)
		e.approve(a, r, "15m", 0x05)
		e.b.Wait(context.Background(), r)
		e.b.Wait(context.Background(), e.ask(cfReq))
		var tag string
		for _, it := range e.b.activeNow(e.b.now()) {
			tag = it.Tag
		}
		u := "/u/" + tag
		_, page := e.getPage(u)
		has(t, "live grant", page, "Cloudflare", "cf-dns.sh", `data-locked="false"`)
		want := "Ended permission"
		if revoke {
			want = "Revoked permission"
			if code, body := e.post(u+"/revoke", nil); code != 200 {
				t.Fatalf("revoke without the unlock: %d %s", code, body)
			}
		} else {
			e.b.now = func() time.Time { return time.Now().Add(16 * time.Minute) }
		}
		_, page = e.getPage(u)
		has(t, want, page, want, "Unlock with passkey: past uses", `data-locked="true"`, `data-count="0"`)
		lacks(t, want, page, "Cloudflare", "cf-dns.sh", "list the zones")
		if s := e.state(u + "/state"); s["locked"] != true || s["count"] != 0.0 || s["revoked"] != revoke {
			t.Errorf("%s: state %v", want, s)
		}
		_, page = e.getPage(u, e.unlocked())
		has(t, want+", unlocked", page, "Cloudflare", "cf-dns.sh", `data-locked="false"`)
		lacks(t, want+", unlocked", page, "Unlock with passkey", want)
	}
}

// Approved keys and proxied commands that ended lose their title too.
func TestLockedActivityOfAKeyOrProxy(t *testing.T) {
	e := newEnv(t)
	for _, kind := range []string{"key", "proxy"} {
		act := e.b.recordUse(kind, Activity{Kind: kind, Title: "Secret title"}, Use{Time: time.Now(), Command: "past-command"})
		_, page := e.getPage("/u/" + act.Tag)
		lacks(t, "ended "+kind, page, "Secret title", "past-command")
		has(t, "ended "+kind, page, "Ended permission", `id="revoke"`)
		if (kind == "key") != strings.Contains(page, "Revoke + stop") {
			t.Errorf("%s: Revoke + stop", kind)
		}
	}
}

// An autoloaded key stays readable while loaded; once revoked its page keeps the name and Load the key again.
func TestLockedActivityOfAnAutoloadedKey(t *testing.T) {
	e := newEnv(t)
	ref := "op://Agents/opgate build key/private key"
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "agent")
	if err := e.b.keys.AddKey(string(pem.EncodeToMemory(block)), ref, 0, nil); err != nil {
		t.Fatal(err)
	}
	k, name := e.b.keys.Loaded()[0], capitalize(friendlyItem(ref))
	e.b.keyUsed(k.keyMeta, k.FP, procsFromArgs([]string{"/usr/bin/ssh nas true", "-zsh"}), false)
	var tag string
	for _, it := range e.b.activeNow(e.b.now()) {
		tag = it.Tag
	}
	_, page := e.getPage("/u/" + tag)
	has(t, "loaded key", page, name, "ssh nas true", `data-locked="false"`)
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	_, page = e.getPage("/u/" + tag)
	has(t, "revoked key", page, name, "Load the key again", "Unlock with passkey: past uses")
	lacks(t, "revoked key", page, "ssh nas true")
}

func TestLockedActivityOfAStandingRule(t *testing.T) {
	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	tag := standingTag(t, e)
	a, _ := e.b.getActivity(tag)
	_, page := e.getPage("/u/" + tag)
	has(t, "scheduled rule", page, a.Title, `id="revoke"`, "Unlock with passkey: past uses")
	lacks(t, "scheduled rule", page, a.Uses[0].Command, "Process chain")
	_, page = e.getPage("/u/"+tag, e.unlocked())
	has(t, "unlocked scheduled rule", page, a.Title, "Process chain")
}
