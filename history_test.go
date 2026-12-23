package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// failedReuse approves cfReq for a while, then asks again when the value can't be read any more.
func failedReuse(t *testing.T, e *env) *Request {
	t.Helper()
	a := newAuthenticator("approve.example")
	e.enroll(a)
	first := e.ask(cfReq)
	if code, body := e.approve(a, first, "15m", 0x05); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	e.b.Wait(context.Background(), first)
	e.store.mu.Lock()
	delete(e.store.v, cfReq.Refs[0])
	e.store.mu.Unlock()
	again := e.ask(cfReq)
	if res := e.b.Wait(context.Background(), again); res.Status != "error" {
		t.Fatalf("reuse without a value: %+v", res)
	}
	return again
}

const refusedWhy = "connection bound to another host"

func refusedKeyUse(e *env) {
	e.b.keyRefused(keyMeta{Ref: "op://Agents/opgate router key/private key"}, "SHA256:x",
		procsFromArgs(append([]string{"/usr/bin/ssh other uptime"}, claudeChain[1:]...)), refusedWhy)
}

// histTypes are the "type status" of the events q finds, newest first.
func histTypes(e *env, q histQuery) (found []string) {
	for _, it := range e.b.historyPage(q).Items {
		found = append(found, it.Type+" "+it.Status)
	}
	return found
}

func TestHistoryShowsAFailedReuse(t *testing.T) {
	e := overviewEnv(t)
	again := failedReuse(t, e)
	p := e.b.historyPage(histQuery{})
	if p.Total != 2 { // the approved request and its failed reuse
		t.Fatalf("%d events: %+v", p.Total, p.Items)
	}
	it := p.Items[0]
	if it.ID != again.ID || it.Type != "reuse" || it.Status != "failed" || it.Title != pageTitle(again) || it.Reason != cfReq.Reason {
		t.Errorf("event %+v", it)
	}
	if it.Agent == "" || it.Agent != p.Items[1].Agent || it.Command == "" || it.Command != p.Items[1].Command {
		t.Errorf("agent %q, command %q", it.Agent, it.Command)
	}
	if !strings.HasSuffix(it.Under, " approval: "+cfReq.Reason) || it.By != "same-again permission" {
		t.Errorf("allowed by %q, %q", it.Under, it.By)
	}
	for _, q := range []histQuery{{Status: "failed"}, {Type: "reuse"}, {Q: "reuse failed cloudflare"}} {
		if got := histTypes(e, q); !slices.Equal(got, []string{"reuse failed"}) {
			t.Errorf("%+v finds %v", q, got)
		}
	}
}

func TestHistoryShowsARefusedKeyUse(t *testing.T) {
	e := overviewEnv(t)
	refusedKeyUse(e)
	p := e.b.historyPage(histQuery{}) // without the routine uses
	if p.Total != 1 || p.Hidden != 0 {
		t.Fatalf("%d events, %d hidden", p.Total, p.Hidden)
	}
	it := p.Items[0]
	if it.Type != "key" || it.Status != "refused" || statusLabel(it) != "Refused" || it.Title != "Router key" || it.Reason != refusedWhy {
		t.Errorf("event %+v", it)
	}
	if it.Agent != describe(claudeChain).Agent || it.Command != "ssh other uptime" || it.Under != "" {
		t.Errorf("agent %q, command %q, allowed by %q", it.Agent, it.Command, it.Under)
	}
	for _, q := range []histQuery{{Status: "failed"}, {Type: "key"}, {Q: "refused another host"}} {
		if got := histTypes(e, q); !slices.Equal(got, []string{"key refused"}) {
			t.Errorf("%+v finds %v", q, got)
		}
	}
	if got := histTypes(e, histQuery{Status: "noprompt"}); len(got) != 0 {
		t.Errorf("listed as used without a prompt: %v", got)
	}
}

// A request that was asked and approved, then failed, stays one event.
func TestHistoryShowsAFailedRequestOnce(t *testing.T) {
	e := overviewEnv(t)
	a := newAuthenticator("approve.example")
	e.enroll(a)
	r := e.ask(RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/Gone/key"}, Reason: "read a value that is gone"})
	e.approve(a, r, "", 0x05)
	if res := e.b.Wait(context.Background(), r); res.Status != "error" {
		t.Fatalf("result %+v", res)
	}
	if got := histTypes(e, histQuery{}); !slices.Equal(got, []string{"request error"}) {
		t.Errorf("events %v", got)
	}
}

func TestLockedPageHidesFailedReusesAndRefusedKeys(t *testing.T) {
	e := overviewEnv(t)
	failedReuse(t, e)
	refusedKeyUse(e)
	c := e.unlocked()
	_, page := e.getPage("/", c)
	has(t, "unlocked page", page, `class="pill p-failed"`, `class="pill p-refused"`, refusedWhy, "ssh other uptime")
	_, page = e.getPage("/")
	lacks(t, "locked page", page, `class="ev"`, "p-failed", "p-refused", refusedWhy, "ssh other uptime", "Router key")
	if code, body := e.getPage("/history/items?status=failed"); code != http.StatusForbidden || strings.Contains(body, "html") {
		t.Errorf("locked /history/items: %d %s", code, body)
	}
}
