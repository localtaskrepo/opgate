package main

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func logGranted(e *env, id string) {
	e.b.audit.Log(&Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/New/x"}}, ID: id}, "granted", "", "")
}

func TestOverviewSaysAuditLogCantBeWritten(t *testing.T) {
	e := overviewEnv(t)
	writeTestSnapshot(t, e, time.Now())
	a := newAuthenticator("approve.example")
	e.enroll(a)
	os.Remove(e.b.cfg.AuditLog)
	if err := os.Mkdir(e.b.cfg.AuditLog, 0o700); err != nil { // every write fails
		t.Fatal(err)
	}
	_, page := e.getPage("/")
	if strings.Contains(page, "Audit log") {
		t.Fatal("a problem with the audit log before any write failed")
	}
	logGranted(e, "one")
	before := e.b.dashboard(httptest.NewRequest("GET", "/", nil)).Sig
	logGranted(e, "two")
	if e.b.dashboard(httptest.NewRequest("GET", "/", nil)).Sig == before {
		t.Error("an open page doesn't learn of another lost event")
	}
	_, page = e.getPage("/") // locked
	for _, want := range []string{"Audit log can&#39;t be written: 2 events lost", "is a directory", "· last "} {
		if !strings.Contains(page, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
	if strings.Contains(page, e.b.cfg.AuditLog) {
		t.Error("the locked page shows the log's path")
	}

	// requests are answered as before
	r := e.ask(cfReq)
	if code, body := e.approve(a, r, "", 0x05); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	if res := e.b.Wait(t.Context(), r); res.Status != "approved" {
		t.Fatalf("request while the log can't be written: %+v", res)
	}

	// writing works again: the item says so, also after a restart (it is in the log), until dismissed
	lost := e.b.audit.failing().n
	if lost < 4 { // two above, asked and approved
		t.Fatalf("%d lost events counted", lost)
	}
	if err := os.Remove(e.b.cfg.AuditLog); err != nil {
		t.Fatal(err)
	}
	logGranted(e, "three")
	e.b.audit = &Audit{path: e.b.cfg.AuditLog}
	_, page = e.getPage("/")
	if strings.Contains(page, "can&#39;t be written") {
		t.Error("still said to fail")
	}
	for _, want := range []string{"Audit log missed " + events(lost), "Writing worked again at", "is a directory", `data-key="audit-gap"`} {
		if !strings.Contains(page, want) {
			t.Errorf("overview after the failure lacks %q", want)
		}
	}
	if h := e.b.history(10); len(h) != 2 || h[0].ID != "three" || h[1].Type != "log" || !strings.Contains(h[1].Reason, events(lost)+" lost") {
		t.Errorf("history: %+v", h)
	}
	if err := e.b.Dismiss(dismissAuditGap); err != nil {
		t.Fatal(err)
	}
	if _, page = e.getPage("/"); strings.Contains(page, "Audit log missed") {
		t.Error("dismissed gap still shown")
	}
}

func TestAuditEventAfterCutOffLine(t *testing.T) {
	e := overviewEnv(t)
	line := logLine(time.Now(), logEntry{id: "cut", event: "granted"})
	appendLog(t, e, logLine(time.Now(), logEntry{id: "first", event: "granted"})+line[:len(line)/2])
	if h := e.b.history(10); len(h) != 1 {
		t.Fatalf("before: %+v", h)
	}
	logGranted(e, "next")
	logGranted(e, "last")
	if h := e.b.history(10); len(h) != 3 || h[0].ID != "last" || h[1].ID != "next" || h[2].ID != "first" {
		t.Errorf("history: %+v", h)
	}
	raw, _ := os.ReadFile(e.b.cfg.AuditLog)
	if n := strings.Count(string(raw), "\n"); n != 4 || strings.Contains(string(raw), "\n\n") {
		t.Errorf("%d lines:\n%s", n, raw)
	}
}
