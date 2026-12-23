package main

import (
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// restarted is the opgate that starts after e's ended: the same control item, secret box, folder and audit log.
func restarted(t *testing.T, e *env) *env {
	n := newEnv(t)
	n.store, n.b.store, n.b.stDir, n.b.stBox = e.store, e.store, e.b.stDir, e.b.stBox
	n.b.audit, n.b.cfg.AuditLog = e.b.audit, e.b.cfg.AuditLog
	return n
}

// runningEnv has a run of the day before with its report and one in progress for 2026-12-01 07:45, whose script has
// the values; pid is that script's process group.
func runningEnv(t *testing.T) (e *env, dir string, pid int) {
	e, dir = slowEnv(t)
	script := filepath.Join(dir, "slow.sh")
	body, _ := os.ReadFile(script)
	text := strings.Replace(string(body), "touch "+dir+"/started", "echo $$ >"+dir+"/pid; echo run >>"+dir+"/runs; touch "+dir+"/started", 1)
	if err := os.WriteFile(script, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
	setRules(e, []map[string]any{{"name": "Ops review", "script": script, "sha256": fileSum(t, script),
		"refs": []string{opsID, opsKey}, "at": "Mon-Fri 07:45"}})
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	e.b.audit, e.b.cfg.AuditLog = &Audit{path: log}, log
	tick(e, "2026-11-30 07:45")
	if _, out := outcome(t, e); out != "report\n" {
		t.Fatalf("first run: %q", out)
	}
	os.WriteFile(filepath.Join(dir, "slow"), nil, 0o600)
	os.Remove(filepath.Join(dir, "started"))
	e.b.standingTick(at(t, "2026-12-01 07:45"))
	waitFor(t, "the run to start", func() bool { _, err := os.Stat(filepath.Join(dir, "started")); return err == nil })
	raw, _ := os.ReadFile(filepath.Join(dir, "pid"))
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(filepath.Join(dir, "slow")); e.b.stRuns.Wait() })
	return e, dir, pid
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited in vain for %s", what)
		}
	}
}

// auditCount is how many lines of the audit log hold text.
func auditCount(t *testing.T, e *env, text string) int {
	t.Helper()
	raw, err := os.ReadFile(e.b.cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for line := range strings.Lines(string(raw)) {
		if strings.Contains(line, text) {
			n++
		}
	}
	return n
}

// scriptRuns is how often the rule's script got the values.
func scriptRuns(dir string) int {
	raw, _ := os.ReadFile(filepath.Join(dir, "runs"))
	return strings.Count(string(raw), "run")
}

// crashed is the secret box as it is now: what an opgate that ends without stop leaves.
func crashed(e *env) blobStore {
	box := e.b.stBox.(*memBlobs)
	box.mu.Lock()
	defer box.mu.Unlock()
	return &memBlobs{m: maps.Clone(box.m)}
}

// stop during a run ends the script with its children and leaves the outcome, an audit line and a notice; the
// restarted service neither repeats nor reports it again.
func TestStopEndsAStandingRun(t *testing.T) {
	e, dir, pid := runningEnv(t)
	start := time.Now()
	e.b.stop()
	if d := time.Since(start); d > stopWait {
		t.Errorf("stop took %v", d)
	}
	if err := syscall.Kill(-pid, 0); err != syscall.ESRCH {
		t.Errorf("the script's process group after stop: %v", err)
	}
	o, out := outcome(t, e)
	if !o.Scheduled.Equal(at(t, "2026-12-01 07:45")) || o.Error != errStandingRestart.Error() || out != "" {
		t.Errorf("outcome %+v, report %q", o, out)
	}
	if n := auditCount(t, e, "failed: "+errStandingRestart.Error()); n != 1 || uses(e) != 2 {
		t.Errorf("%d audit lines, %d notices", n, uses(e))
	}
	n := restarted(t, e)
	tick(n, "2026-12-01 07:46")
	tick(n, "2026-12-01 08:30")
	if uses(n) != 0 || scriptRuns(dir) != 2 {
		t.Errorf("after the restart: %d notices, %d script runs", uses(n), scriptRuns(dir))
	}
}

// Once stop has begun, no run starts: neither from the schedule nor one queued before; the restarted service runs it.
func TestStopStartsNoStandingRun(t *testing.T) {
	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	e.b.stop()
	tick(e, "2026-12-01 07:45")
	rules, _ := e.b.standingRules(t.Context())
	e.b.runStanding(rules[0], at(t, "2026-12-01 07:45"), randomID(8))
	if o, _ := outcome(t, e); uses(e) != 1 || !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran while stopping: %+v, %d notices", o, uses(e))
	}
	n := restarted(t, e)
	tick(n, "2026-12-01 07:46")
	if o, _ := outcome(t, n); uses(n) != 1 || o.Error != "" {
		t.Fatalf("after the restart: %+v, %d notices", o, uses(n))
	}
}

// A run stopped before its script got the values runs again after the restart, once and within the catch-up time;
// later, or with the rule revoked, it is reported as not run.
func TestStopBeforeTheValuesRunsAgain(t *testing.T) {
	stopped := func(t *testing.T) *env {
		e, _ := standingEnv(t)
		log := filepath.Join(t.TempDir(), "audit.jsonl")
		e.b.audit, e.b.cfg.AuditLog = &Audit{path: log}, log
		slow := &slowStore{SecretStore: e.store, reading: make(chan struct{}), release: make(chan struct{})}
		rules, _ := e.b.standingRules(t.Context())
		e.b.stCache, e.b.stRead, e.b.stUntil = rules, true, time.Now().Add(time.Hour)
		e.b.store = slow // the first value's read hangs
		e.b.standingTick(at(t, "2026-12-01 07:45"))
		<-slow.reading
		done := make(chan struct{})
		go func() { e.b.stop(); close(done) }()
		waitFor(t, "stop to begin", func() bool { e.b.mu.Lock(); defer e.b.mu.Unlock(); return e.b.stopping })
		e.b.store = e.store
		close(slow.release)
		<-done
		if uses(e) != 0 {
			t.Fatalf("%d notices for a run that is repeated", uses(e))
		}
		return restarted(t, e)
	}
	t.Run("in time", func(t *testing.T) {
		n := stopped(t)
		tick(n, "2026-12-01 07:46")
		tick(n, "2026-12-01 07:47")
		if o, out := outcome(t, n); uses(n) != 1 || o.Error != "" || out == "" || !o.Scheduled.Equal(at(t, "2026-12-01 07:45")) {
			t.Fatalf("%+v, report %q, %d notices", o, out, uses(n))
		}
		again := restarted(t, n)
		tick(again, "2026-12-01 07:48")
		if uses(again) != 0 {
			t.Fatal("ran once more after a second restart")
		}
	})
	t.Run("too late", func(t *testing.T) {
		n := stopped(t)
		tick(n, "2026-12-01 10:00")
		tick(n, "2026-12-01 10:01")
		if o, _ := outcome(t, n); uses(n) != 1 || o.Error != errStandingMissed.Error() || auditCount(t, n, "not run: ") != 1 {
			t.Fatalf("%+v, %d notices", o, uses(n))
		}
	})
	t.Run("revoked", func(t *testing.T) {
		n := stopped(t)
		rules, _ := n.b.standingRules(t.Context())
		n.b.stBox.(*memBlobs).Save(standingRevokedBlob, []byte(`{"Ops review":"`+rules[0].version()+`"}`))
		tick(n, "2026-12-01 07:46")
		if o, _ := outcome(t, n); o.Error != errStandingMissed.Error() || auditCount(t, n, "not run: ") != 1 {
			t.Fatalf("%+v", o)
		}
	})
}

// After a crash or power cut during a run, the next start reports the run as failed, once, and doesn't repeat it.
func TestCrashDuringAStandingRunIsReported(t *testing.T) {
	e, dir, _ := runningEnv(t)
	n := restarted(t, e)
	n.b.stBox = crashed(e)
	n.store.mu.Lock()
	rules := n.store.v[standingRef]
	delete(n.store.v, standingRef) // also when the rule is gone meanwhile
	n.store.mu.Unlock()
	tick(n, "2026-12-01 07:50")
	o, out := outcome(t, n)
	if o.Error != errStandingLost.Error() || !o.Scheduled.Equal(at(t, "2026-12-01 07:45")) || o.Started.IsZero() || out != "" {
		t.Fatalf("outcome %+v, report %q", o, out)
	}
	if c := auditCount(t, n, "failed: "+errStandingLost.Error()); c != 1 || uses(n) != 1 {
		t.Fatalf("%d audit lines, %d notices", c, uses(n))
	}
	n.store.set(standingRef, rules)
	tick(n, "2026-12-01 07:51")
	next := restarted(t, n)
	tick(next, "2026-12-01 07:52")
	if uses(n) != 1 || uses(next) != 0 || scriptRuns(dir) != 2 {
		t.Fatalf("reported or run again: %d and %d notices, %d script runs", uses(n), uses(next), scriptRuns(dir))
	}
}

// An install hands the secret box over before the old build stops: what the old build reports after that isn't
// reported or run again by the new one, and no run starts in between.
func TestStandingRunAcrossAHandover(t *testing.T) {
	e, dir, _ := runningEnv(t)
	e.b.kcSnapshot = func() (map[string][]byte, error) { return crashed(e).(*memBlobs).m, nil }
	box, err := e.b.handoverSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	e.b.standingTick(at(t, "2026-12-02 07:45"))
	e.b.mu.Lock()
	last := e.b.stLast["Ops review"]
	e.b.mu.Unlock()
	if !last.Equal(at(t, "2026-12-01 07:45")) {
		t.Fatal("a run started after the handover")
	}
	e.b.stop()
	n := restarted(t, e)
	n.b.stBox = &memBlobs{m: box}
	tick(n, "2026-12-01 07:46")
	if o, _ := outcome(t, n); uses(n) != 0 || scriptRuns(dir) != 2 || o.Error != errStandingRestart.Error() {
		t.Fatalf("the new build: %+v, %d notices, %d script runs", o, uses(n), scriptRuns(dir))
	}
	e.b.stopping = false // the install failed: held runs start later
	hold := e.b.stHold
	e.b.now = func() time.Time { return hold }
	os.Remove(filepath.Join(dir, "slow"))
	tick(e, "2026-12-02 07:50")
	if scriptRuns(dir) != 3 {
		t.Fatal("no run after the hold")
	}
}
