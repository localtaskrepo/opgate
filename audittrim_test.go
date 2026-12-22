package main

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const oneDay = 24 * time.Hour

func keyUse(now time.Time, ago time.Duration, id, ref, by string) string {
	return logLine(now, logEntry{ago: ago, id: id, event: "key-used", kind: KindSSH, ref: ref, by: by})
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// hookedTrimFile calls before ahead of every write, sync and close; its error fails that step.
type hookedTrimFile struct {
	trimFile
	before func(step string) error
}

func (f hookedTrimFile) Write(p []byte) (int, error) {
	if err := f.before("write"); err != nil {
		n, _ := f.trimFile.Write(p[:len(p)/2]) // a full disk takes part of it
		return n, err
	}
	return f.trimFile.Write(p)
}

func (f hookedTrimFile) Sync() error {
	return errors.Join(f.before("sync"), f.trimFile.Sync())
}

func hooked(before func(step string) error) func(string) (trimFile, error) {
	return func(path string) (trimFile, error) {
		f, err := createTrimFile(path)
		return hookedTrimFile{f, before}, err
	}
}

func TestTrimRemovesOnlyOldKeyUses(t *testing.T) {
	const router, build, retired = "op://Agents/router key/private key", "op://Agents/build key/private key", "op://Agents/retired key/private key"
	now := time.Now().Truncate(time.Second)
	type entry struct {
		line string
		keep bool
	}
	var log []entry
	for _, event := range []string{"asked", "approved", "denied", "expired", "error", "granted", "key-refused", "revoked", "routed", "proxied"} {
		log = append(log, entry{logLine(now, logEntry{ago: 400 * oneDay, id: event, event: event, kind: KindSSH, ref: router}), true})
	}
	log = append(log,
		entry{keyUse(now, 300*oneDay, "r1", router, KeyAutoload), false},
		entry{keyUse(now, 300*oneDay, "r2", router, KeyApproval), false},
		entry{keyUse(now, 300*oneDay, "r3", router, ""), false},
		entry{keyUse(now, 300*oneDay, "own1", "1Password: owner", "1password"), false},
		entry{keyUse(now, 299*oneDay, "own2", "1Password: owner", "1password"), true},
		entry{keyUse(now, 200*oneDay, "old1", retired, KeyAutoload), false},
		entry{keyUse(now, 190*oneDay, "old2", retired, KeyAutoload), true},
		entry{keyUse(now, 195*oneDay, "old3", "op://agents/Retired-Key/other", KeyAutoload), false}, // the same item; out of order
		entry{keyUse(now, 90*oneDay+time.Second, "b1", build, KeyAutoload), false},
		entry{keyUse(now, 90*oneDay, "b2", build, KeyAutoload), true},
		entry{"\n", true},
		entry{"not json \"key-used\"\n", true},
		entry{`{"event":"key-used","refs":["` + router + `"]}` + "\n", true},
		entry{keyUse(now, time.Hour, "r4", router, KeyAutoload), true},
		entry{strings.TrimSuffix(keyUse(now, 300*oneDay, "unfinished", router, KeyAutoload), "\n"), true},
	)
	e := overviewEnv(t)
	path := e.b.cfg.AuditLog
	var all, want string
	removed := 0
	for _, l := range log {
		all += l.line
		if l.keep {
			want += l.line
		} else {
			removed++
		}
	}
	appendLog(t, e, all)
	uses := auditUses(path, now)
	n, err := e.b.audit.trim(now, createTrimFile)
	if err != nil || n != removed {
		t.Errorf("removed %d (%v), want %d", n, err, removed)
	}
	if got := readLog(t, path); got != want {
		t.Errorf("the log is\n%s\nwant\n%s", got, want)
	}
	if got := auditUses(path, now); !reflect.DeepEqual(got, uses) {
		t.Errorf("opgate creds sees %v, before the trim %v", got, uses)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}

	n, err = e.b.audit.trim(now, func(string) (trimFile, error) {
		t.Error("wrote a new log with nothing to remove")
		return nil, errors.New("not needed")
	})
	if n != 0 || err != nil {
		t.Errorf("a second trim removed %d, %v", n, err)
	}
}

func TestTrimWithoutALog(t *testing.T) {
	e := overviewEnv(t)
	if n, err := e.b.audit.trim(time.Now(), createTrimFile); n != 0 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
}

// Whatever step fails, and at every step before the switch (where a crash could hit), the whole old log is in place.
func TestTrimFailureLosesNoLine(t *testing.T) {
	now := time.Now()
	full := errors.New("no space left on device")
	for failAt := 1; ; failAt++ {
		e := overviewEnv(t)
		path := e.b.cfg.AuditLog
		appendLog(t, e, strings.Repeat(keyUse(now, 100*oneDay, "use", "op://Agents/router key/private key", KeyAutoload), 3)+
			strings.Repeat(logLine(now, logEntry{ago: 100 * oneDay, id: "kept", event: "granted"}), 5000)) // more than one write
		var steps []string
		n, err := e.b.audit.trim(now, hooked(func(step string) error {
			steps = append(steps, step)
			if len(steps) == 1 {
				e.b.audit.Log(&Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/New/x"}}, ID: "during"}, "granted", "", "")
			}
			if got := strings.Count(readLog(t, path), "\n"); got != 5004 {
				t.Errorf("%d lines in the log at step %d (%s), want 5004", got, len(steps), step)
			}
			if len(steps) == failAt {
				return full
			}
			return nil
		}))
		if len(steps) < failAt { // every step has failed once
			if failAt < 5 || err != nil || n != 2 {
				t.Errorf("steps %v, removed %d, %v", steps, n, err)
			}
			return
		}
		if !errors.Is(err, full) || n != 0 {
			t.Errorf("step %d (%s) failed: removed %d, %v", failAt, steps[failAt-1], n, err)
		}
		if got := strings.Count(readLog(t, path), "\n"); got != 5004 {
			t.Errorf("%d lines after step %d failed, want 5004", got, failAt)
		}
		if _, err := os.Stat(path + ".trim"); !os.IsNotExist(err) {
			t.Errorf("the unfinished log is still there: %v", err)
		}
	}
}

func TestTrimReadErrorIsNotTheEnd(t *testing.T) {
	line := keyUse(time.Now(), 100*oneDay, "use", "op://Agents/router key/private key", KeyAutoload)
	broken := errors.New("input/output error")
	if _, err := oldKeyUses(iotest.TimeoutReader(strings.NewReader(strings.Repeat(line, 1000))), time.Now()); !errors.Is(err, iotest.ErrTimeout) {
		t.Errorf("a read that failed halfway: %v", err)
	}
	if err := eachRawLine(iotest.ErrReader(broken), func(int, []byte) error { return nil }); !errors.Is(err, broken) {
		t.Errorf("a read that failed: %v", err)
	}
}

func TestTrimOverwritesWhatACrashLeft(t *testing.T) {
	e := overviewEnv(t)
	now := time.Now()
	const ref = "op://Agents/router key/private key"
	last := keyUse(now, time.Hour, "new", ref, KeyAutoload)
	appendLog(t, e, keyUse(now, 100*oneDay, "old", ref, KeyAutoload)+last)
	if err := os.WriteFile(e.b.cfg.AuditLog+".trim", []byte(strings.Repeat("half a log\n", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.b.audit.trim(now, createTrimFile); err != nil {
		t.Fatal(err)
	}
	if got := readLog(t, e.b.cfg.AuditLog); got != last {
		t.Errorf("the log is %q", got)
	}
}

func TestTrimLeavesALogReplacedMeanwhile(t *testing.T) {
	e := overviewEnv(t)
	now := time.Now()
	const ref = "op://Agents/router key/private key"
	appendLog(t, e, strings.Repeat(keyUse(now, 100*oneDay, "old", ref, KeyAutoload), 3))
	_, err := e.b.audit.trim(now, hooked(func(string) error {
		return errors.Join(os.WriteFile(e.b.cfg.AuditLog+".other", []byte("another\n"), 0o600),
			os.Rename(e.b.cfg.AuditLog+".other", e.b.cfg.AuditLog))
	}))
	if got := readLog(t, e.b.cfg.AuditLog); err == nil || got != "another\n" {
		t.Errorf("the log is %q, %v", got, err)
	}
}

// The pages show the same before and after, without the removed key uses, and keep the lines written meanwhile.
func TestAuditViewAfterATrim(t *testing.T) {
	e := overviewEnv(t)
	now := time.Now()
	const router = "op://Agents/router key/private key"
	appendLog(t, e, logLine(now, logEntry{ago: 120 * oneDay, id: "a", event: "asked", kind: KindSSH, ref: router, reason: "restart"})+
		logLine(now, logEntry{ago: 120 * oneDay, id: "a", event: "approved", kind: KindSSH, ref: router, by: "phone"}))
	for i := range 40 {
		appendLog(t, e, keyUse(now, 100*oneDay, fmt.Sprint("old", i), router, KeyApproval))
	}
	appendLog(t, e, keyUse(now, oneDay, "recent", router, KeyApproval)+
		logLine(now, logEntry{ago: time.Hour, id: "open", event: "asked"}))
	want := slices.DeleteFunc(e.b.history(1000), func(it HistItem) bool { return strings.HasPrefix(it.ID, "old") })
	st, attn := e.b.auditFacts(now, nil)

	written := 0
	n, err := e.b.audit.trim(now, hooked(func(string) error {
		if written == 0 {
			appendLog(t, e, logLine(now, logEntry{id: "during", event: "granted"}))
			e.b.history(1000)
		}
		written++
		return nil
	}))
	if err != nil || n != 40 {
		t.Fatalf("removed %d, %v", n, err)
	}
	got := e.b.history(1000)
	if len(got) == 0 || got[0].ID != "during" {
		t.Fatalf("the line written during the trim isn't shown: %+v", got)
	}
	if !reflect.DeepEqual(got[1:], want) {
		t.Errorf("history\n got %+v\nwant %+v", got[1:], want)
	}
	sameAsFullRead(t, e, now, "after the trim")
	after, attnAfter := e.b.auditFacts(now, nil)
	if after.KeyUses != st.KeyUses || after.Denied != st.Denied || !reflect.DeepEqual(attnAfter, attn) {
		t.Errorf("numbers %+v, before %+v", after, st)
	}
	e.b.audit.Log(&Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/New/x"}}, ID: "next"}, "granted", "", "")
	if got := e.b.history(1); got[0].ID != "next" {
		t.Errorf("then shows %+v", got[0])
	}
}
