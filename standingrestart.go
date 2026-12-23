package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"time"
)

// A standing rule's run when opgate ends (every install restarts it). stop ends the script: a run that had the values
// is reported as failed and not repeated, as it may have done half its work; one that hadn't runs again after the
// restart. The secret box holds each run from before its start until its audit line, so the next start also settles
// what a crash or power cut left behind.

// standingStartedBlob is the secret box's entry with the runs that have no audit line yet (JSON, by rule name).
const standingStartedBlob = "standing-started"

var (
	errStandingRestart = errors.New("opgate restarted during the run")
	errStandingLost    = errors.New("opgate ended during the run without stopping the script, which may have run on")
	errStandingMissed  = errors.New("opgate restarted before the script got the values, and the run can't be repeated now")
)

// handoverHold is how long no run starts after the secret box was handed to a new build: install.sh starts that build
// within seconds, and it wouldn't know of the run. If the install fails, the held runs start after this.
const handoverHold = 5 * time.Minute

// startedRun is a run without an audit line yet. ID is the one its audit line gets.
type startedRun struct {
	ID      string    `json:"id"`
	Script  string    `json:"script"`
	SHA256  string    `json:"sha256"`
	Refs    []string  `json:"refs"`
	Slot    time.Time `json:"slot"`
	Started time.Time `json:"started"`
	Values  bool      `json:"values"` // the script may have the values
}

func (s startedRun) rule(name string) standingRule {
	return standingRule{Name: name, Script: s.Script, SHA256: s.SHA256, Refs: s.Refs}
}

// queueRun registers the run of rule for slot, in the secret box too, and returns its ID. False: opgate is stopping or
// was just handed over, so the restarted service runs it. The caller ends it with working(-1).
func (b *Broker) queueRun(rule standingRule, slot time.Time) (string, bool) {
	b.stSave.Lock()
	defer b.stSave.Unlock()
	b.mu.Lock()
	if b.stopping || b.now().Before(b.stHold) {
		b.mu.Unlock()
		return "", false
	}
	b.busy++
	b.stLast[rule.Name] = slot
	last := maps.Clone(b.stLast)
	delete(b.stAgain, rule.Name)
	b.mu.Unlock()
	id := randomID(8)
	// before the scheduled time: a crash between the two repeats the run instead of losing it
	b.changeStartedLocked(func(m map[string]startedRun) bool {
		m[rule.Name] = startedRun{ID: id, Script: rule.Script, SHA256: rule.SHA256, Refs: rule.Refs, Slot: slot, Started: b.now()}
		return true
	})
	if err := b.saveLastSlots(last); err != nil { // runs anyway: a second run after a restart beats a lost one
		log.Printf("standing %s: saving the scheduled time: %v", rule.Name, err)
	}
	return id, true
}

// setValues keeps whether the run's script may have the values.
func (b *Broker) setValues(name, id string, values bool) {
	b.stSave.Lock()
	defer b.stSave.Unlock()
	b.changeStartedLocked(func(m map[string]startedRun) bool {
		s, ok := m[name]
		if !ok || s.ID != id || s.Values == values {
			return false
		}
		s.Values = values
		m[name] = s
		return true
	})
}

// forgetStarted drops a run that has its audit line.
func (b *Broker) forgetStarted(name, id string) {
	b.stSave.Lock()
	defer b.stSave.Unlock()
	b.changeStartedLocked(func(m map[string]startedRun) bool {
		if m[name].ID != id {
			return false
		}
		delete(m, name)
		return true
	})
}

// changeStartedLocked saves the started runs if change changed them (b.stSave held).
func (b *Broker) changeStartedLocked(change func(map[string]startedRun) bool) {
	b.mu.Lock()
	if b.stStarted == nil {
		b.stStarted = map[string]startedRun{}
	}
	changed := change(b.stStarted)
	raw, err := json.Marshal(b.stStarted)
	b.mu.Unlock()
	if !changed || b.stBox == nil {
		return
	}
	if err == nil {
		err = b.stBox.Save(standingStartedBlob, raw)
	}
	if err != nil {
		log.Printf("standing: saving the started runs: %v", err)
	}
}

// handoverSnapshot is the secret box for a new build. No run starts between it and the restart (handoverHold).
func (b *Broker) handoverSnapshot() (map[string][]byte, error) {
	b.stSave.Lock()
	defer b.stSave.Unlock()
	m, err := b.kcSnapshot()
	if err == nil && len(m) == 0 {
		err = errors.New("the keychain store is empty")
	}
	if err == nil {
		b.mu.Lock()
		b.stHold = b.now().Add(handoverHold)
		b.mu.Unlock()
	}
	return m, err
}

// recoverRuns settles, once, the runs an opgate before this one left in the secret box: one that may have had the
// values is reported as failed; one that hadn't is due again. A run with an audit line is settled already: a handed
// over box is from before the old build stopped. False: the box can't be read, so no rule runs yet.
func (b *Broker) recoverRuns() bool {
	b.mu.Lock()
	done := b.stRecovered
	b.mu.Unlock()
	if done {
		return true
	}
	got := map[string]startedRun{}
	if b.stBox != nil {
		raw, err := b.stBox.Load(standingStartedBlob)
		if err == nil && raw != nil {
			err = json.Unmarshal(raw, &got)
		}
		if err != nil {
			log.Printf("standing: reading the started runs: %v", err)
			return false
		}
	}
	logged := map[string]bool{}
	if len(got) > 0 {
		var err error
		if logged, err = b.audit.ids(); err != nil {
			log.Printf("standing: reading the audit log: %v", err)
			return false
		}
	}
	settled, lost := map[string]string{}, map[string]startedRun{}
	b.mu.Lock()
	b.stRecovered, b.stStarted, b.stAgain = true, got, map[string]bool{}
	for name, s := range got {
		switch {
		case logged[s.ID]:
			settled[name] = s.ID
		case s.Values:
			lost[name] = s
		default:
			b.stAgain[name] = true
			if b.stLast[name].Equal(s.Slot) {
				delete(b.stLast, name)
			}
		}
	}
	b.mu.Unlock()
	for name, id := range settled {
		b.forgetStarted(name, id)
	}
	for name, s := range lost {
		b.reportLeft(name, s, true, errStandingLost)
	}
	return true
}

// reportMissed reports the runs that were to run again after a restart but can't: their time has passed, or the rule
// was changed, deleted or revoked.
func (b *Broker) reportMissed(rules []standingRule, now time.Time) {
	missed := map[string]startedRun{}
	b.mu.Lock()
	for name := range b.stAgain {
		missed[name] = b.stStarted[name]
	}
	for _, r := range rules {
		s, ok := missed[r.Name]
		if slot, due := r.sched.due(now.Local()); ok && due && slot.Equal(s.Slot) && !b.ruleRevokedLocked(r) {
			delete(missed, r.Name)
		}
	}
	for name, s := range missed {
		delete(b.stAgain, name)
		b.stLast[name] = s.Slot
	}
	b.mu.Unlock()
	for name, s := range missed {
		b.reportLeft(name, s, false, errStandingMissed)
	}
}

// reportLeft writes the outcome of a run that an opgate before this one started, and audits and notifies it.
func (b *Broker) reportLeft(name string, s startedRun, delivered bool, err error) {
	b.working(1)
	defer b.working(-1)
	rule := s.rule(name)
	o := standingOutcome{Rule: name, Script: s.Script, SHA256: s.SHA256, Scheduled: s.Slot, Started: s.Started,
		Exit: -1, Output: filepath.Join(b.stDir, rule.slug()+".out")}
	b.endOutcome(rule, &o, err)
	b.reportRun(rule, s.ID, delivered, o)
}

// ids is every request and run ID in the log.
func (a *Audit) ids() (map[string]bool, error) {
	ids := map[string]bool{}
	if a == nil || a.path == "" {
		return ids, nil
	}
	f, err := os.Open(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return ids, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	defer f.Close()
	for line := range auditLines(f) {
		var l struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(line, &l) == nil {
			ids[l.ID] = true
		}
	}
	return ids, nil
}
