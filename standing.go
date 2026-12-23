package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A standing rule is the owner's approval, given once, for opgate itself to run one script on a schedule with named
// secrets (a scheduled job that runs while the owner sleeps). Rules live in the control item's field "standing",
// which only the owner can edit, as a JSON list:
//
//	[{"name": "Ops review", "script": "/abs/path/ops-review.sh", "sha256": "<hex of the file>",
//	  "refs": ["op://Agents/Ops token/client id", "op://Agents/Ops token/credential"], "at": "Mon-Fri 07:45"}]
//
// At the rule's time (or up to two hours later, if the Mac was asleep) the service checks the file against the hash,
// passes the checked bytes through a pipe to the interpreter its #! line names (in /bin or /usr/bin), with no
// arguments, a fixed environment and the values on stdin (one line each, in the rule's order). It writes the run's
// outcome to <name>.json in the standing folder, and its stdout to <name>.out only when the run worked (exit 0, no
// error); any other outcome removes <name>.out.
// No agent can start a run or get the values: a request never matches a rule. Every run is audited and notified;
// Revoke on its page stops a run in progress (or one about to start) and pauses the rule, also across restarts, until
// the owner changes it in the field; to end it for good, the owner deletes it from the field. Changing the script
// changes its hash: the run is refused.
type standingRule struct {
	Name   string   `json:"name"`
	Script string   `json:"script"`
	SHA256 string   `json:"sha256"`
	Refs   []string `json:"refs"`
	At     string   `json:"at"`

	sched *schedule
	read  uint64 // the read of the field this rule came from (Broker.stReads)
}

// schedule is a weekly run time in the Mac's local time: days (Sunday = 0) and minutes since midnight, or with
// hourly, the minute past each hour.
type schedule struct {
	days   [7]bool
	at     int
	hourly bool
}

var weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// standingCatchUp is how late a run may start (the Mac was asleep or opgate not running at the rule's time).
const standingCatchUp = 2 * time.Hour

// parseSchedule reads "Mon-Fri 07:45", "Sat,Sun 10:00" or "07:45" (every day), and hourly: ":15" (minute 15 of
// every hour), "Mon-Fri :15" or "hourly" (same as ":00").
func parseSchedule(s string) (*schedule, error) {
	f := strings.Fields(s)
	if len(f) == 0 || len(f) > 2 {
		return nil, fmt.Errorf("at %q: want \"Mon-Fri 07:45\" or \":15\" (every hour)", s)
	}
	sc := &schedule{}
	if len(f) == 1 {
		for i := range sc.days {
			sc.days[i] = true
		}
	} else {
		for _, part := range strings.Split(strings.ToLower(f[0]), ",") {
			a, b, isRange := strings.Cut(part, "-")
			i, j := slices.Index(weekdays, a), slices.Index(weekdays, b)
			if !isRange {
				j = i
			}
			if i < 0 || j < 0 {
				return nil, fmt.Errorf("at %q: unknown day in %q (Mon, Tue, ...)", s, part)
			}
			for d := i; ; d = (d + 1) % 7 {
				sc.days[d] = true
				if d == j {
					break
				}
			}
		}
	}
	tm := f[len(f)-1]
	if strings.EqualFold(tm, "hourly") {
		tm = ":00"
	}
	if m, ok := strings.CutPrefix(tm, ":"); ok {
		if len(m) != 2 || m[0] < '0' || m[0] > '5' || m[1] < '0' || m[1] > '9' {
			return nil, fmt.Errorf("at %q: not a minute: %q (:MM, every hour)", s, tm)
		}
		sc.at, sc.hourly = int(m[0]-'0')*10+int(m[1]-'0'), true
		return sc, nil
	}
	t, err := time.Parse("15:04", tm)
	if err != nil {
		return nil, fmt.Errorf("at %q: not a time: %q (HH:MM, or :MM for every hour)", s, tm)
	}
	sc.at = t.Hour()*60 + t.Minute()
	return sc, nil
}

// due returns the scheduled time a run at now belongs to, in now's location: the latest one at or before now
// (before today's time, yesterday's), if its day is a run day and now is at most standingCatchUp after it. Hourly,
// the latest one at or before now (a missed hour is not run again), if its day is a run day; counted from the start
// of now's hour, not from the wall clock, so each of the two hours with the same clock time when clocks go back has
// its own run.
func (sc *schedule) due(now time.Time) (time.Time, bool) {
	if sc.hourly {
		into := time.Duration(now.Minute())*time.Minute + time.Duration(now.Second())*time.Second +
			time.Duration(now.Nanosecond())
		slot := now.Add(time.Duration(sc.at)*time.Minute - into)
		if now.Before(slot) {
			slot = slot.Add(-time.Hour)
		}
		return slot, sc.days[slot.Weekday()]
	}
	y, m, d := now.Date()
	day := now.Weekday()
	slot := time.Date(y, m, d, sc.at/60, sc.at%60, 0, 0, now.Location())
	if now.Before(slot) {
		day = (day + 6) % 7
		slot = time.Date(y, m, d-1, sc.at/60, sc.at%60, 0, 0, now.Location())
	}
	if !sc.days[day] || now.Sub(slot) > standingCatchUp {
		return time.Time{}, false
	}
	return slot, true
}

// parseStanding reads the control item's field. A rule that doesn't check out is left out (and reported), the rest
// still apply.
func parseStanding(raw string) ([]standingRule, []error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var list []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, []error{fmt.Errorf("standing field is not a JSON list: %w", err)}
	}
	var rules []standingRule
	var errs []error
	for i, m := range list {
		var r standingRule
		err := json.Unmarshal(m, &r)
		if err == nil {
			err = r.check()
		}
		if err == nil && slices.ContainsFunc(rules, func(o standingRule) bool { return o.slug() == r.slug() }) {
			err = errors.New("the name is used twice (letters and digits, ignoring case)")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("standing rule %d (%q): %w", i+1, r.Name, err))
			continue
		}
		rules = append(rules, r)
	}
	return rules, errs
}

func (r *standingRule) check() error {
	r.SHA256 = strings.ToLower(strings.TrimSpace(r.SHA256))
	switch b, err := hex.DecodeString(r.SHA256); {
	case strings.TrimSpace(r.Name) == "":
		return errors.New("no name")
	case strings.ContainsAny(r.Name, ";\r\n"):
		return errors.New("the name can't hold ; or a line break (the audit log separates the outcome with ;)")
	case !filepath.IsAbs(r.Script) || filepath.Clean(r.Script) != r.Script:
		return errors.New("script must be an absolute, clean path")
	case err != nil || len(b) != 32:
		return errors.New("sha256 must be the script's SHA-256 in hex (shasum -a 256 <script>)")
	case r.slug() == "":
		return errors.New("the name needs a letter or digit")
	case len(r.Refs) == 0 || len(r.Refs) > 8:
		return errors.New("name 1 to 8 references")
	}
	for _, ref := range r.Refs {
		if !strings.HasPrefix(ref, "op://") {
			return fmt.Errorf("not a 1Password reference: %q", ref)
		}
	}
	sc, err := parseSchedule(r.At)
	if err != nil {
		return err
	}
	r.sched = sc
	return nil
}

// describe is one line for `opgate status`, `opgate guide` and `opgate creds`.
func (r standingRule) describe(dir string) string {
	when := "local time"
	if r.sched != nil && r.sched.hourly {
		when += ", every hour"
	}
	return fmt.Sprintf("%s: opgate runs %s (sha256 %s…) %s (%s) with %s; outcome %s, report %s", r.Name,
		r.Script, r.SHA256[:12], r.At, when, strings.Join(r.Refs, ", "), filepath.Join(dir, r.slug()+".json"),
		filepath.Join(dir, r.slug()+".out"))
}

// slug is the rule's file name in the standing folder.
func (r standingRule) slug() string {
	return strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(r.Name), "-"), "-")
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// controlRetry is how long a failed read of an optional control item field stands before 1Password is asked again.
const controlRetry = time.Minute

// controlRetryAt is when a field whose read just failed is read again.
func (b *Broker) controlRetryAt() time.Time { return b.now().Add(min(controlRetry, b.stCacheFor)) }

// readControlField reads an optional field of the control item. A missing field is not an error: found is false. A
// failed read is logged.
func (b *Broker) readControlField(ctx context.Context, field string) (raw string, found bool, err error) {
	raw, err = b.store.Resolve(ctx, b.cfg.ControlItem+"/"+field)
	var missing noField
	if errors.As(err, &missing) {
		return "", false, nil
	}
	if err != nil {
		log.Printf("%s: can't read the field: %v", field, err)
		return "", false, fmt.Errorf("can't read the %s field: %w", field, err)
	}
	return raw, true, nil
}

// standingRules reads the rules from the control item, cached like the passkeys (each look at them would otherwise
// cost a 1Password read). A missing field means no rules. A failed read gives no rules and its error, until the next
// read after controlRetry.
func (b *Broker) standingRules(ctx context.Context) ([]standingRule, []error) {
	b.stMu.Lock()
	defer b.stMu.Unlock()
	if b.stRead && timeLeft(b.now(), b.stUntil) > 0 {
		if b.stFailed != nil {
			return nil, []error{b.stFailed}
		}
		return b.stCache, b.stErrs
	}
	raw, found, err := b.readControlField(ctx, "standing")
	if err != nil { // stCache stays for ruleVersionNow; without names, no revoke is retired
		b.stFailed, b.stNames, b.stRead, b.stUntil = err, nil, true, b.controlRetryAt()
		return nil, []error{err}
	}
	b.cacheStandingLocked(raw, found)
	return b.stCache, b.stErrs
}

// cacheStandingLocked keeps what a read of the field gave (b.stMu held); a missing field (found false) means no rules.
func (b *Broker) cacheStandingLocked(raw string, found bool) {
	var rules []standingRule
	var errs []error
	var names map[string]bool
	if found {
		rules, errs = parseStanding(raw)
		names = fieldNames(raw)
	}
	for _, e := range errs {
		log.Printf("standing: %v", e)
	}
	b.stReads++
	for i := range rules {
		rules[i].read = b.stReads
	}
	b.stCache, b.stErrs, b.stNames, b.stRead, b.stUntil = rules, errs, names, true, b.now().Add(b.stCacheFor)
	b.stFailed = nil
}

// ruleVersionNow is the version of the rule in the control item, read now rather than from the cache: Revoke pauses
// the rule as the owner last changed it, also before that change first ran. If the read fails or the field is
// missing, the rules last read answer; "" when neither has the rule. Also says which read of the field the answer
// came from.
func (b *Broker) ruleVersionNow(name string) (string, uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	b.stMu.Lock()
	defer b.stMu.Unlock()
	if raw, found, _ := b.readControlField(ctx, "standing"); found { // a failed read is logged there
		b.cacheStandingLocked(raw, true)
	}
	for _, r := range b.stCache {
		if r.Name == name {
			return r.version(), b.stReads
		}
	}
	return "", b.stReads
}

// fieldNames is every rule name in the field, also of rules left out, or nil when the field isn't a JSON list.
func fieldNames(raw string) map[string]bool {
	names := map[string]bool{}
	if strings.TrimSpace(raw) == "" {
		return names
	}
	var list []json.RawMessage
	if json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	for _, m := range list {
		var r struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(m, &r) == nil {
			names[r.Name] = true
		}
	}
	return names
}

// forgetStanding makes the next look at the rules read the control item again (`opgate reload`).
func (b *Broker) forgetStanding() {
	b.stMu.Lock()
	b.stRead = false
	b.stMu.Unlock()
}

// standingLoop runs the rules when they are due, for as long as the service runs.
func (b *Broker) standingLoop() {
	for {
		b.standingTick(b.now())
		time.Sleep(30 * time.Second)
	}
}

// standingTick starts the runs due at now: each rule once per scheduled time, also across restarts. The scheduled
// time each rule last ran for is kept in the secret box, not in the standing folder: any process of the user can
// write that folder, and an outcome file naming the coming time would otherwise skip the run.
func (b *Broker) standingTick(now time.Time) {
	if b.stDir == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	rules, _ := b.standingRules(ctx)
	cancel()
	revokedErr := b.loadRevokedRules()
	if revokedErr == nil {
		b.retireRevokes()
	}
	defer func() {
		if err := b.saveRevokedRules(); err != nil { // a changed or deleted rule is no longer revoked
			log.Printf("standing: %v", err)
		}
	}()
	b.stMu.Lock()
	failed := b.stFailed
	b.stMu.Unlock()
	if failed != nil || revokedErr != nil || !b.loadLastSlots() || !b.recoverRuns() {
		return
	}
	b.reportMissed(rules, now)
	for _, rule := range rules {
		slot, ok := rule.sched.due(now.Local())
		if !ok {
			continue
		}
		b.mu.Lock()
		skip := b.ruleRevokedLocked(rule) || b.stLast[rule.Name].Equal(slot)
		b.mu.Unlock()
		if skip {
			continue
		}
		if err := b.standingBoxErr(); err != nil { // read again for each run: the box may have locked since
			log.Printf("standing %s: not run: %v", rule.Name, err)
			continue
		}
		id, ok := b.queueRun(rule, slot)
		if !ok {
			return
		}
		b.stRuns.Add(1)
		go func() {
			defer b.stRuns.Done()
			defer b.working(-1)
			b.runStanding(rule, slot, id)
		}()
	}
}

// standingLastBlob is the secret box's entry with the scheduled time each rule last ran for (JSON, by rule name).
const standingLastBlob = "standing-last"

// loadLastSlots reads the scheduled times from the secret box once. It reports false while the box can't be read: the
// run waits for the next tick rather than run twice.
func (b *Broker) loadLastSlots() bool {
	b.mu.Lock()
	loaded := b.stLast != nil
	b.mu.Unlock()
	if loaded {
		return true
	}
	last := map[string]time.Time{}
	if b.stBox != nil {
		raw, err := b.stBox.Load(standingLastBlob)
		if err == nil && raw != nil {
			err = json.Unmarshal(raw, &last)
		}
		if err != nil {
			log.Printf("standing: reading the last scheduled times: %v", err)
			return false
		}
	}
	b.mu.Lock()
	if b.stLast == nil {
		b.stLast = last
	}
	b.mu.Unlock()
	return true
}

func (b *Broker) saveLastSlots(last map[string]time.Time) error {
	if b.stBox == nil {
		return nil
	}
	raw, err := json.Marshal(last)
	if err != nil {
		return err
	}
	return b.stBox.Save(standingLastBlob, raw)
}

// standingOutcome is <name>.json: how the last run went (no values). It is for agents and tools, which can write it
// too; the owner's record of a run is its notice and page.
type standingOutcome struct {
	Rule      string    `json:"rule"`
	Script    string    `json:"script"`
	SHA256    string    `json:"sha256"`
	Scheduled time.Time `json:"scheduled"`
	Started   time.Time `json:"started"`
	Finished  time.Time `json:"finished"`
	Exit      int       `json:"exit"`            // the script's exit status; -1: it didn't run or was killed
	Error     string    `json:"error,omitempty"` // why it failed
	Output    string    `json:"output"`          // the file with its stdout; stderr is discarded, as it may echo a value
}

// A standing run's outcome (Activity.Outcome).
const (
	standingRan    = "ran"     // the script got the values and worked
	standingFailed = "failed"  // the script got the values and failed
	standingNotRun = "not run" // the values never reached the script
)

// standingDone says each outcome on the phone (activity page, revoke notice).
var standingDone = map[string]string{standingRan: "Ran with the values", standingFailed: "Failed after getting the values",
	standingNotRun: "Didn't start, no values read"}

const (
	standingTimeout   = 15 * time.Minute
	standingMaxOutput = 8 << 20
)

// standingPath is the PATH a run gets: only the system's folders, which agents can't write (Homebrew's can be).
const standingPath = "/usr/bin:/bin:/usr/sbin:/sbin"

// errStandingRevoked stops a run whose rule the owner revoked on the phone (Revoke waits for it to end).
var errStandingRevoked = errors.New("revoked on the phone")

// standingRun is a run in progress, so Revoke can stop it and wait until it has ended.
type standingRun struct {
	stop context.CancelCauseFunc
	done chan struct{}
}

// startRun registers a run of rule, unless the rule is revoked or opgate is stopping (the context's cause): Revoke and
// stop set their flag and stop the registered run under the same lock, so no run gets the values after they return.
func (b *Broker) startRun(rule standingRule) (context.Context, *standingRun, bool) {
	ctx, stop := context.WithCancelCause(context.Background())
	run := &standingRun{stop: stop, done: make(chan struct{})}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stVersion == nil {
		b.stVersion = map[string]string{}
	}
	b.stVersion[rule.Name] = rule.version()
	if b.ruleRevokedLocked(rule) {
		stop(errStandingRevoked)
		return ctx, run, false
	}
	if b.stopping {
		stop(errStandingRestart)
		return ctx, run, false
	}
	if b.stActive == nil {
		b.stActive = map[string]*standingRun{}
	}
	b.stActive[rule.Name] = run
	return ctx, run, true
}

// version tells one approval of a rule from the next: the owner changing any of its fields restores a revoked rule.
func (r standingRule) version() string {
	h := sha256.Sum256([]byte(strings.Join(append([]string{r.Script, r.SHA256, r.At}, r.Refs...), "\x00")))
	return hex.EncodeToString(h[:])
}

// standingRevokedBlob is the secret box's entry with the revoked rules (JSON, name -> the version revoked). Not in
// the standing folder: any process of the user can write that folder, and deleting a file there would resume a rule.
const standingRevokedBlob = "standing-revoked"

// ruleRevokedLocked says whether the owner revoked this version of the rule (b.mu held). A changed rule is no longer
// revoked; standingTick saves that. Only a rule read from the field at or after the read the revoke's version came
// from ends it: a tick holding older cached rules, or one running while Revoke still reads the field, doesn't.
func (b *Broker) ruleRevokedLocked(rule standingRule) bool {
	v, ok := b.revokedRules[rule.Name]
	if ok && v != rule.version() && rule.read >= b.revokedAt[rule.Name] {
		delete(b.revokedRules, rule.Name)
		delete(b.revokedAt, rule.Name)
		b.revokedDirty = true
		return false
	}
	return ok
}

// revokePending marks a revoke whose version Revoke is still reading from the field: no rule ends it meanwhile.
const revokePending = ^uint64(0)

// revokeRuleLocked pauses this version of the rule, read from the field at read, or the one that last ran when that
// isn't known (b.mu held); saveRevokedRules keeps it.
func (b *Broker) revokeRuleLocked(name, version string, read uint64) {
	if version == "" {
		version = b.stVersion[name]
	}
	if b.revokedAt == nil {
		b.revokedAt = map[string]uint64{}
	}
	b.revokedRules[name], b.revokedAt[name] = version, read
	b.revokedDirty = true
}

// retireRevokes forgets the revokes of rules the owner deleted from the field, so a rule added again under the same
// name runs. Only after the field was read: a failed read must not end a revoke.
func (b *Broker) retireRevokes() {
	b.stMu.Lock()
	names := b.stNames
	b.stMu.Unlock()
	if names == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for name := range b.revokedRules {
		if !names[name] {
			delete(b.revokedRules, name)
			delete(b.revokedAt, name)
			b.revokedDirty = true
		}
	}
}

// standingBoxErr says why no standing rule runs now: the secret box, which holds the revokes and the last scheduled
// times, can't be read. It reads the box each time; a read that worked before says nothing about now.
func (b *Broker) standingBoxErr() error {
	if err := b.loadRevokedRules(); err != nil {
		return err
	}
	if b.stBox == nil {
		return nil
	}
	if _, err := b.stBox.Load(standingRevokedBlob); err != nil {
		return fmt.Errorf("the secret box can't be read: %w", err)
	}
	return nil
}

// revokeUnkeptLocked says why the rule's revoke isn't in the secret box ("" when it is, or the rule isn't revoked):
// such a revoke holds until opgate restarts only (b.mu held). The tick saves it again; once that works, it is kept.
func (b *Broker) revokeUnkeptLocked(name string) string {
	v, ok := b.revokedRules[name]
	if !ok {
		return ""
	}
	if kv, kept := b.revokedKept[name]; kept && kv == v {
		return ""
	}
	if b.revokedErr != "" {
		return b.revokedErr
	}
	return "not saved yet"
}

// loadRevokedRules reads the revoked rules from the secret box once. While the box can't be read, no rule runs: a
// revoked one might.
func (b *Broker) loadRevokedRules() error {
	b.mu.Lock()
	loaded := b.revokedRead
	b.mu.Unlock()
	if loaded {
		return nil
	}
	got := map[string]string{}
	if b.stBox != nil {
		raw, err := b.stBox.Load(standingRevokedBlob)
		if err == nil && raw != nil {
			err = json.Unmarshal(raw, &got)
		}
		if err != nil {
			return fmt.Errorf("reading the revoked standing rules: %w", err)
		}
	}
	b.mu.Lock()
	if !b.revokedRead {
		b.revokedKept = maps.Clone(got)
		maps.Copy(got, b.revokedRules) // a revoke since keeps its version
		b.revokedRules, b.revokedRead = got, true
	}
	b.mu.Unlock()
	return nil
}

// saveRevokedRules writes the revoked rules to the secret box if they changed. Saves are one at a time, each with the
// state at its start, so the last one written is the newest.
func (b *Broker) saveRevokedRules() error {
	b.revokedSave.Lock()
	defer b.revokedSave.Unlock()
	b.mu.Lock()
	dirty, rules := b.revokedDirty && b.revokedRead, maps.Clone(b.revokedRules)
	b.revokedDirty = false
	same := maps.Equal(rules, b.revokedKept)
	b.mu.Unlock()
	if !dirty || same || b.stBox == nil {
		return nil
	}
	raw, err := json.Marshal(rules)
	if err == nil {
		err = b.stBox.Save(standingRevokedBlob, raw)
	}
	defer b.changes.publish() // open pages say whether the revoke is kept; runs after the unlock below
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil {
		b.revokedDirty = true
		err = fmt.Errorf("saving the revoked standing rules: %w", err)
		b.revokedErr = err.Error()
		return err
	}
	b.revokedKept, b.revokedErr = rules, ""
	return nil
}

func (b *Broker) endRun(rule standingRule, run *standingRun) {
	b.mu.Lock()
	if b.stActive[rule.Name] == run {
		delete(b.stActive, rule.Name)
	}
	b.mu.Unlock()
	run.stop(nil)
	close(run.done)
}

// stopRun stops the rule's run in progress, if any, and waits until it has ended and removed its report.
func (b *Broker) stopRun(run *standingRun) {
	if run != nil {
		run.stop(errStandingRevoked)
		<-run.done
	}
}

// runStanding runs rule's script for the scheduled time slot, writes its output and outcome, and audits (as id) and
// notifies the run. One that stop ended before the script got the values stays in the secret box to run again.
func (b *Broker) runStanding(rule standingRule, slot time.Time, id string) {
	o := standingOutcome{Rule: rule.Name, Script: rule.Script, SHA256: rule.SHA256, Scheduled: slot, Started: b.now(),
		Exit: -1, Output: filepath.Join(b.stDir, rule.slug()+".out")}
	ctx, run, ok := b.startRun(rule)
	delivered, err := false, context.Cause(ctx)
	if ok {
		delivered, err = b.execStanding(ctx, rule, id, &o)
	}
	again := !delivered && errors.Is(err, errStandingRestart)
	if again {
		b.setValues(rule.Name, id, false)
		log.Printf("standing %s: stopped before the script got the values; runs again after the restart", rule.Name)
	} else {
		b.endOutcome(rule, &o, err)
	}
	if ok {
		b.endRun(rule, run)
	}
	if !again {
		b.reportRun(rule, id, delivered, o)
	}
}

// endOutcome writes the outcome of a run that ended with err.
func (b *Broker) endOutcome(rule standingRule, o *standingOutcome, err error) {
	o.Finished = b.now()
	if err != nil {
		o.Error = err.Error()
		_ = os.Remove(o.Output) // agents find a report only after a run that worked
	}
	if err := writeOutcome(b.stDir, rule.slug()+".json", *o); err != nil {
		log.Printf("standing %s: %v", rule.Name, err)
	}
}

// reportRun audits and notifies a run that ended; delivered: its script got the values.
func (b *Broker) reportRun(rule standingRule, id string, delivered bool, o standingOutcome) {
	r := &Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: rule.Refs, Reason: "standing rule " + rule.Name},
		ID: id, Caller: []string{"opgate (standing rule)", rule.Script}}
	// the audit tells the three apart: ran fine, ran with the values and failed, never got the values
	what, event, outcome := "ran, exit "+strconv.Itoa(o.Exit), "granted", standingRan
	switch {
	case !delivered:
		what, event, outcome = "not run: "+o.Error, "error", standingNotRun
	case o.Error != "":
		what, outcome = "failed: "+o.Error, standingFailed
	}
	detail := "standing rule: " + rule.Name
	if o.Error != "" {
		detail += "; " + what
	}
	b.audit.Log(r, event, "standing", detail)
	b.forgetStarted(rule.Name, id)
	// one activity per rule, day and outcome: its notice and page never call a failed run a use
	act := b.recordUse("standing|"+rule.Name+"|"+o.Scheduled.Format(time.DateOnly)+"|"+outcome, Activity{Kind: "standing",
		Title: rule.Name, Ref: strings.Join(rule.Refs, ", "), Rule: rule.Name, Outcome: outcome},
		Use{Time: o.Finished, Agent: "opgate schedule", Command: rule.Script + " (" + what + ")", Folder: filepath.Dir(rule.Script), Chain: r.Caller})
	if err := b.notify.Used(act, b.activityURL(act.Tag)); err != nil {
		b.audit.Log(r, "notify-failed", "", err.Error())
	}
}

// execStanding checks the script, fetches the values and runs the checked bytes with them on stdin. It
// reports whether the values reached the script. Cancelling run (Revoke, stop) stops it at any step.
func (b *Broker) execStanding(run context.Context, rule standingRule, id string, o *standingOutcome) (bool, error) {
	stopped := func(err error) error {
		// a script that worked just before opgate stopped keeps its report
		if c := context.Cause(run); errors.Is(c, errStandingRevoked) || c != nil && err != nil {
			return c
		}
		return err
	}
	body, err := os.ReadFile(rule.Script)
	if err != nil {
		return false, err
	}
	if h := sha256.Sum256(body); hex.EncodeToString(h[:]) != rule.SHA256 {
		return false, fmt.Errorf("the script changed since the owner approved it (sha256 %s…, the rule names %s…)",
			hex.EncodeToString(h[:6]), rule.SHA256[:12])
	}
	interp, err := interpreter(body)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(run, standingTimeout)
	defer cancel()
	var in strings.Builder
	for _, ref := range rule.Refs {
		v, err := b.store.Resolve(ctx, ref)
		if err != nil {
			return false, stopped(fmt.Errorf("reading %s: %w", ref, err))
		}
		if strings.ContainsAny(v, "\r\n") {
			return false, fmt.Errorf("%s has more than one line: not passed on stdin", ref)
		}
		in.WriteString(v + "\n")
	}
	tmp, err := os.MkdirTemp("", "opgate-standing-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)
	// The bytes checked are the bytes run: the interpreter reads them from a pipe only opgate writes, not from a
	// file, which any process of the user could swap between the check and the start.
	src, srcW, err := os.Pipe()
	if err != nil {
		return false, err
	}
	defer src.Close()
	cmd := exec.CommandContext(ctx, interp[0], append(interp[1:], "/dev/fd/3")...)
	cmd.ExtraFiles = []*os.File{src}
	cmd.Dir = tmp
	// HOME is the empty folder too: no ~/.curlrc, shell profile or other file an agent could have written is read
	cmd.Env = []string{"PATH=" + standingPath, "HOME=" + tmp, "TMPDIR=" + tmp, "LANG=en_US.UTF-8"}
	cmd.Stdin = strings.NewReader(in.String())
	out := capped{max: standingMaxOutput}
	cmd.Stdout = &out      // Stderr stays nil: /dev/null, so no diagnostic can carry a value into a file agents read
	killGroupOnCancel(cmd) // the script's children too
	cmd.WaitDelay = 5 * time.Second
	b.setValues(rule.Name, id, true)    // before the start: a crash right after it must not repeat the run
	if err := cmd.Start(); err != nil { // also when Revoke or stop came first: Start checks ctx
		srcW.Close()
		return false, stopped(err)
	}
	src.Close() // the child has its own copy: once it exits, a write it didn't read fails instead of blocking
	go func() {
		_, _ = srcW.Write(body) // fails only when the run ended before reading it all: its exit tells
		srcW.Close()
	}()
	err = stopped(cmd.Wait())
	if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
		o.Exit = cmd.ProcessState.ExitCode()
	}
	switch {
	case errors.Is(err, errStandingRevoked) || errors.Is(err, errStandingRestart):
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		err = fmt.Errorf("stopped after %s", standingTimeout)
	case out.cut:
		err = fmt.Errorf("output cut at %d bytes", standingMaxOutput)
	}
	if err == nil { // only a run that fully worked leaves a report; runStanding removes the old one otherwise
		err = writeAtomic(b.stDir, rule.slug()+".out", out.Bytes())
	}
	return true, err
}

// interpreter reads the script's #! line. The interpreter has to be in /bin or /usr/bin, which agents can't write;
// it gets at most one argument, as the kernel would pass it.
func interpreter(body []byte) ([]string, error) {
	line, _, _ := bytes.Cut(body, []byte("\n"))
	l, ok := strings.CutPrefix(string(line), "#!")
	f := strings.Fields(l)
	if !ok || len(f) == 0 || len(f) > 2 || filepath.Clean(f[0]) != f[0] ||
		!strings.HasPrefix(f[0], "/bin/") && !strings.HasPrefix(f[0], "/usr/bin/") {
		return nil, errors.New("the script's first line must be #! with an interpreter in /bin or /usr/bin " +
			"(at most one argument)")
	}
	return f, nil
}

// capped keeps the first max bytes of what is written. The buffer is a named field, not embedded: an embedded
// bytes.Buffer would export ReadFrom, and exec's copy of the child's stdout would use it and skip the cap.
type capped struct {
	buf bytes.Buffer
	max int
	cut bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.max - c.buf.Len(); len(p) > room {
		p, c.cut = p[:max(room, 0)], true
	}
	c.buf.Write(p)
	return n, nil
}

func (c *capped) Bytes() []byte  { return c.buf.Bytes() }
func (c *capped) String() string { return c.buf.String() }

func writeOutcome(dir, name string, o standingOutcome) error {
	raw, _ := json.MarshalIndent(o, "", "  ")
	return writeAtomic(dir, name, append(raw, '\n'))
}

// writeAtomic replaces dir/name, so a reader never sees half a file.
func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { // MkdirAll leaves an existing folder's mode alone
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

// standingStatus lists the rules (and the ones left out) for `opgate status`.
func (b *Broker) standingStatus() []string {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	rules, errs := b.standingRules(ctx)
	var out []string
	if err := b.standingBoxErr(); err != nil {
		out = append(out, "no runs: "+err.Error())
	}
	for _, r := range rules {
		line := r.describe(b.stDir)
		b.mu.Lock()
		switch revoked, why := b.ruleRevokedLocked(r), b.revokeUnkeptLocked(r.Name); {
		case !revoked:
		case why != "":
			line += " [revoked on the phone until opgate restarts only (" + why + "); revoke again on its page to keep it]"
		default:
			line += " [revoked on the phone: no runs until the owner changes the rule; for good, the owner deletes it]"
		}
		b.mu.Unlock()
		out = append(out, line)
	}
	for _, e := range errs {
		out = append(out, "left out: "+e.Error())
	}
	return out
}

// serviceStanding asks the running service for its standing rules (`opgate guide` and `opgate creds` can't read
// the control item themselves).
func serviceStanding() ([]string, error) {
	c, err := dial()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if _, err := c.Write([]byte(`{"kind":"status"}` + "\n")); err != nil {
		return nil, err
	}
	var m struct {
		Status struct {
			Standing []string `json:"standing"`
		} `json:"status"`
	}
	if err := json.NewDecoder(c).Decode(&m); err != nil {
		return nil, err
	}
	return m.Status.Standing, nil
}

// printStanding writes the standing rules section of `opgate guide` and `opgate creds`.
func printStanding(w io.Writer) {
	rules, err := serviceStanding()
	switch {
	case err != nil:
		fmt.Fprintf(w, "\nStanding rules: unknown, the opgate service didn't answer (%v)\n", err)
	case len(rules) == 0:
		fmt.Fprintln(w, "\nStanding rules: none")
	default:
		fmt.Fprintln(w, "\nStanding rules (approved once by the owner; opgate runs each script itself; read the report only "+
			"when the outcome is today's run with exit 0 and no error):")
		for _, r := range rules {
			fmt.Fprintln(w, "  - "+r)
		}
	}
}
