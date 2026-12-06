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
// Revoke on its page stops a run in progress (or one about to start) and pauses the rule until opgate restarts; to end
// it for good, the owner deletes it from the field. Changing the script changes its hash: the run is refused.
type standingRule struct {
	Name   string   `json:"name"`
	Script string   `json:"script"`
	SHA256 string   `json:"sha256"`
	Refs   []string `json:"refs"`
	At     string   `json:"at"`

	sched *schedule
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
		n, err := strconv.Atoi(m)
		if err != nil || len(m) != 2 || n > 59 {
			return nil, fmt.Errorf("at %q: not a minute: %q (:MM, every hour)", s, tm)
		}
		sc.at, sc.hourly = n, true
		return sc, nil
	}
	t, err := time.Parse("15:04", tm)
	if err != nil {
		return nil, fmt.Errorf("at %q: not a time: %q (HH:MM, or :MM for every hour)", s, tm)
	}
	sc.at = t.Hour()*60 + t.Minute()
	return sc, nil
}

// due returns the scheduled time a run at now belongs to: today's, if today is a run day and now is at most
// standingCatchUp after it. Hourly, the latest one at or before now (a missed hour is not run again), if its day
// is a run day.
func (sc *schedule) due(now time.Time) (time.Time, bool) {
	now = now.Local()
	y, m, d := now.Date()
	if sc.hourly {
		slot := time.Date(y, m, d, now.Hour(), sc.at, 0, 0, time.Local)
		if now.Before(slot) {
			slot = slot.Add(-time.Hour)
		}
		return slot, sc.days[slot.Weekday()]
	}
	slot := time.Date(y, m, d, sc.at/60, sc.at%60, 0, 0, time.Local)
	if !sc.days[now.Weekday()] || now.Before(slot) || now.Sub(slot) > standingCatchUp {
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

// standingRules reads the rules from the control item, cached like the passkeys (each request without a grant
// would otherwise cost a 1Password read). A missing field means no rules.
func (b *Broker) standingRules(ctx context.Context) ([]standingRule, []error) {
	b.stMu.Lock()
	defer b.stMu.Unlock()
	if b.stRead && b.now().Before(b.stUntil) {
		return b.stCache, b.stErrs
	}
	raw, err := b.store.Resolve(ctx, b.cfg.ControlItem+"/standing")
	var rules []standingRule
	var errs []error
	if err == nil {
		rules, errs = parseStanding(raw)
	} else if ctx.Err() != nil {
		return nil, []error{fmt.Errorf("reading the standing rules: %w", err)} // not cached: try again next time
	}
	for _, e := range errs {
		log.Printf("standing: %v", e)
	}
	b.stCache, b.stErrs, b.stRead, b.stUntil = rules, errs, true, b.now().Add(b.stCacheFor)
	return rules, errs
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
	for _, rule := range rules {
		slot, ok := rule.sched.due(now)
		if !ok || !b.loadLastSlots() {
			continue
		}
		b.mu.Lock()
		skip := b.revokedRules[rule.Name] || b.stLast[rule.Name].Equal(slot)
		var last map[string]time.Time
		if !skip {
			b.stLast[rule.Name] = slot
			last = maps.Clone(b.stLast)
		}
		b.mu.Unlock()
		if skip {
			continue
		}
		if err := b.saveLastSlots(last); err != nil { // runs anyway: a second run after a restart beats a lost one
			log.Printf("standing %s: saving the scheduled time: %v", rule.Name, err)
		}
		b.stRuns.Add(1)
		go func() {
			defer b.stRuns.Done()
			b.runStanding(rule, slot)
		}()
	}
}

// standingLastBlob is the secret box's entry with the scheduled time each rule last ran for (JSON, by rule name).
const standingLastBlob = "standing-last"

// loadLastSlots reads the scheduled times from the secret box on the first due rule. It reports false while the box
// can't be read: the run waits for the next tick rather than run twice.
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

// startRun registers a run of rule, unless the rule is revoked: Revoke sets the flag and stops the registered run
// under the same lock, so no run gets the values after Revoke returns.
func (b *Broker) startRun(rule standingRule) (context.Context, *standingRun, bool) {
	ctx, stop := context.WithCancelCause(context.Background())
	run := &standingRun{stop: stop, done: make(chan struct{})}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revokedRules[rule.Name] {
		stop(errStandingRevoked)
		return ctx, run, false
	}
	if b.stActive == nil {
		b.stActive = map[string]*standingRun{}
	}
	b.stActive[rule.Name] = run
	return ctx, run, true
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

// runStanding runs rule's script for the scheduled time slot, writes its output and outcome, and audits and
// notifies the run.
func (b *Broker) runStanding(rule standingRule, slot time.Time) {
	o := standingOutcome{Rule: rule.Name, Script: rule.Script, SHA256: rule.SHA256, Scheduled: slot, Started: b.now(),
		Exit: -1, Output: filepath.Join(b.stDir, rule.slug()+".out")}
	ctx, run, ok := b.startRun(rule)
	delivered, err := false, errStandingRevoked
	if ok {
		delivered, err = b.execStanding(ctx, rule, &o)
	}
	o.Finished = b.now()
	if err != nil {
		o.Error = err.Error()
		_ = os.Remove(o.Output) // agents find a report only after a run that worked
	}
	if err := writeOutcome(b.stDir, rule.slug()+".json", o); err != nil {
		log.Printf("standing %s: %v", rule.Name, err)
	}
	if ok {
		b.endRun(rule, run)
	}
	r := &Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: rule.Refs, Reason: "standing rule " + rule.Name},
		ID: randomID(8), Caller: []string{"opgate (standing rule)", rule.Script}}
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
	// one activity per rule, day and outcome: its notice and page never call a failed run a use
	act := b.recordUse("standing|"+rule.Name+"|"+slot.Format(time.DateOnly)+"|"+outcome, Activity{Kind: "standing",
		Title: rule.Name, Ref: strings.Join(rule.Refs, ", "), Rule: rule.Name, Outcome: outcome},
		Use{Time: o.Finished, Agent: "opgate schedule", Command: rule.Script + " (" + what + ")", Folder: filepath.Dir(rule.Script), Chain: r.Caller})
	if err := b.notify.Used(act, b.activityURL(act.Tag)); err != nil {
		b.audit.Log(r, "notify-failed", "", err.Error())
	}
}

// execStanding checks the script, fetches the values and runs the checked bytes with them on stdin. It
// reports whether the values reached the script. Cancelling run (Revoke) stops it at any step.
func (b *Broker) execStanding(run context.Context, rule standingRule, o *standingOutcome) (bool, error) {
	revoked := func(err error) error {
		if c := context.Cause(run); errors.Is(c, errStandingRevoked) {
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
			return false, revoked(fmt.Errorf("reading %s: %w", ref, err))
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
	if err := cmd.Start(); err != nil { // also when Revoke came first: Start checks ctx
		srcW.Close()
		return false, revoked(err)
	}
	src.Close() // the child has its own copy: once it exits, a write it didn't read fails instead of blocking
	go func() {
		_, _ = srcW.Write(body) // fails only when the run ended before reading it all: its exit tells
		srcW.Close()
	}()
	err = cmd.Wait()
	if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
		o.Exit = cmd.ProcessState.ExitCode()
	}
	switch {
	case context.Cause(run) != nil:
		err = revoked(err)
	case ctx.Err() != nil:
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
	for _, r := range rules {
		line := r.describe(b.stDir)
		b.mu.Lock()
		if b.revokedRules[r.Name] {
			line += " [revoked on the phone: no runs until opgate restarts; for good, the owner deletes the rule]"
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
