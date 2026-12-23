package main

import (
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Activity is what happens after an approval: the uses of a 30-min grant, of an approved ssh key (per load), of an
// autoloaded key (per day) or of a `run --proxy` session (per run). Each has a page (/u/<tag>) with every use and the full command, and can be revoked
// there or from its notification (the grant is cancelled, the key unloaded; "stop" also ends ssh sessions that used
// the key and still run). Revoking only takes access away, so it needs no passkey.
type Activity struct {
	Tag      string
	Kind     string // "grant", "key", "daily", "standing", "proxy"
	Title    string // "Router key", "Cloudflare DNS token"
	Ref      string
	GrantKey string // kind grant
	Rule     string // kind standing: the rule's name
	Outcome  string // kind standing: standingRan, standingFailed or standingNotRun
	KeyFP    string // kinds key, daily
	ProxyID  string // kind proxy: the request whose `run --proxy` session it is
	Until    time.Time
	Count    int
	Revoked  bool
	Created  time.Time
	Uses     []Use // newest first, at most maxUses
}

// Use is one use: when, by whom, and the command the agent ran.
type Use struct {
	Time    time.Time
	Agent   string
	Command string // what used it (key uses: the ssh or git command; grants: the agent's command)
	Context string // the agent's whole command, when it differs from Command
	Folder  string
	Project string // Asker.Project
	Root    string // Asker.Root
	Icon    string // the project's icon, set for the page
	Chain   []string
	PID     int   // the process that used the key (ssh, ssh-keygen); 0 if not known
	Start   int64 // its start time: Stop only signals the PID while it is still that process
}

const maxUses = 30

var cdPrefix = regexp.MustCompile(`^(?:cd\s+(?:"[^"]*"|'[^']*'|\S+)\s*&&\s*)+`)

// agentCommand is the command worth showing: the agent's command unwrapped from its shell wrapper, without
// leading `cd <dir> &&` steps; the asking process itself when there is no agent command.
func agentCommand(chain []string) string {
	a := describe(chain)
	cmd := strings.TrimSpace(cdPrefix.ReplaceAllString(strings.TrimSpace(a.Command), ""))
	if cmd == "" && len(chain) > 0 {
		cmd = chain[0]
	}
	return tidyLines(cmd)
}

// tidyLines keeps a command's own lines (a script sent over ssh, a multi-line commit message) but drops blank ones
// and trailing spaces; older audit lines still have ps's \012 for a newline.
func tidyLines(cmd string) string {
	var out []string
	for _, l := range strings.Split(psUnescape(cmd), "\n") {
		if l = strings.TrimRight(l, " \t\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// keyUseCommand is the process that used an ssh key, as a person would name it: `ssh router uptime`, or for git
// (signing via ssh-keygen, pushes via ssh to GitHub) the git command above it. Paths of programs are shortened.
func keyUseCommand(chain []string) string {
	helper := func(c string) bool {
		f := strings.Fields(c)
		if len(f) == 0 {
			return true
		}
		base := path.Base(f[0])
		switch {
		case base == "ssh-keygen", strings.Contains(c, "opgate-ssh-sign"):
			return true
		case base == "ssh" && (strings.Contains(c, "git-receive-pack") || strings.Contains(c, "git-upload-pack")):
			return true // the git command above says more
		case (base == "sh" || base == "bash" || base == "zsh") && (strings.Contains(c, "shell-snapshots") || len(f) == 1):
			return true
		}
		return false
	}
	for _, c := range chain {
		if !helper(c) {
			c = tidyLines(c)
			prog, rest, _ := strings.Cut(c, " ")
			if rest == "" {
				return path.Base(prog)
			}
			return path.Base(prog) + " " + strings.TrimLeft(rest, " ")
		}
	}
	return agentCommand(chain)
}

// recordUse adds a use to the activity for key (one per grant, per key load, per day of an autoloaded key; a new
// grant or load is a new activity, so a revoked one never hides the next) and returns a copy for notifying. Each
// activity gets a random tag: it names its page and notifications and can't be guessed.
func (b *Broker) recordUse(key string, seed Activity, u Use) Activity {
	defer b.changes.publish() // runs after the unlock below
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.activityLocked(key, seed)
	a.Count++
	a.Uses = append([]Use{u}, a.Uses...)
	if len(a.Uses) > maxUses {
		a.Uses = a.Uses[:maxUses]
	}
	c := *a
	c.Uses = slices.Clone(a.Uses)
	return c
}

// activityLocked returns the activity for key, creating it from seed (b.mu held). Activities nobody has used (or,
// without uses, that were created) for a day are forgotten.
func (b *Broker) activityLocked(key string, seed Activity) *Activity {
	if b.activity == nil {
		b.activity, b.activityTags = map[string]*Activity{}, map[string]string{}
	}
	for k, old := range b.activity {
		last := old.Created
		if len(old.Uses) > 0 {
			last = old.Uses[0].Time
		}
		if b.now().Sub(last) > 24*time.Hour {
			delete(b.activity, k)
			delete(b.activityTags, old.Tag)
		}
	}
	a := b.activity[key]
	if a == nil {
		a = &seed
		a.Tag, a.Created = randomID(12), b.now()
		b.activity[key] = a
		b.activityTags[a.Tag] = key
	}
	return a
}

// ensureActivity returns the activity for key (created without a use if needed), so the overview can link a grant
// or a loaded key to its page with Revoke before anything used it.
func (b *Broker) ensureActivity(key string, seed Activity) Activity {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := *b.activityLocked(key, seed)
	c.Uses = slices.Clone(c.Uses)
	return c
}

func (b *Broker) getActivity(tag string) (Activity, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.activity[b.activityTags[tag]]
	if a == nil {
		return Activity{}, false
	}
	c := *a
	c.Uses = slices.Clone(a.Uses)
	if c.Kind == "standing" && c.Revoked {
		_, c.Revoked = b.revokedRules[c.Rule] // a changed or deleted rule's revoke ended: Revoke again
	}
	return c, true
}

// activityFor is the activity as the browser may see it. What is allowed right now stays readable. Without the unlock
// (dashboard.go) anything else loses its uses and count: a grant, approved key or proxied command that ended also its
// title, which names what was asked for; a standing rule or autoloaded key keeps it, as it is no past request.
func (b *Broker) activityFor(req *http.Request, tag string) (a Activity, locked, ok bool) {
	a, ok = b.getActivity(tag)
	if !ok || !b.unlockedUntil(req).IsZero() ||
		slices.ContainsFunc(b.activeNow(b.now()), func(it activeItem) bool { return it.Tag == a.Tag }) {
		return a, false, ok
	}
	a.Uses, a.Count = nil, 0
	if a.Kind != "daily" && a.Kind != "standing" {
		a.Title = "Ended permission"
		if a.Revoked {
			a.Title = "Revoked permission"
		}
	}
	return a, true, true
}

func (b *Broker) activityURL(tag string) string { return b.cfg.PublicURL + "/u/" + tag }

// Revoke ends what the activity allows; stop also ends running ssh sessions that used the key.
// The revoke of a standing rule or an autoloaded key is kept in the secret box; if that fails, it holds until opgate
// restarts and Revoke says so.
func (b *Broker) Revoke(tag string, stop bool) (Activity, int, error) {
	b.mu.Lock()
	a := b.activity[b.activityTags[tag]]
	if a == nil {
		b.mu.Unlock()
		return Activity{}, 0, errors.New("unknown or expired activity")
	}
	a.Revoked = true
	if a.Kind == "daily" { // an autoloaded key stays unloaded until the owner restores it with a passkey
		b.revokeKeyLocked(a.Ref)
	}
	var run *standingRun
	if a.Kind == "standing" { // until the owner changes the rule; for good: delete it from the control item
		// the version that last ran for now: the control item is read below, after the run stopped
		b.revokeRuleLocked(a.Rule, "", revokePending)
		run = b.stActive[a.Rule] // under the same lock as the flag: no run starts after this
	}
	if g := b.grants[a.GrantKey]; a.Kind == "grant" && g != nil && g.Until.Equal(a.Until) { // not a newer grant
		delete(b.grants, a.GrantKey)
	}
	c := *a
	c.Uses = slices.Clone(a.Uses)
	b.mu.Unlock()
	defer b.changes.publish()
	stopped := 0
	if c.Kind == "proxy" { // the proxied command's listener and connections close; it keeps only placeholders
		b.stopProxyID(c.ProxyID, "revoked on the phone")
	}
	if run != nil { // a run in progress ends (killed if it got the values) before Revoke returns
		b.stopRun(run)
		stopped++
	}
	if c.Kind != "grant" && c.KeyFP != "" {
		// an approved key only if it is still this load (a newer approval has another end time)
		if k, ok := b.keys.loadedFP(c.KeyFP); ok && (c.Kind == "daily" || k.Until.Equal(c.Until)) {
			b.keys.Remove(c.KeyFP)
		}
	}
	if stop && c.Kind == "key" { // only sessions of an approved key; and only processes that are still the same
		seen := map[int]bool{}
		for _, u := range c.Uses {
			if u.PID > 1 && !seen[u.PID] && procAlive(u.PID, u.Start) {
				seen[u.PID] = true
				if stopProcess(u.PID) == nil {
					stopped++
				}
			}
		}
	}
	var keepErr error // after the run stopped: reading the control item and saving wait for 1Password and the box
	if c.Kind == "standing" {
		version, read := b.ruleVersionNow(c.Rule) // the rule as the owner last changed it, also before that ran
		b.mu.Lock()
		if b.revokedAt[c.Rule] == revokePending { // still revoked, and no other Revoke settled the version since
			b.revokeRuleLocked(c.Rule, version, read)
		}
		b.mu.Unlock()
		keepErr = b.loadRevokedRules() // a rule revoked now is merged in once the box can be read
		if keepErr == nil {
			keepErr = b.saveRevokedRules()
		} else {
			b.mu.Lock()
			b.revokedErr = keepErr.Error() // the page offers Revoke again; the tick saves it once the box works
			b.mu.Unlock()
		}
	}
	if c.Kind == "daily" {
		keepErr = b.saveRevokedKeys()
	}
	if keepErr != nil {
		keepErr = fmt.Errorf("revoked only until opgate restarts (%w); revoke again", keepErr)
	}
	r := &Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{c.Ref}, Reason: "revoked on the phone"}, ID: tag}
	detail := fmt.Sprintf("%s, stopped %d processes", c.Kind, stopped)
	if keepErr != nil { // the page shows the error; the notice would say the revoke outlasts a restart
		b.audit.Log(r, "revoked", "page", detail+"; "+keepErr.Error())
		return c, stopped, keepErr
	}
	b.audit.Log(r, "revoked", "page", detail)
	if err := b.notify.Revoked(c); err != nil {
		b.audit.Log(r, "notify-failed", "", err.Error())
	}
	return c, stopped, nil
}
