package main

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HistItem is one event of the history page, built from the audit log: a request and its outcome, the reuse of a
// grant, a key use without prompt, or a use that went through 1Password itself (Touch ID, op passthrough).
type HistItem struct {
	ID      string
	Time    time.Time
	Type    string // request, reuse, key, 1password, op, view
	Title   string
	Reason  string // a refused key use: why it was refused
	Under   string // key uses and reuses: the approval that allowed them ("12:54 approval: Restart dnsmasq …")
	Runs    string // opgate run: the command that got the secrets (split off the reason)
	Routine bool   // a use of the autoloaded key or the owner's own 1Password key (hidden unless asked for)
	Agent   string
	Command string
	Folder  string
	Project string // the repository the agent worked in (lines from 0.18.2 on)
	Icon    string // its icon (/project-icon/…), "" without one; looked up for the items a page shows
	Status  string // approved, denied, expired, cancelled, error, pending, reused, used, refused, touchid, failed, passed
	By      string
	TTL     string
	root    string // the repository's folder, for Icon
}

type auditLine struct {
	Time   time.Time `json:"time"`
	ID     string    `json:"id"`
	Event  string    `json:"event"`
	Kind   string    `json:"kind"`
	Refs   []string  `json:"refs"`
	TTL    string    `json:"ttl"`
	Reason string    `json:"reason"`
	Caller []string  `json:"caller"`
	Cwd    string    `json:"cwd"`
	Proj   string    `json:"project"`
	Root   string    `json:"root"`
	By     string    `json:"by"`
	Detail string    `json:"detail"`

	// log-gap only: how many events couldn't be written before it, and when; Detail is the cause
	Lost     int       `json:"lost,omitzero"`
	LostFrom time.Time `json:"lostFrom,omitzero"`
	LostTo   time.Time `json:"lostTo,omitzero"`
}

// standingItem makes it a run of a standing rule (standing.go). detail is "standing rule: <name>", followed by
// "; failed: …" when the script ran with the values and failed, or "; not run: …" when it never got them.
func standingItem(it *HistItem, detail string) {
	rule, failure, _ := strings.Cut(detail, "; ")
	it.Type, it.Status, it.By, it.Under = "standing", "used", "standing rule", rule
	if failure != "" {
		it.Status, it.Reason = "failed", failure
	}
}

// addItem adds one line of the audit log to the history: a new event, or the outcome of an open request.
func (v *auditView) addItem(l auditLine, agent string) {
	if l.ID == "" {
		return
	}
	r := &Request{RequestIn: RequestIn{Kind: l.Kind, Refs: l.Refs, Reason: l.Reason}, Caller: l.Caller}
	if d, err := time.ParseDuration(l.TTL); err == nil {
		r.TTL = d
	}
	base := HistItem{ID: l.ID, Time: l.Time, Agent: agent, Folder: shortHome(l.Cwd), Project: l.Proj, root: l.Root}
	switch l.Event {
	case "asked", "granted":
		if l.Kind == KindEnroll {
			return
		}
		it := base
		it.Reason, it.Runs = splitReason(l.Reason)
		it.Type, it.Status, it.Title, it.Command = "request", "pending", pageTitle(r), agentCommand(l.Caller)
		if l.Kind == KindSSH && r.TTL > 0 {
			it.TTL = human(r.TTL)
		}
		if l.Event == "granted" {
			it.Type, it.Status, it.By = "reuse", "reused", "same-again permission"
			it.Under = v.approvedBy[refsKey(l.Kind, l.Refs)]
			if l.By == "standing" {
				standingItem(&it, l.Detail)
			}
		}
		v.items = append(v.items, &it)
		delete(v.pending, l.ID)
		if it.Status == "pending" {
			v.pending[l.ID] = &it
		}
	case "approved", "denied", "expired", "error":
		if l.Event == "error" && l.By == "standing" { // a refused run: the values never reached the script
			it := base
			it.Title, it.Command = pageTitle(r), agentCommand(l.Caller)
			it.Reason, it.Runs = splitReason(l.Reason)
			standingItem(&it, l.Detail)
			v.items = append(v.items, &it)
			return
		}
		if l.Event == "error" && l.By == "grant" { // a reuse whose value couldn't be read: it was never asked
			it := base
			it.Type, it.Status, it.By = "reuse", "failed", "same-again permission"
			it.Title, it.Command, it.Under = pageTitle(r), agentCommand(l.Caller), v.approvedBy[refsKey(l.Kind, l.Refs)]
			it.Reason, it.Runs = splitReason(l.Reason)
			v.items = append(v.items, &it)
			return
		}
		if it := v.pending[l.ID]; it != nil {
			delete(v.pending, l.ID)
			it.Status, it.By = l.Event, l.By
			if l.Event == "error" && unanswered(l.Detail) {
				it.Status = "cancelled"
			}
			if d, ok := strings.CutPrefix(l.Detail, "loaded for "); ok && l.Kind == KindSSH {
				it.TTL = d // what the owner picked on the page
			}
			if l.Event == "approved" {
				v.approvedBy[refsKey(l.Kind, l.Refs)] = l.Time.Local().Format("Mon 15:04") + " approval: " + it.Reason
			}
		}
	case "key-used":
		if len(l.Refs) == 0 {
			return
		}
		it := base
		it.Type, it.Status, it.Command = "key", "used", keyUseCommand(l.Caller)
		it.Title = capitalize(friendlyItem(l.Refs[0]))
		switch {
		case strings.HasPrefix(l.Refs[0], "1Password: "):
			it.Title, it.Status, it.Reason, it.Routine = l.Refs[0], "touchid", "approved in 1Password", true
		case l.By == KeyAutoload:
			it.Reason, it.Routine = "loaded without approval", true
		default:
			it.Under = v.approvedBy[refsKey(KindSSH, l.Refs)]
			switch {
			case it.Under != "":
			case l.By == KeyApproval:
				it.Reason = "approved earlier"
			default: // before 0.22.1 the line didn't say: no approval in the log means autoloaded
				it.Reason, it.Routine = "loaded without approval", true
			}
		}
		v.items = append(v.items, &it)
	case "key-refused": // a key limited to one host, not on a direct login to it (agent.go, OnRefuse)
		if len(l.Refs) == 0 {
			return
		}
		it := base
		it.Type, it.Status, it.Command = "key", "refused", keyUseCommand(l.Caller)
		it.Title, it.Reason = capitalize(friendlyItem(l.Refs[0])), l.Detail
		v.items = append(v.items, &it)
	case "notify-settings":
		it := base
		it.Type, it.Status, it.Title, it.Reason = "settings", "changed", "Notifications", l.Reason
		v.items = append(v.items, &it)
	case "vault-changed":
		it := base
		it.Type, it.Status, it.Title = "settings", "changed", "Local vault"
		if len(l.Refs) > 0 {
			it.Reason = l.Reason + " " + l.Refs[0]
		}
		v.items = append(v.items, &it)
	case "unlocked":
		it := base
		it.Type, it.Status, it.By, it.Title = "view", "approved", l.By, "History and details"
		it.Reason = "unlocked with the passkey " + l.Detail
		v.items = append(v.items, &it)
	case "log-gap":
		it := base
		it.Type, it.Status, it.Title = "log", "failed", "Audit log"
		from, to := l.LostFrom.Local().Format("Mon 2 Jan 15:04"), l.LostTo.Local().Format("Mon 2 Jan 15:04")
		when := "at " + from
		if to != from {
			when = "from " + from + " to " + to
		}
		it.Reason = events(l.Lost) + " lost " + when + ": " + l.Detail
		v.items = append(v.items, &it)
	case "routed":
		it := base
		it.Command = agentCommand(l.Caller)
		it.Reason, it.Runs = splitReason(l.Reason)
		switch l.By {
		case Route1Password:
			it.Type, it.Status, it.Title = "1password", "touchid", pageTitle(r)
		case Route1PasswordFailed:
			it.Type, it.Status, it.Title = "1password", "failed", pageTitle(r)
		case RouteOpAway:
			it.Type, it.Status, it.Title = "op", "failed", strings.SplitN(l.Reason, ":", 2)[0]
			it.Reason = "not run: nobody at the Mac for Touch ID (use op read, op run or op item get --fields)"
		case RouteOpPassthrough:
			it.Type, it.Status, it.Title = "op", "passed", strings.SplitN(l.Reason, ":", 2)[0]
			if len(l.Refs) > 0 {
				it.Title += " · " + pageTitle(r)
			}
		default:
			return
		}
		if it.Title == "" {
			it.Title = "1Password"
		}
		v.items = append(v.items, &it)
	}
}

var typeLabels = map[string]string{"request": "Request", "reuse": "Reuse", "key": "Key use", "1password": "1Password", "op": "op command", "view": "Unlock", "settings": "Settings", "log": "Audit log"}

// events is "1 event" or "9 events".
func events(n int) string {
	if n == 1 {
		return "1 event"
	}
	return fmt.Sprintf("%d events", n)
}

// statusLabel is the pill text on the history page.
func statusLabel(it HistItem) string {
	switch it.Status {
	case "approved":
		if it.By != "" && it.By != "grant" {
			return "Approved · " + it.By
		}
		return "Approved"
	case "reused":
		return "Reused · no prompt"
	case "used":
		return "Used · no prompt"
	case "touchid":
		return "Touch ID"
	case "passed":
		return "To 1Password"
	}
	return capitalize(it.Status)
}

func typeLabel(it HistItem) string {
	if it.Type == "standing" {
		return "Scheduled run"
	}
	return typeLabels[it.Type]
}

// searchText is what the page's search matches against (lowercase).
func searchText(it HistItem) string {
	return strings.ToLower(strings.Join([]string{it.Title, it.Reason, it.Under, it.Runs, it.Agent, it.Command, it.Folder, it.Project, it.By,
		statusLabel(it), typeLabel(it)}, " "))
}

// refsKey names a set of references of one kind, in any order.
func refsKey(kind string, refs []string) string {
	r := slices.Clone(refs)
	slices.Sort(r)
	return kind + "|" + strings.Join(r, ",")
}

// firstLine is a command's first line for the one-line preview, with " …" when more follows. The reason is shown
// above it, so it becomes "…" in the command.
func firstLine(cmd, reason string) string {
	l, rest, ok := strings.Cut(hideReason(cmd, reason), "\n")
	if ok && strings.TrimSpace(rest) != "" {
		return l + " …"
	}
	return l
}

// ---------- the History tab: filtered and paged on the server, so the page stays small

const histPageSize = 20

// histQuery is what the History tab asks for (the query string of /history/items).
type histQuery struct {
	Q, Type, Status string
	Asc, Routine    bool // oldest first; include routine key uses
	Page            int  // from 1
}

func parseHistQuery(v url.Values) histQuery {
	p, _ := strconv.Atoi(v.Get("page"))
	return histQuery{Q: v.Get("q"), Type: v.Get("type"), Status: v.Get("status"), Asc: v.Get("dir") == "asc",
		Routine: v.Get("routine") == "1", Page: p}
}

type histPage struct {
	Items              []HistItem
	Total, Page, Pages int
	Hidden             int    // routine key uses left out
	Label              string // "1–20 of 172 · 388 routine key uses hidden"
}

// statusGroups: outcome filters that cover several statuses
var statusGroups = map[string][]string{"noprompt": {"reused", "used"}, "failed": {"failed", "error", "refused"}}

func (q histQuery) match(it *HistItem) bool {
	if q.Type != "" && it.Type != q.Type {
		return false
	}
	if q.Status != "" && it.Status != q.Status && !slices.Contains(statusGroups[q.Status], it.Status) {
		return false
	}
	words := strings.Fields(strings.ToLower(q.Q))
	if len(words) == 0 {
		return true
	}
	text := searchText(*it)
	for _, w := range words {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

// historyPage searches the whole audit log. Open requests are left out (Needs attention shows them); routine key
// uses only when asked for or searched.
func (b *Broker) historyPage(q histQuery) histPage {
	p := b.searchHistory(q)
	for i := range p.Items {
		p.Items[i].Icon = projectIcons.url(p.Items[i].root)
	}
	return p
}

// searchHistory is historyPage without the icons, which may have to be read and rendered: not under the lock.
func (b *Broker) searchHistory(q histQuery) histPage {
	var p histPage
	var all []*HistItem
	b.auditLog.mu.Lock()
	defer b.auditLog.mu.Unlock()
	b.auditLog.refresh(b.cfg.AuditLog)
	for _, it := range slices.Backward(b.auditLog.items) {
		if it.Status == "pending" {
			if b.get(it.ID) != nil {
				continue
			}
			closed := *it // pending in the log but no longer open (e.g. opgate restarted)
			closed.Status = "expired"
			it = &closed
		}
		if !q.match(it) {
			continue
		}
		if it.Routine && !q.Routine && strings.TrimSpace(q.Q) == "" {
			p.Hidden++
			continue
		}
		all = append(all, it)
	}
	if q.Asc {
		slices.Reverse(all)
	}
	p.Total = len(all)
	p.Pages = max(1, (p.Total+histPageSize-1)/histPageSize)
	p.Page = min(max(q.Page, 1), p.Pages)
	from := (p.Page - 1) * histPageSize
	for _, it := range all[from:min(from+histPageSize, p.Total)] {
		p.Items = append(p.Items, *it)
	}
	switch {
	case p.Total == 0:
		p.Label = "No events"
	case p.Pages == 1:
		p.Label = fmt.Sprintf("%d events", p.Total)
	default:
		p.Label = fmt.Sprintf("%d–%d of %d", from+1, from+len(p.Items), p.Total)
	}
	if p.Hidden > 0 {
		p.Label += fmt.Sprintf(" · %d routine hidden", p.Hidden)
	}
	return p
}
