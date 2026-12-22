package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// history returns the newest limit events of the log, newest first; routine key uses in between don't count.
func (b *Broker) history(limit int) []HistItem {
	b.auditLog.mu.Lock()
	defer b.auditLog.mu.Unlock()
	b.auditLog.refresh(b.cfg.AuditLog)
	var out []HistItem
	n := 0
	for _, it := range slices.Backward(b.auditLog.items) {
		if n == limit {
			break
		}
		if !it.Routine {
			n++
		}
		c := *it
		if c.Status == "pending" && b.get(c.ID) == nil {
			c.Status = "expired"
		}
		c.Icon = projectIcons.url(c.root)
		out = append(out, c)
	}
	return out
}

type logEntry struct {
	ago                         time.Duration
	id, event, kind, ref        string
	by, reason, detail, command string
}

// logLine is one audit line, with its line end.
func logLine(now time.Time, l logEntry) string {
	raw, _ := json.Marshal(map[string]any{"time": now.Add(-l.ago).Format(time.RFC3339), "id": l.id, "event": l.event,
		"kind": cmp.Or(l.kind, KindSecrets), "refs": []string{cmp.Or(l.ref, "op://Agents/Cloudflare/credential")}, "ttl": "0s", "by": l.by,
		"reason": l.reason, "detail": l.detail, "cwd": "/src/app", "caller": []string{cmp.Or(l.command, "deploy --all"), "/usr/local/bin/claude"}})
	return string(raw) + "\n"
}

func appendLog(t *testing.T, e *env, text string) {
	t.Helper()
	f, err := os.OpenFile(e.b.cfg.AuditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// sameAsFullRead compares what the broker shows with what one that reads the log for the first time shows.
func sameAsFullRead(t *testing.T, e *env, now time.Time, step string) {
	t.Helper()
	fresh := newEnv(t)
	fresh.b.cfg.AuditLog = e.b.cfg.AuditLog
	fresh.b.pending = e.b.pending
	for _, q := range []histQuery{{}, {Routine: true, Asc: true}, {Q: "first"}, {Q: "cloudflare deploy"}, {Status: "expired"}, {Page: 2}} {
		if got, want := e.b.historyPage(q), fresh.b.historyPage(q); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: history %+v:\n got %+v\nwant %+v", step, q, got, want)
		}
	}
	st, attn := e.b.auditFacts(now, nil)
	wantSt, wantAttn := fresh.b.auditFacts(now, nil)
	if !reflect.DeepEqual(st, wantSt) || !reflect.DeepEqual(attn, wantAttn) {
		t.Errorf("%s: numbers\n got %+v %+v\nwant %+v %+v", step, st, attn, wantSt, wantAttn)
	}
}

func TestRenderParsesOnlyNewAuditLines(t *testing.T) {
	e := overviewEnv(t)
	now := time.Now()
	for i := range 50 {
		appendLog(t, e, logLine(now, logEntry{ago: time.Hour, id: fmt.Sprint("r", i), event: "granted"}))
	}
	render := func() int { // lines parsed so far
		if code, _ := e.getPage("/"); code != 200 {
			t.Fatalf("overview: %d", code)
		}
		e.b.historyPage(histQuery{Q: "cloudflare"})
		return e.b.auditLog.parsed
	}
	if n := render(); n != 50 {
		t.Fatalf("the first render parsed %d lines, want 50", n)
	}
	if n := render(); n != 50 {
		t.Errorf("a render without new lines parsed %d", n-50)
	}
	e.b.audit.Log(&Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/New/x"}}, ID: "new"}, "granted", "", "")
	if n := render(); n != 51 {
		t.Errorf("a render after one new line parsed %d", n-50)
	}
	if p := e.b.historyPage(histQuery{}); p.Total != 51 || p.Items[0].Title != "New" {
		t.Errorf("the new line isn't shown: %d events, first %+v", p.Total, p.Items[0])
	}
}

func TestAuditViewMatchesAFullRead(t *testing.T) {
	e := overviewEnv(t)
	now := time.Now()
	outcome := func(id string) string {
		for _, it := range e.b.history(1000) {
			if it.ID == id {
				return it.Status
			}
		}
		return "missing"
	}
	add := func(l logEntry) { appendLog(t, e, logLine(now, l)) }

	add(logEntry{ago: 29 * 24 * time.Hour, id: "old", event: "asked", reason: "the first request"})
	add(logEntry{ago: 29 * 24 * time.Hour, id: "old", event: "denied", by: "phone"})
	for i := range 30 {
		add(logEntry{ago: 5 * time.Hour, id: fmt.Sprint("use", i), event: "key-used", kind: KindSSH, ref: "op://Agents/router key/private key"})
	}
	add(logEntry{ago: 3 * time.Hour, id: "a", event: "asked", reason: "deploy"})
	add(logEntry{ago: 3 * time.Hour, id: "b", event: "asked"})
	add(logEntry{ago: 3 * time.Hour, id: "c", event: "asked"})
	e.b.pending = map[string]*Request{"a": {ID: "a"}, "b": {ID: "b"}, "c": {ID: "c"}}
	sameAsFullRead(t, e, now, "three open requests")
	if p := e.b.historyPage(histQuery{}); p.Total != 1 {
		t.Errorf("open requests are in the history: %+v", p)
	}

	add(logEntry{ago: 2 * time.Hour, id: "a", event: "approved", by: "phone"})
	add(logEntry{ago: 2 * time.Hour, id: "b", event: "expired"})
	e.b.pending = map[string]*Request{}
	sameAsFullRead(t, e, now, "approved, expired and gone without an outcome")
	if a, b, c := outcome("a"), outcome("b"), outcome("c"); a != "approved" || b != "expired" || c != "expired" {
		t.Errorf("outcomes %s, %s, %s", a, b, c)
	}
	add(logEntry{ago: time.Hour, id: "c", event: "error", detail: "field not found"}) // its outcome came late after all
	add(logEntry{ago: time.Hour, id: "again", event: "granted"})
	sameAsFullRead(t, e, now, "a late outcome and a reuse")
	if outcome("c") != "error" || !strings.HasSuffix(e.b.history(1)[0].Under, "approval: deploy") {
		t.Errorf("late outcome %s, reuse %+v", outcome("c"), e.b.history(1)[0])
	}

	if p := e.b.historyPage(histQuery{Q: "FIRST request"}); p.Total != 1 || p.Items[0].ID != "old" {
		t.Errorf("search didn't reach the oldest line: %+v", p)
	}

	if st, _ := e.b.auditFacts(now, nil); st.Requests != 4 || st.Denied != 1 || st.KeyUses != 30 {
		t.Errorf("numbers %+v", st)
	}
	later := now.Add(2 * 24 * time.Hour) // nothing new in the log, but the oldest request leaves the 30 days
	sameAsFullRead(t, e, later, "two days later")
	if st, _ := e.b.auditFacts(later, nil); st.Requests != 3 || st.Denied != 0 {
		t.Errorf("numbers two days later %+v", st)
	}
	if _, attn := e.b.auditFacts(now.Add(8*24*time.Hour), nil); len(attn) != 0 {
		t.Errorf("a failure of 8 days ago still needs attention: %+v", attn)
	}
}

func TestAuditViewUnfinishedLastLine(t *testing.T) {
	now := time.Now()
	first, second := logLine(now, logEntry{id: "one", event: "granted"}), logLine(now, logEntry{id: "two", event: "granted"})
	third := logLine(now, logEntry{id: "three", event: "granted"})
	for name, tc := range map[string]struct {
		parts []string
		want  []int // events after each part
	}{
		"half a line, then the rest":           {[]string{first + second[:40], second[40:] + third}, []int{1, 3}},
		"half a line in three parts":           {[]string{first + second[:40], second[40:60], second[60:]}, []int{1, 1, 2}},
		"a line without its line end":          {[]string{first + strings.TrimSuffix(second, "\n"), "\n" + third}, []int{2, 3}},
		"half a line that is never finished":   {[]string{first + second[:40], third, third}, []int{1, 1, 2}},
		"a whole line glued to the next":       {[]string{first + strings.TrimSuffix(second, "\n"), third, third}, []int{2, 1, 2}},
		"blank lines and lines that aren't it": {[]string{first + "\n\n", "\nnot json\n[1]\n" + second, third}, []int{1, 2, 3}},
	} {
		t.Run(name, func(t *testing.T) {
			e := overviewEnv(t)
			for i, part := range tc.parts {
				appendLog(t, e, part)
				sameAsFullRead(t, e, now, fmt.Sprint("part ", i))
				if n := e.b.historyPage(histQuery{}).Total; n != tc.want[i] {
					t.Errorf("part %d: %d events, want %d", i, n, tc.want[i])
				}
			}
		})
	}
}

func TestAuditViewStartsOverWhenTheLogIsAnother(t *testing.T) {
	now := time.Now()
	line := func(id string) string { return logLine(now, logEntry{id: id, event: "granted"}) }
	write := func(t *testing.T, path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, path string)
		want   []string // newest first
	}{
		"truncated":         {func(t *testing.T, path string) { write(t, path, line("a1")) }, []string{"a1"}},
		"emptied":           {func(t *testing.T, path string) { write(t, path, "") }, nil},
		"removed":           {func(_ *testing.T, path string) { os.Remove(path) }, nil},
		"rewritten, longer": {func(t *testing.T, path string) { write(t, path, line("b1")+line("b2")+line("b3")) }, []string{"b3", "b2", "b1"}},
		"rewritten, same length": {func(t *testing.T, path string) {
			write(t, path, line("b1")+line("b2"))
			os.Chtimes(path, now, now.Add(time.Minute)) // whatever the file system's clock resolution
		}, []string{"b2", "b1"}},
		"replaced by a longer file": {func(t *testing.T, path string) {
			write(t, path+".new", line("c0")+line("a2")+line("c1"))
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
		}, []string{"c1", "a2", "c0"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := overviewEnv(t)
			ids := func() (ids []string) {
				for _, it := range e.b.historyPage(histQuery{}).Items {
					ids = append(ids, it.ID)
				}
				return ids
			}
			write(t, e.b.cfg.AuditLog, line("a1")+line("a2"))
			if got := ids(); !slices.Equal(got, []string{"a2", "a1"}) {
				t.Fatalf("before: %v", got)
			}
			tc.change(t, e.b.cfg.AuditLog)
			if got := ids(); !slices.Equal(got, tc.want) {
				t.Errorf("shows %v, want %v", got, tc.want)
			}
			sameAsFullRead(t, e, now, "after")
			appendLog(t, e, line("next"))
			if got := ids(); !slices.Equal(got, append([]string{"next"}, tc.want...)) {
				t.Errorf("then shows %v", got)
			}
		})
	}
}

// For go test -race: renders, searches and new lines at the same time.
func TestAuditViewConcurrentRenders(t *testing.T) {
	e := overviewEnv(t)
	const writers, each = 4, 25
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				r := &Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/X/y"}, Reason: "load"}, ID: fmt.Sprint(w, "-", i)}
				e.b.audit.Log(r, "asked", "", "")
				e.b.historyPage(histQuery{Q: "load"})
				e.b.audit.Log(r, "approved", "phone", "")
				e.b.auditFacts(time.Now(), nil)
			}
		})
	}
	wg.Wait()
	sameAsFullRead(t, e, time.Now(), "after the writers")
	if p, st := e.b.historyPage(histQuery{Status: "approved"}), e.b.auditLog.parsed; p.Total != writers*each || st != 2*writers*each {
		t.Errorf("%d approved from %d parsed lines, want %d from %d", p.Total, st, writers*each, 2*writers*each)
	}
}

// BenchmarkAuditLog50MB times the pages on a generated log of about 50 MB like a real one: mostly key uses by agents
// with long command lines.
func BenchmarkAuditLog50MB(b *testing.B) {
	path := filepath.Join(b.TempDir(), "audit.jsonl")
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	const lines = 23000
	for i := range lines {
		l := logEntry{ago: time.Duration(lines-i) * 2 * time.Minute, id: fmt.Sprint("use", i), event: "key-used", kind: KindSSH,
			ref: "op://Agents/router key/private key", by: KeyAutoload,
			command: fmt.Sprintf("ssh router uptime %d; %s", i, strings.Repeat("echo a longer script; ", 85))}
		if i%16 == 0 {
			l = logEntry{ago: l.ago, id: fmt.Sprint("r", i), event: "granted", reason: fmt.Sprint("deploy ", i)}
		}
		f.WriteString(logLine(now, l))
	}
	f.Close()
	newView := func() *Broker { return &Broker{cfg: Config{AuditLog: path}, audit: &Audit{path: path}} }
	b.Run("first read", func(b *testing.B) {
		for b.Loop() {
			newView().historyPage(histQuery{})
		}
	})
	br := newView()
	br.historyPage(histQuery{})
	b.Run("overview after one new line", func(b *testing.B) {
		for b.Loop() {
			br.audit.Log(&Request{RequestIn: RequestIn{Kind: KindSSH, Refs: []string{"op://Agents/router key/private key"}}, ID: "n"}, "key-used", KeyAutoload, "")
			br.auditFacts(now, nil)
			br.historyPage(histQuery{})
		}
	})
	b.Run("search", func(b *testing.B) {
		for b.Loop() {
			br.historyPage(histQuery{Q: "deploy 16"})
		}
	})
}
