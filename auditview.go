package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// auditView is the audit log as the overview and the history show it, kept in memory: each render reads only the
// lines added since the last one. It holds every event of the log, but not the raw lines.
type auditView struct {
	mu sync.Mutex // held while reading the log and while using what it says
	auditState
}

type auditState struct {
	items      []*HistItem          // the history, oldest first
	pending    map[string]*HistItem // by request id: asked, no outcome in the log yet
	approvedBy map[string]string    // kind + refs -> "Mon 15:04 approval: reason", the newest approval of that set
	facts      []auditFact          // what the overview counts, oldest first
	names      map[string][]string  // refs -> itemNames, shared by the facts

	file   os.FileInfo // the log at the last read
	offset int64       // the end of the last line taken in
	last   []byte      // that line as read (with blank lines after it), to notice a log that was rewritten in place
	failed bool        // the last read ended early: start over
	parsed int         // lines parsed since the last start
}

// auditFact is what the overview's numbers and failures need of one line.
type auditFact struct {
	Time             time.Time
	ID, Event, By    string
	Kind             string
	Agent            string
	Names            []string // the items used (itemNames)
	Detail           string   // error, scheduled runs and log-gap only
	Lost             int      // log-gap only: the events that couldn't be written
	Title            string   // error only: what was asked for
	Unanswered       bool
	ScheduledRefused bool // a scheduled run that never got its values
}

// refresh takes in what was added to the log since the last call. It starts over when the log is another file or its
// earlier content changed. The caller holds v.mu.
func (v *auditView) refresh(path string) {
	f, err := os.Open(path)
	if err != nil {
		v.auditState = auditState{}
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		v.auditState = auditState{}
		return
	}
	if v.file == nil || !v.continues(f, info) {
		v.auditState = auditState{pending: map[string]*HistItem{}, approvedBy: map[string]string{}, names: map[string][]string{}}
	} else if info.Size() == v.file.Size() {
		return
	}
	v.file = info
	br := bufio.NewReaderSize(io.NewSectionReader(f, v.offset, info.Size()-v.offset), 64<<10)
	for {
		raw, err := br.ReadBytes('\n')
		line := bytes.TrimRight(raw, "\r\n")
		ok := len(line) == 0 || v.add(line)
		if err == nil || ok { // an unfinished last line is read again once there is more of it
			v.offset += int64(len(raw))
			if len(line) == 0 {
				v.last = append(v.last, raw...)
			} else {
				v.last = raw
			}
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("audit log: %v", err)
				v.failed = true
			}
			return
		}
	}
}

// continues reports whether the log is the one read before, with at most lines added.
func (v *auditView) continues(f *os.File, info os.FileInfo) bool {
	if v.failed || !os.SameFile(v.file, info) || info.Size() < v.file.Size() {
		return false
	}
	if info.Size() == v.file.Size() {
		return info.ModTime().Equal(v.file.ModTime())
	}
	now := make([]byte, len(v.last)+1)
	if _, err := f.ReadAt(now, v.offset-int64(len(v.last))); err != nil || !bytes.HasPrefix(now, v.last) {
		return false
	}
	// a last line taken in without its line end must not have grown
	return len(v.last) == 0 || bytes.HasSuffix(v.last, []byte("\n")) || now[len(v.last)] == '\n' || now[len(v.last)] == '\r'
}

// add takes in one line; false if it can't be read.
func (v *auditView) add(line []byte) bool {
	v.parsed++
	var l auditLine
	if json.Unmarshal(line, &l) != nil {
		return false
	}
	agent := describe(l.Caller).Agent
	v.addItem(l, agent)
	v.addFact(l, agent)
	return true
}

// unanswered: an error's detail that says the request ended before the owner decided, so nothing failed.
func unanswered(detail string) bool {
	return strings.Contains(detail, "client went away") || detail == restartedDetail
}

func (v *auditView) addFact(l auditLine, agent string) {
	if l.Kind == KindEnroll {
		return
	}
	if agent == "" {
		agent = "Terminal or other"
	}
	fact := auditFact{Time: l.Time, ID: l.ID, Event: l.Event, By: l.By, Kind: l.Kind, Agent: agent}
	switch {
	case l.By == "standing":
		fact.Detail, fact.ScheduledRefused = l.Detail, l.Event == "error"
	case l.Event == "error":
		fact.Detail, fact.Unanswered, fact.Title = l.Detail, unanswered(l.Detail), "a request"
		if len(l.Refs) > 0 && (l.Kind == KindSecrets || l.Kind == KindSSH || l.Kind == KindRestore || l.Kind == KindStore) {
			fact.Title = pageTitle(&Request{RequestIn: RequestIn{Kind: l.Kind, Refs: l.Refs}})
		}
	case l.Event == "log-gap":
		fact.Detail, fact.Lost = l.Detail, l.Lost
	case !slices.Contains([]string{"asked", "approved", "denied", "expired", "granted", "key-used", "routed", "notify-failed"}, l.Event):
		return
	}
	key := strings.Join(l.Refs, "\n")
	names, ok := v.names[key]
	if !ok {
		names = itemNames(l.Refs)
		v.names[key] = names
	}
	fact.Names = names
	v.facts = append(v.facts, fact)
}

// readFacts returns what the overview counts, up to the log's newest line. The list is only ever appended to, so the
// caller can read it without the lock.
func (v *auditView) readFacts(path string) []auditFact {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.refresh(path)
	return v.facts
}

// itemNames are the items refs belong to, each once, without the owner's own 1Password keys.
func itemNames(refs []string) []string {
	var names []string
	for _, ref := range refs {
		name := capitalize(friendlyItem(normalizeRef(ref)))
		if strings.EqualFold(name, "opgate") {
			name = "opgate control item"
		}
		if !strings.HasPrefix(ref, "1Password: ") && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}
