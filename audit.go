package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"iter"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Caps for what one audit line keeps: a heredoc in a command line or a pasted file as the reason must not make
// lines that readers choke on.
const (
	auditMaxReason = 1000
	auditMaxArg    = 2000
)

// Audit appends one JSON line per event (asked, approved, denied, expired, granted, ...). No secret values.
type Audit struct {
	mu   sync.Mutex
	path string
	lost lostEvents
}

func (a *Audit) Log(r *Request, event, by, detail string) {
	if a == nil || a.path == "" {
		return
	}
	caller := make([]string, len(r.Caller))
	for i, c := range r.Caller {
		caller[i] = clip(c, auditMaxArg)
	}
	line, _ := json.Marshal(map[string]any{
		"time": time.Now().Format(time.RFC3339), "id": r.ID, "event": event, "kind": r.Kind, "refs": r.Refs,
		"ttl": r.TTL.String(), "reason": clip(r.Reason, auditMaxReason), "caller": caller, "cwd": r.Cwd, "by": by,
		"project": r.Asker.Project, "root": r.Asker.Root, "host": r.Host,
		"detail": clip(detail, auditMaxArg),
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.append(line); err != nil {
		log.Printf("audit: %v", err)
		a.lost.add(time.Now(), err)
	}
}

// lostEvents are the events that couldn't be written since the last one that could.
type lostEvents struct {
	n           int
	first, last time.Time
	cause       string // of the last one, without the path: the locked page shows it
}

func (l *lostEvents) add(at time.Time, err error) {
	if l.n == 0 {
		l.first = at
	}
	l.n++
	l.last, l.cause = at, err.Error()
	var pe *fs.PathError
	if errors.As(err, &pe) {
		l.cause = pe.Err.Error()
	}
}

// failing returns the events lost so far while the log can't be written; n is 0 when the last write worked.
func (a *Audit) failing() lostEvents {
	if a == nil {
		return lostEvents{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lost
}

// append writes one line, after a log-gap line when events before it were lost. The caller holds a.mu.
func (a *Audit) append(line []byte) error {
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := endCutOffLine(f); err != nil {
		return err
	}
	if a.lost.n > 0 {
		gap, _ := json.Marshal(auditLine{Time: time.Now().Truncate(time.Second), ID: randomID(6), Event: "log-gap",
			Detail: a.lost.cause, Lost: a.lost.n, LostFrom: a.lost.first, LostTo: a.lost.last})
		if _, err := f.Write(append(gap, '\n')); err != nil {
			return err
		}
		a.lost = lostEvents{}
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// endCutOffLine ends a last line that a failed write left without its line end, so the next one isn't glued to it.
func endCutOffLine(f *os.File) error {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil || last[0] == '\n' {
		return err
	}
	_, err = f.Write([]byte("\n"))
	return err
}

// auditLines yields the log's lines, however long (a too-long line must not end the reading, as with
// bufio.Scanner's limit).
func auditLines(r io.Reader) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		br := bufio.NewReaderSize(r, 64<<10)
		for {
			line, err := br.ReadBytes('\n')
			if line = bytes.TrimRight(line, "\r\n"); len(line) > 0 && !yield(line) {
				return
			}
			if err != nil {
				if err != io.EOF {
					log.Printf("audit log: %v", err)
				}
				return
			}
		}
	}
}
