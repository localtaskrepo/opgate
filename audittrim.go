package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"
)

// keepKeyUses is how long the audit log keeps key-used lines, which are most of it; every other line stays forever.
const keepKeyUses = 90 * 24 * time.Hour

// trimFile is a new file while it is written: the trimmed log, or the local vault (localvault.go).
type trimFile interface {
	io.WriteCloser
	Sync() error
}

func createTrimFile(path string) (trimFile, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
}

// trimDaily trims the log now, then once a day.
func (a *Audit) trimDaily() {
	for {
		n, err := a.trim(time.Now(), createTrimFile)
		if n > 0 {
			log.Printf("audit log: removed %d key uses older than %d days", n, int(keepKeyUses.Hours()/24))
		}
		if err != nil {
			log.Printf("audit log: trim: %v", err)
		}
		time.Sleep(24 * time.Hour)
	}
}

// trim removes the key-used lines older than keepKeyUses, except each key's newest (`opgate creds` reads its last use
// there), and returns how many. It writes a new log next to the old one, which stays in place until the new one is
// complete on disk. New lines wait only while the ones added during the trim are copied.
func (a *Audit) trim(now time.Time, create func(path string) (trimFile, error)) (int, error) {
	a.mu.Lock()
	old, err := os.Open(a.path)
	if err != nil {
		a.mu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer old.Close()
	info, err := old.Stat()
	a.mu.Unlock()
	if err != nil {
		return 0, err
	}
	drop, err := oldKeyUses(io.NewSectionReader(old, 0, info.Size()), now)
	if err != nil || len(drop) == 0 {
		return 0, err
	}

	tmp := a.path + ".trim"
	f, err := create(tmp)
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp) // gone already once it is the log
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	err = eachRawLine(io.NewSectionReader(old, 0, info.Size()), func(i int, raw []byte) error {
		if drop[i] {
			return nil
		}
		_, err := w.Write(raw)
		return err
	})
	if err != nil {
		return 0, err
	}
	if err := errors.Join(w.Flush(), f.Sync()); err != nil {
		return 0, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := os.Stat(a.path)
	if err != nil {
		return 0, err
	}
	if !os.SameFile(info, current) || current.Size() < info.Size() {
		return 0, errors.New("the log was replaced meanwhile")
	}
	if _, err := old.Seek(info.Size(), io.SeekStart); err != nil {
		return 0, err
	}
	if _, err := io.Copy(f, old); err != nil {
		return 0, err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, a.path); err != nil {
		return 0, err
	}
	// before the next line is written: a power cut must not bring back the old log without it
	if err := syncDir(filepath.Dir(a.path)); err != nil {
		return len(drop), fmt.Errorf("the new log is in place, but its folder wasn't synced: %w", err)
	}
	return len(drop), nil
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// oldKeyUses returns the numbers of the lines to remove.
func oldKeyUses(r io.Reader, now time.Time) (map[int]bool, error) {
	type use struct {
		line int
		time time.Time
	}
	newest := map[string]use{} // by refKey
	drop := map[int]bool{}
	err := eachRawLine(r, func(i int, raw []byte) error {
		var l auditLine
		readable := raw[len(raw)-1] == '\n' && json.Unmarshal(raw, &l) == nil
		if !readable || l.Event != "key-used" || l.Time.IsZero() {
			return nil
		}
		for _, ref := range l.Refs {
			if key := refKey(ref); !l.Time.Before(newest[key].time) {
				newest[key] = use{i, l.Time}
			}
		}
		if now.Sub(l.Time) > keepKeyUses {
			drop[i] = true
		}
		return nil
	})
	for _, u := range newest {
		delete(drop, u.line)
	}
	return drop, err
}

// eachRawLine calls do with each line's number and bytes, line end included. Unlike auditLines it returns a read
// error: a trim that took it for the end of the log would lose the rest.
func eachRawLine(r io.Reader, do func(i int, raw []byte) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for i := 0; ; i++ {
		raw, err := br.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if len(raw) > 0 {
			if err := do(i, raw); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}
