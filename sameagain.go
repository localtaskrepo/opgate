package main

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"slices"
)

// A scheduled job (started by launchd) has no agent or terminal session a "same again" grant could be tied to, so by
// default each of its runs asks. The control item's optional field "same-again", which only the owner can edit, lists
// the scripts that get the choice anyway: one absolute path per line, # comments. Their grant is tied to the script
// (path, content, subcommand), the folder and the references alone, so any process of the user that runs the same
// script there gets the values while it lasts (SECURITY.md).

// sameAgainList is what a read of the field gave.
type sameAgainList struct {
	scripts []string
	errs    []error // lines left out, or why the field can't be read
}

func parseSameAgain(raw string) *sameAgainList {
	l := &sameAgainList{}
	for _, s := range fieldLines(raw) {
		if !filepath.IsAbs(s) || filepath.Clean(s) != s {
			l.errs = append(l.errs, fmt.Errorf("%q is not an absolute, clean path", s))
			continue
		}
		l.scripts = append(l.scripts, s)
	}
	return l
}

// sameAgain reads the list from the control item, cached like the standing rules. A missing field means no
// scripts. A failed read gives no scripts and its error, until the next read after controlRetry.
func (b *Broker) sameAgain() *sameAgainList {
	b.saMu.Lock()
	defer b.saMu.Unlock()
	if b.saCache != nil && timeLeft(b.now(), b.saUntil) > 0 {
		return b.saCache
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	raw, _, err := b.readControlField(ctx, "same-again")
	if err != nil {
		b.saCache, b.saUntil = &sameAgainList{errs: []error{err}}, b.controlRetryAt()
		return b.saCache
	}
	l := parseSameAgain(raw)
	for _, e := range l.errs {
		log.Printf("same-again: %v", e)
	}
	b.saCache, b.saUntil = l, b.now().Add(b.stCacheFor)
	return l
}

// forgetSameAgain makes the next look at the list read the control item again (`opgate reload`).
func (b *Broker) forgetSameAgain() {
	b.saMu.Lock()
	b.saCache = nil
	b.saMu.Unlock()
}

// jobIdent is what a grant is tied to for a caller without a session (identify gave none): the script that called
// opgate and its folder when the owner listed that script, else "" (no "same again"). The list is looked at for every
// request, so a script taken off it no longer gets a grant that is still running.
func (b *Broker) jobIdent(ps []proc) string {
	s := callerScript(ps)
	if s.id == "" || s.unreadable || ps[1].Cwd == "" || !slices.Contains(b.sameAgain().scripts, filepath.Clean(s.file)) {
		return ""
	}
	return s.id + "|cwd:" + ps[1].Cwd + "|job"
}

// sameAgainStatus lists the scripts and the lines left out (or why the field can't be read) for `opgate status`.
func (b *Broker) sameAgainStatus() []string {
	l := b.sameAgain()
	out := slices.Clone(l.scripts)
	for _, e := range l.errs {
		out = append(out, "left out: "+e.Error())
	}
	return out
}
