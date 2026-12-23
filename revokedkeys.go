package main

import (
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"slices"
	"time"
)

// revokedKeysBlob is the secret box's entry with the autoloaded keys revoked on the phone (JSON, a list of
// references). Not in a file: any process of the user could delete it and get the key back at the next restart.
const revokedKeysBlob = "autoload-revoked"

// loadRevokedKeys reads the revoked keys from the secret box once. Until that worked, autoload loads no key: a
// revoked one might be among them.
func (b *Broker) loadRevokedKeys() error {
	b.mu.Lock()
	loaded := b.revokedRefsKept != nil
	b.mu.Unlock()
	if loaded {
		return nil
	}
	var refs []string
	if b.stBox != nil {
		raw, err := b.stBox.Load(revokedKeysBlob)
		if err == nil && raw != nil {
			err = json.Unmarshal(raw, &refs)
		}
		if err != nil {
			return fmt.Errorf("reading the revoked ssh keys: %w", err)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revokedRefsKept != nil {
		return nil
	}
	b.revokedRefsKept = map[string]bool{}
	for _, ref := range refs {
		b.revokedRefsKept[ref] = true
		if b.revokedRefs[ref] == 0 {
			b.revokeKeyLocked(ref)
		}
	}
	return nil
}

// revokeKeyLocked marks an autoloaded key as revoked, under a new number (b.mu held); saveRevokedKeys keeps it.
func (b *Broker) revokeKeyLocked(ref string) {
	b.revokes++
	b.revokedRefs[ref] = b.revokes
}

// retireRevokedKeys forgets the revokes of references the owner took out of the autoload field, whose lines are refs.
// Only revokes up to number last, the newest when that read of the field began: the read may be older than the rest.
func (b *Broker) retireRevokedKeys(refs []string, last int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	maps.DeleteFunc(b.revokedRefs, func(ref string, n int) bool { return n <= last && !slices.Contains(refs, ref) })
}

// saveRevokedKeys writes the revoked keys to the secret box if it holds others. Saves are one at a time, each with
// the state at its start, so the last one written is the newest.
func (b *Broker) saveRevokedKeys() error {
	b.revokedSave.Lock()
	defer b.revokedSave.Unlock()
	err := b.loadRevokedKeys()
	b.mu.Lock()
	now := map[string]bool{}
	for ref := range b.revokedRefs {
		now[ref] = true
	}
	same := maps.Equal(now, b.revokedRefsKept)
	b.mu.Unlock()
	if err == nil && !same && b.stBox != nil {
		raw, _ := json.Marshal(slices.Sorted(maps.Keys(now))) // strings always encode
		if err = b.stBox.Save(revokedKeysBlob, raw); err != nil {
			err = fmt.Errorf("saving the revoked ssh keys: %w", err)
		}
	}
	why := ""
	if err != nil {
		why = err.Error()
	}
	b.mu.Lock()
	changed := why != b.revokedRefsErr || !same
	b.revokedRefsErr = why
	if err == nil {
		b.revokedRefsKept = now
	}
	b.mu.Unlock()
	if changed {
		b.changes.publish() // open pages say whether the revoke is kept
	}
	return err
}

// retryRevokedKeys saves what an earlier save couldn't.
func (b *Broker) retryRevokedKeys() {
	if err := b.saveRevokedKeys(); err != nil && !secretBoxLockedErr(err) { // logged once already
		log.Printf("autoload: %v", err)
	}
}

// retryRevokedKeysLoop runs retryRevokedKeys for as long as the service runs.
func (b *Broker) retryRevokedKeysLoop() {
	for {
		time.Sleep(30 * time.Second)
		b.retryRevokedKeys()
	}
}

// keyRevokeUnkeptLocked says why the key's revoke isn't in the secret box ("" when it is, or the key isn't revoked):
// such a revoke holds until opgate restarts only (b.mu held).
func (b *Broker) keyRevokeUnkeptLocked(ref string) string {
	switch {
	case b.revokedRefs[ref] == 0 || b.revokedRefsKept[ref]:
		return ""
	case b.revokedRefsErr != "":
		return b.revokedRefsErr
	}
	return "not saved yet"
}

// unkept says why the activity's revoke isn't in the secret box, so it ends when opgate restarts ("": it is kept, or
// there is none to keep).
func (b *Broker) unkept(a Activity) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case !a.Revoked:
		return ""
	case a.Kind == "standing":
		return b.revokeUnkeptLocked(a.Rule) // the same state as `opgate status`, also after the tick saved it
	case a.Kind == "daily":
		return b.keyRevokeUnkeptLocked(a.Ref)
	}
	return ""
}
