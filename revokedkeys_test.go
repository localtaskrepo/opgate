package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

const autoloadRef = "op://Agents/opgate/autoload"

// restart is a new opgate with the same 1Password and secret box, after its first autoload.
func (e *env) restart() *env {
	n := newEnv(e.t)
	n.store, n.b.store, n.b.stBox = e.store, e.store, e.b.stBox
	n.b.autoload(context.Background())
	return n
}

// boxedRevoke is revokedKey with a secret box that can fail; the revoke is saved in it.
func boxedRevoke(t *testing.T) (e *env, a *authenticator, box *saveFailBox, ref, tag string) {
	t.Helper()
	box = &saveFailBox{memBlobs: &memBlobs{}}
	e, a, ref, _, tag = revokedKeyIn(t, box)
	return e, a, box, ref, tag
}

func TestRevokedKeyStaysOffAfterRestart(t *testing.T) {
	e, a, _, ref, _ := boxedRevoke(t)
	e = e.restart()
	e.stillRevoked(ref)
	if e.b.autoload(context.Background()) != true {
		t.Error("the start keeps trying although every listed key is revoked")
	}

	e.enroll(a)
	if res := e.restore(a, ref); res.Status != "approved" || !e.b.keys.HasRef(ref) {
		t.Fatalf("restore after a restart: %s %s", res.Status, res.Error)
	}
	if !e.restart().b.keys.HasRef(ref) {
		t.Error("a key loaded again with the passkey is off after the next restart")
	}
}

// While the secret box can't be read, a revoked key might load: none does.
func TestNoAutoloadUntilTheRevokesAreRead(t *testing.T) {
	e, _, box, ref, _ := boxedRevoke(t)
	other := "op://Agents/opgate other key/private key"
	e.store.set(other, testKeyPEM(t))
	e.store.set(autoloadRef, ref+"\n"+other)
	box.fail = errors.New("keychain can't be read")
	e = e.restart()
	if n := len(e.b.keys.Keys()); n != 0 {
		t.Fatalf("%d keys loaded without knowing which are revoked", n)
	}
	if e.b.autoload(context.Background()) {
		t.Error("autoload says it is done: nothing would try again")
	}
	box.fail = nil
	if !e.b.autoload(context.Background()) || !e.b.keys.HasRef(other) {
		t.Error("the other key isn't loaded once the box can be read")
	}
	e.stillRevoked(ref)
}

func TestKeyRevokeNotSaved(t *testing.T) {
	e, a, box, ref, tag := boxedRevoke(t)
	if res := e.restore(a, ref); res.Status != "approved" {
		t.Fatal(res.Error)
	}
	box.err = errors.New("keychain locked")
	e.note.done = nil
	if code, body := e.post("/u/"+tag+"/revoke", nil); code != 400 || !strings.Contains(string(body), "only until opgate restarts") {
		t.Fatalf("revoke not saved: %d %s", code, body)
	}
	if e.b.keys.HasRef(ref) {
		t.Error("the key is still loaded")
	}
	if slices.Contains(e.note.done, "revoked daily") {
		t.Error("a notice says the key is revoked, without the restart")
	}
	_, page := e.getPage("/u/" + tag)
	if !strings.Contains(page, "Revoked until opgate restarts only:") || !strings.Contains(page, `id="revoke"`) ||
		!strings.Contains(page, "keychain locked") || strings.Contains(page, "until you load it again") {
		t.Errorf("page after an unsaved revoke:\n%s", page)
	}
	if _, state := e.getPage("/u/" + tag + "/state"); !strings.Contains(state, "keychain locked") {
		t.Errorf("state after an unsaved revoke: %s", state)
	}
	if _, page := e.getPage("/"); !strings.Contains(page, "until opgate restarts only") || strings.Contains(page, "stays off until you load it again") {
		t.Error("the overview promises more than an unsaved revoke holds")
	}
	sig := e.state("/overview/state")["sig"]
	if !e.restart().b.keys.HasRef(ref) {
		t.Error("the unsaved revoke outlasted the restart: the page is wrong")
	}

	box.err = nil
	e.b.retryRevokedKeys() // every 30 seconds
	if e.state("/overview/state")["sig"] == sig {
		t.Error("an open overview doesn't reload once the revoke is saved")
	}
	if _, page := e.getPage("/u/" + tag); strings.Contains(page, "restarts only") || !strings.Contains(page, `id="restore"`) {
		t.Errorf("page after the revoke was saved:\n%s", page)
	}
	e.restart().stillRevoked(ref)
}

// Taking the reference out of the autoload field ends its revoke, but a failed read of the field doesn't.
func TestKeyRevokeEndsWithTheReference(t *testing.T) {
	e, _, _, ref, _ := boxedRevoke(t)
	e.store.mu.Lock()
	delete(e.store.v, autoloadRef)
	e.store.mu.Unlock()
	e = e.restart()
	e.store.set(autoloadRef, ref)
	e.stillRevoked(ref)

	e.store.set(autoloadRef, "# none")
	e.b.autoload(context.Background())
	e.store.set(autoloadRef, ref)
	if !e.restart().b.keys.HasRef(ref) {
		t.Error("a reference removed and added again is still revoked")
	}
}

// A revoke made while the field is read isn't ended by that read, which may be older.
func TestKeyRevokeDuringFieldRead(t *testing.T) {
	e, a, _, ref, tag := boxedRevoke(t)
	e.restore(a, ref)
	e.store.set(autoloadRef, "")
	e.store.resolve = func() {
		e.store.resolve = nil
		if _, _, err := e.b.Revoke(tag, false); err != nil {
			t.Error(err)
		}
	}
	e.b.autoload(context.Background())
	e.store.set(autoloadRef, ref)
	e.stillRevoked(ref)
	e.restart().stillRevoked(ref)
}

// A restore whose end of the revoke can't be saved loads the key now; the save is tried again.
func TestRestoreNotSavedIsRetried(t *testing.T) {
	e, a, box, ref, _ := boxedRevoke(t)
	box.err = errors.New("keychain locked")
	if res := e.restore(a, ref); res.Status != "approved" || !e.b.keys.HasRef(ref) {
		t.Fatalf("restore: %s %s", res.Status, res.Error)
	}
	e.restart().stillRevoked(ref)
	box.err = nil
	e.b.retryRevokedKeys()
	if !e.restart().b.keys.HasRef(ref) {
		t.Error("the restore was never saved")
	}
}
