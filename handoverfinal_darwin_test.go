package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const newBuild = "bbbbbbbbbbbbbbbbbbbbbbbb"

// kcBox is the secret box in a keychain store, as the service has it.
type kcBox struct{ *keychainStore }

func (k kcBox) Load(name string) ([]byte, error) { return k.load(name) }
func (k kcBox) Save(name string, b []byte) error { return k.save(name, b) }

// installEnv is a running build with the token, a standing rule that ran, an autoloaded key, and a new build that
// installs over it.
type installEnv struct {
	*env
	a        *authenticator
	kc       *fakeKC
	old, new *keychainStore
	ref      string
	ended    int // times the last copy told the service to end
}

func newInstallEnv(t *testing.T) *installEnv {
	kc := &fakeKC{items: map[string][]byte{}, gets: map[string]int{}, fail: map[string]error{}, clock: time.Unix(10, 0)}
	i := &installEnv{a: newAuthenticator("approve.example"), kc: kc, ref: "op://Agents/opgate build key/private key",
		old: &keychainStore{kc: kc, own: "store-aaaaaaaaaaaaaaaaaaaaaaaa"}, new: &keychainStore{kc: kc, own: "store-" + newBuild}}
	i.env, _ = standingEnv(t)
	i.runOld()
	i.enroll(i.a)
	i.store.set(i.ref, testKeyPEM(t))
	i.store.set(autoloadRef, i.ref)
	if err := i.old.save("service-account-token", []byte("ops_x")); err != nil {
		t.Fatal(err)
	}
	i.b.autoload(context.Background())
	peer := checkHandoverPeer
	t.Cleanup(func() { checkHandoverPeer = peer })
	checkHandoverPeer = func([]proc, string) error { return nil }
	return i
}

func (i *installEnv) runOld() {
	i.b.stBox, i.b.kcSnapshot, i.b.kcLast, i.b.kcOwn = kcBox{i.old}, i.old.snapshot, i.old.last, i.old.isOwn
	i.b.kcHanded = func() { i.ended++ }
}

// askOld is the new build's request to the running one; the owner approves what reaches the phone.
func (i *installEnv) askOld(in RequestIn) (*Result, error) {
	r, err := i.b.Submit(in, []string{"opgate.new handover", "bash ./install.sh"})
	if err != nil {
		return nil, err
	}
	if i.b.get(r.ID) != nil {
		if code, body := i.approve(i.a, r, "", 0x05); code != 200 {
			i.t.Fatalf("approve: %d %s", code, body)
		}
	}
	res := i.b.Wait(context.Background(), r)
	if res.Status != "approved" {
		return nil, errors.New(res.Error)
	}
	return &res, nil
}

func (i *installEnv) handover() {
	i.t.Helper()
	if err := handover(i.new, "/w", i.askOld); err != nil {
		i.t.Fatal(err)
	}
}

func (i *installEnv) final() {
	i.t.Helper()
	if err := finishHandover(i.new, "/w", i.askOld); err != nil {
		i.t.Fatal(err)
	}
}

// restartOld is launchd starting the old build again, after the last copy ended it and the install failed.
func (i *installEnv) restartOld() {
	i.t.Helper()
	i.old = &keychainStore{kc: i.kc, own: i.old.own}
	if err := i.old.start(func(error) {}); err != nil {
		i.t.Fatal(err)
	}
	i.b.handed, i.b.stopping = handedOver{}, false
	i.runOld()
}

// startNew is the service's start with the new build.
func (i *installEnv) startNew() {
	i.t.Helper()
	if err := i.new.start(func(err error) { i.t.Error(err) }); err != nil {
		i.t.Fatal(err)
	}
}

func (i *installEnv) phoneAsked() int { return len(i.note.asked) }

// revokeKey revokes the autoloaded key in the running build.
func (i *installEnv) revokeKey() error {
	i.t.Helper()
	k, ok := i.b.keys.LoadedRef(i.ref)
	if !ok {
		i.t.Fatal("key not autoloaded")
	}
	act := i.b.recordUse("daily", Activity{Kind: "daily", Title: "Build key", Ref: i.ref, KeyFP: k.FP}, Use{Time: time.Now()})
	_, _, err := i.b.Revoke(act.Tag, false)
	return err
}

func (i *installEnv) newHas(name string) string {
	i.t.Helper()
	v, err := i.new.load(name)
	if err != nil {
		i.t.Fatal(err)
	}
	return string(v)
}

func TestRevokeAfterTheHandoverHoldsInTheNewBuild(t *testing.T) {
	i := newInstallEnv(t)
	tick(i.env, "2026-11-30 07:45")
	i.handover()
	if _, err := i.new.load("service-account-token"); !errors.Is(err, errUnfinished) {
		t.Errorf("a copy without the last changes can run opgate: %v", err)
	}
	if _, _, err := i.b.Revoke(standingTag(t, i.env), false); err != nil {
		t.Fatal(err)
	}
	if err := i.revokeKey(); err != nil {
		t.Fatal(err)
	}
	asked := i.phoneAsked()
	i.final()
	if i.phoneAsked() != asked || i.ended != 1 {
		t.Errorf("the last copy: %d questions on the phone, %d ends of the running build", i.phoneAsked()-asked, i.ended)
	}

	i.startNew()
	n := newEnv(t)
	n.store, n.b.store, n.b.stDir, n.b.stBox = i.store, i.store, i.b.stDir, kcBox{i.new}
	n.b.autoload(context.Background())
	n.stillRevoked(i.ref)
	tick(n, "2026-12-01 07:45")
	if o, _ := outcome(t, n); !o.Scheduled.Equal(at(t, "2026-11-30 07:45")) {
		t.Errorf("the revoked rule ran in the new build: %+v", o)
	}
	if i.newHas(installKeyBlob) != "" {
		t.Error("the finished store still has the install key")
	}
}

// An install that failed after its handover is repeated with the same build.
func TestRepeatedInstallGetsTheStoreAsItIsNow(t *testing.T) {
	for name, c := range map[string]struct {
		between func(i *installEnv)
		asks    int
	}{
		"same service":      {func(*installEnv) {}, 0},
		"service restarted": {func(i *installEnv) { i.b.handed = handedOver{} }, 1},
		// the last copy was made, then the install failed: the running build has ended and started again
		"after the last copy": {func(i *installEnv) {
			i.final()
			i.restartOld()
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			i := newInstallEnv(t)
			i.handover()
			c.between(i)
			if err := i.revokeKey(); err != nil {
				t.Fatal(err)
			}
			asked := i.phoneAsked()
			i.handover()
			if n := i.phoneAsked() - asked; n != c.asks {
				t.Errorf("%d questions on the phone, want %d", n, c.asks)
			}
			i.final()
			if !strings.Contains(i.newHas(revokedKeysBlob), i.ref) {
				t.Error("the new build has the store of the failed install")
			}
		})
	}
}

// An install failed after the last copy, the old build went on and saved a Revoke: the new build's copy, put in place
// by hand later, can't run opgate. A new install at the Mac (no opgate runs) takes the old build's store.
func TestCopyOfAFailedInstallCannotUndoARevoke(t *testing.T) {
	notRunning := func(RequestIn) (*Result, error) { return nil, errNotRunning }
	i := newInstallEnv(t)
	i.handover()
	i.final()
	if _, err := i.new.load("service-account-token"); err != nil { // a command run with the new build changes nothing
		t.Fatal(err)
	}
	i.restartOld()
	if err := i.revokeKey(); err != nil {
		t.Fatal(err)
	}
	if err := i.new.start(func(error) {}); !errors.Is(err, errUnfinished) {
		t.Errorf("the new build starts with the store from before the revoke: %v", err)
	}
	if err := i.new.save("notify-settings", []byte("{}")); !errors.Is(err, errUnfinished) {
		t.Errorf("the old copy can be saved to, which makes it the newest: %v", err)
	}
	i.new.prune()
	if i.kc.items[i.old.own] == nil {
		t.Fatal("the store with the revoke is deleted")
	}

	i.new = &keychainStore{kc: i.kc, own: i.new.own}
	if err := handover(i.new, "/w", notRunning); !errors.Is(err, errNoHandover) {
		t.Fatalf("handover without a running opgate: %v", err)
	}
	if err := keychainCheck(i.new, false); err != nil {
		t.Fatal(err)
	}
	if err := finishHandover(i.new, "/w", notRunning); err != nil {
		t.Fatal(err)
	}
	i.startNew()
	if !strings.Contains(i.newHas(revokedKeysBlob), i.ref) {
		t.Error("the repeated install has no revoke")
	}
}

// The keychain is locked when the new build starts: the copy is checked at the first read that works.
func TestCopyIsCheckedOnceTheKeychainOpens(t *testing.T) {
	i := newInstallEnv(t)
	i.handover()
	i.final()
	i.restartOld()
	if err := i.revokeKey(); err != nil {
		t.Fatal(err)
	}
	i.kc.fail[i.new.own] = errKeychainLocked
	var refused error
	if err := i.new.start(func(err error) { refused = err }); err != nil || refused != nil {
		t.Fatalf("a locked keychain stops the start: %v %v", err, refused)
	}
	delete(i.kc.fail, i.new.own)
	if _, err := i.new.load("service-account-token"); !errors.Is(err, errUnfinished) || !errors.Is(refused, errUnfinished) {
		t.Errorf("load: %v, the service heard: %v", err, refused)
	}
}

// Once it has run, a build starts again although a next build's copy is newer; and a repeated install after the last
// copy needs nothing more when nothing changed and no opgate runs (launchctl failed).
func TestInstalledBuildStartsAgain(t *testing.T) {
	i := newInstallEnv(t)
	i.handover()
	i.final()
	notRunning := func(RequestIn) (*Result, error) { return nil, errNotRunning }
	if err := errors.Join(handover(i.new, "/w", notRunning), finishHandover(i.new, "/w", notRunning)); err != nil {
		t.Fatal(err)
	}
	i.startNew()
	i.new.prune()
	if i.kc.items[i.old.own] != nil {
		t.Error("the old build's item stays")
	}
	if err := i.kc.put("store-"+strings.Repeat("c", 24), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	i.new = &keychainStore{kc: i.kc, own: i.new.own}
	i.startNew()
	if i.newHas("service-account-token") != "ops_x" {
		t.Error("no token")
	}
}

// Between the last copy and the restart nothing is kept, and the owner is told.
func TestRevokeAfterTheLastCopySaysItIsNotKept(t *testing.T) {
	i := newInstallEnv(t)
	i.handover()
	i.final()
	if err := i.revokeKey(); err == nil || !strings.Contains(err.Error(), "restarting with a new build") {
		t.Errorf("revoke after the last copy: %v", err)
	}
	if i.b.keys.HasRef(i.ref) {
		t.Error("the key is still loaded")
	}
}

// The last copy goes only to the approved build with its key, and never asks the phone.
func TestLastCopyNeedsTheKey(t *testing.T) {
	i := newInstallEnv(t)
	i.handover()
	c, err := i.new.ownCopy()
	if err != nil || c.key == "" {
		t.Fatalf("%+v %v", c, err)
	}
	asked := i.phoneAsked()
	for name, in := range map[string]RequestIn{
		"no key":        {Name: newBuild},
		"wrong key":     {Name: newBuild, Key: randomID(32)},
		"another build": {Name: strings.Repeat("c", 24), Key: c.key},
	} {
		in.Kind, in.Reason, in.Final = KindHandover, "install opgate", true
		if r, err := i.b.Submit(in, nil); err == nil {
			t.Errorf("%s: got %+v", name, r.result.Status)
		}
	}
	if i.phoneAsked() != asked || i.ended != 0 || i.b.stopping {
		t.Error("a refused last copy asked the phone or stopped opgate")
	}
	in := RequestIn{Kind: KindHandover, Name: newBuild, Reason: "install opgate", Key: c.key}
	r, err := i.b.Submit(in, nil)
	if err != nil || r.Key != "" {
		t.Errorf("the request keeps the key: %v", err)
	}
}

func TestHandoverToTheRunningBuildCopiesNothing(t *testing.T) {
	i := newInstallEnv(t)
	i.new = i.old
	before, asked := string(i.kc.items[i.old.own]), i.phoneAsked()
	i.handover()
	i.final()
	if string(i.kc.items[i.old.own]) != before || i.phoneAsked() != asked || i.ended != 0 {
		t.Error("reinstalling the running build changed something")
	}
}

// Without a key (an older running build, or a copy made at the Mac) an install stops if the store changed since.
func TestCopyWithoutAKey(t *testing.T) {
	none := func(RequestIn) (*Result, error) { return nil, errors.New("asked the running build") }
	older := func(i *installEnv) handoverAsk {
		return func(RequestIn) (*Result, error) {
			m, err := i.old.snapshot()
			raw, _ := json.Marshal(m)
			return &Result{Status: "approved", Payload: raw}, err
		}
	}
	atTheMac := func(i *installEnv) {
		refused := func(RequestIn) (*Result, error) { return nil, errors.New("refused, nobody was asked: other build") }
		if err := handover(i.new, "/w", refused); !errors.Is(err, errNoHandover) {
			t.Fatal(err)
		}
		if err := keychainCheck(i.new, false); err != nil {
			t.Fatal(err)
		}
	}
	for name, copyStore := range map[string]func(i *installEnv){
		"older build": func(i *installEnv) {
			if err := handover(i.new, "/w", older(i)); err != nil {
				t.Fatal(err)
			}
		},
		"at the Mac": atTheMac,
	} {
		t.Run(name, func(t *testing.T) {
			i := newInstallEnv(t)
			copyStore(i)
			if err := keychainCheck(i.new, true); err != nil {
				t.Fatal(err)
			}
			if err := i.revokeKey(); err != nil {
				t.Fatal(err)
			}
			if err := finishHandover(i.new, "/w", none); err == nil || !strings.Contains(err.Error(), "changed after") {
				t.Fatalf("installed without the revoke: %v", err)
			}
			copyStore(i) // ./install.sh again
			if err := finishHandover(i.new, "/w", none); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(i.newHas(revokedKeysBlob), i.ref) {
				t.Error("the repeat took the old copy")
			}
		})
	}
}

// The key and the store's values stay out of the audit log.
func TestLastCopyAuditLine(t *testing.T) {
	i := newInstallEnv(t)
	log := t.TempDir() + "/audit.jsonl"
	i.b.audit = &Audit{path: log}
	i.handover()
	c, _ := i.new.ownCopy()
	i.final()
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := string(raw)
	if !strings.Contains(lines, "last copy before the restart") || slices.ContainsFunc([]string{c.key, "ops_x"}, func(s string) bool { return strings.Contains(lines, s) }) {
		t.Errorf("audit log:\n%s", lines)
	}
}

// Over the socket: the last copy ends the requests that wait, without waiting for itself (stopWait).
func TestLastCopyOverTheSocket(t *testing.T) {
	i := newInstallEnv(t)
	i.handover()
	sock := filepath.Join(os.TempDir(), "opgate-final-"+randomID(4)+".sock")
	t.Cleanup(func() { os.Remove(sock) })
	t.Setenv("OPGATE_SOCKET", sock)
	t.Cleanup(serveStoppable(t, i.b, sock))
	waiting := i.ask(cfReq)
	start := time.Now()
	if err := finishHandover(i.new, "/w", askService); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d >= stopWait {
		t.Errorf("the last copy took %s", d)
	}
	if res := i.b.Wait(context.Background(), waiting); res.Again == 0 {
		t.Errorf("a waiting request isn't asked again after the restart: %+v", res)
	}
	if i.newHas("service-account-token") != "ops_x" || i.ended != 1 {
		t.Errorf("no last copy over the socket (%d ends)", i.ended)
	}
}
