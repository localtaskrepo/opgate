package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"
)

// The running build's side of an install. The new build gets the secret box twice: after the owner's approval, to
// show that it can keep and read it, and once more right before the restart (`opgate handover --final`), so a Revoke
// or setting changed in between isn't lost. The second copy needs no approval but the key that came with the first,
// which only the approved build can read. After it this build saves nothing more, and ends.

// installKeyBlob marks a new build's copy that an install hasn't finished yet: it can't be used to run opgate. Its
// value is the key for the last copy, empty if the running build gave none (an older version, or the copy was made at the Mac).
const installKeyBlob = "install-key"

// installCopied is installKeyBlob's value once the last copy is made: opgate may start with the copy unless another
// build's item changed after it (the install failed there and the old build went on). The first start removes it.
const installCopied = "copied"

// handoverExit is how long opgate runs on after the last copy. install.sh restarts it within seconds; if the install
// fails there, launchd starts whichever build is in place, with its own up-to-date store.
const handoverExit = 30 * time.Second

// handedOver is the build the owner last approved a handover to, and its key. In memory only: after a restart the
// owner is asked again.
type handedOver struct{ build, key string }

// giveInstallKey adds a key for the last copy to the store m, which goes to the approved build.
func (b *Broker) giveInstallKey(build string, m map[string][]byte) {
	h := handedOver{build: build, key: randomID(32)}
	m[installKeyBlob] = []byte(h.key)
	b.mu.Lock()
	b.handed = h
	b.mu.Unlock()
}

// handoverUnasked answers a handover that needs no approval: to the running build itself (nothing to copy) or to the
// approved build with its key. Nil without an error: the owner decides.
func (b *Broker) handoverUnasked(in RequestIn, key string, ps []proc) (*Request, error) {
	r := &Request{RequestIn: in, ID: randomID(12), Caller: argsOf(ps), Created: b.now(), Expires: b.now(), done: make(chan struct{}), procs: ps}
	if b.kcOwn != nil && b.kcOwn(in.Name) {
		r.result = Result{Status: "approved"}
		close(r.done)
		return r, nil
	}
	if err := checkHandoverPeer(ps, in.Name); err != nil {
		return nil, err
	}
	b.mu.Lock()
	h := b.handed
	b.mu.Unlock()
	if key == "" || in.Name != h.build || subtle.ConstantTimeCompare([]byte(key), []byte(h.key)) != 1 {
		if in.Final {
			return nil, errors.New("opgate restarted since the owner approved this build")
		}
		return nil, nil
	}
	copyStore, detail := b.kcSnapshot, "the approved build again"
	if in.Final {
		copyStore, detail = b.kcLast, "the approved build, last copy before the restart"
		b.stop() // what it ends is saved before the copy
		defer b.kcHanded()
	}
	m, err := copyStore()
	if err != nil {
		return nil, err
	}
	if !in.Final {
		m[installKeyBlob] = []byte(key)
	}
	r.result = Result{Status: "approved"}
	r.result.Payload, _ = json.Marshal(m) // byte slices always encode
	close(r.done)
	b.audit.Log(r, "handed-over", "install", detail)
	return r, nil
}
