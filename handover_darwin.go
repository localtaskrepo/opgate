package main

// `opgate handover` (install.sh): a new build asks the running service for opgate's keychain store, the
// owner approves it with the passkey on the phone, and the new build writes it into an item of its own, which it
// reads without a prompt. That replaces "Always Allow" at the Mac, which nobody answers while the owner is away.
// `opgate handover --final` gets the store once more right before the restart (handover.go).
// The passkey is the gate, as the prompt was: anything on this Mac can sign a build with the local signing identity
// without asking, so the signature check below only makes sure the asker is an opgate build at all.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// errNoHandover: no handover was asked for (opgate not running or before 0.23.0, a build that isn't signed with the
// local signing identity); install.sh then asks at the Mac instead (keychain-check), or stops with --phone-only.
var errNoHandover = errors.New("no running opgate can hand over its keychain store")

// handoverAsk sends a handover request to the running opgate (askService; the tests' own).
type handoverAsk func(RequestIn) (*Result, error)

var errNotRunning = errors.New("opgate isn't running")

func askService(in RequestIn) (*Result, error) {
	c, err := dial()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotRunning, err)
	}
	c.Close()
	return request(in, "")
}

// handover is the new build's side: it gets a copy of the running build's store, also when it has one from an install
// that failed, as that may be old. Nothing to do when the running build is this one.
func handover(s *keychainStore, cwd string, ask handoverAsk) error {
	c, err := s.ownCopy()
	if err != nil {
		return err
	}
	in, err := handoverRequest(cwd, s)
	if err != nil {
		return err
	}
	in.Key = c.key
	res, err := ask(in)
	switch {
	case errors.Is(err, errNotRunning) && c.exists && !c.unfinished:
		return nil // installed before, so it is the store opgate last ran with
	case errors.Is(err, errNotRunning):
		return fmt.Errorf("%w: %w", errNoHandover, err)
	// a build before 0.23.0, or a refused peer (ad-hoc signed, other build): nobody was asked
	case err != nil && (strings.Contains(err.Error(), `unknown kind "handover"`) || strings.Contains(err.Error(), "nobody was asked")):
		if c.exists { // another build runs, so this copy may be old: keychain-check takes a new one
			if err := s.dropOwn(); err != nil {
				return err
			}
		}
		return fmt.Errorf("%w: %w", errNoHandover, err)
	case err != nil:
		return err
	case len(res.Payload) == 0:
		return nil // the running build is this one
	}
	return s.adoptAnswer(res, false)
}

// finishHandover makes the new build's copy the store it will run with: the running build's as it is now, after which
// that one saves nothing more. Without a key it can only check that nothing changed since the copy.
func finishHandover(s *keychainStore, cwd string, ask handoverAsk) error {
	c, err := s.ownCopy()
	if err != nil || c.exists && !c.unfinished {
		return err
	}
	if c.key == "" {
		return s.finishUnchanged()
	}
	in, err := handoverRequest(cwd, s)
	if err != nil {
		return err
	}
	in.Key, in.Final = c.key, true
	res, err := ask(in)
	if err != nil {
		return err
	}
	return s.adoptAnswer(res, true)
}

func handoverRequest(cwd string, s *keychainStore) (RequestIn, error) {
	exe, err := os.Executable()
	id := strings.TrimPrefix(s.ownAccount(), keychainStoreAccount+"-")
	return RequestIn{Kind: KindHandover, Name: id, Cwd: cwd,
		Reason: fmt.Sprintf("install opgate %s: the new build (%s, build %s) takes over the running opgate's keychain store "+
			"(service account token, push key, settings, local vault key), so it starts without a prompt at the Mac", version, shortHome(exe), id)}, err
}

// checkHandoverPeer refuses a handover to anything but a running opgate build signed like this one, whose
// executable is the build named in the request. A variable for the tests.
var checkHandoverPeer = func(ps []proc, id string) error {
	if len(ps) == 0 || ps[0].Exe == "" {
		return errors.New("can't tell which process asks")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-d", "-r-", self).CombinedOutput()
	if err != nil {
		return fmt.Errorf("reading this build's signature: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_, req, ok := strings.Cut(string(out), "designated => ")
	req = strings.TrimSpace(req)
	if !ok || strings.Contains(req, "cdhash") {
		return errors.New("this build is ad-hoc signed: a handover needs the local signing identity (make-signing-cert.sh)")
	}
	// the running process (by pid, not its file, which could be swapped after it started)
	if out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "-R="+req, strconv.Itoa(ps[0].PID)).CombinedOutput(); err != nil {
		return fmt.Errorf("%s isn't an opgate build signed like this one: %s", ps[0].Exe, strings.TrimSpace(string(out)))
	}
	got, err := fileBuildID(ps[0].Exe)
	if err != nil {
		return err
	}
	if got != id {
		return fmt.Errorf("%s is build %s, not %s", ps[0].Exe, got, id)
	}
	return nil
}
