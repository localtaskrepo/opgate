package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Agent is the ssh agent behind AgentSocket: opgate's own keys (autoloaded ones and approved ones with a
// lifetime) first, then the keys of the 1Password agent, so the owner's own sessions work as before. Clients can't
// add, remove or lock keys; only opgate loads them. Agents (Claude Code, Codex, Kilo, Antigravity, from the kernel's
// process chain) only get opgate's keys: 1Password sees every client as opgate, so one Touch ID for the owner's own git
// would otherwise let any agent use the owner's keys until 1Password locks.
type Agent struct {
	own      agent.Agent // the keys; approvals say how long each stays
	upstream string
	mu       sync.Mutex
	// approvals of each key in own, by fingerprint: one without an end for an autoloaded key, else one per approved
	// request, each with its own end and host. Read them through liveLocked.
	approvals map[string][]*keyMeta

	// OnUse is called (in its own goroutine) each time one of opgate's keys signs: which key, the asking process
	// chain (ssh and its parents), how often this load of the key has been used, and whether the connection was
	// bound to a host (session-bind).
	OnUse func(m keyMeta, fp string, ps []proc, bound bool)
	// OnRefuse is called when a host-limited key was refused: no running approval allows the connection's host.
	OnRefuse func(m keyMeta, fp string, ps []proc, why string)
	// OnUpstream is called when one of the 1Password agent's keys signed through opgate's agent (approved in
	// 1Password): the key's comment and the asking process chain.
	OnUpstream func(comment string, ps []proc)
}

// keyMeta is one approval of a loaded key, or its autoload.
type keyMeta struct {
	Ref    string
	Loaded time.Time
	Until  time.Time  // zero: no lifetime (autoloaded)
	Host   *hostLimit // nil: signs for any host
	Uses   int
}

var errReadOnly = errors.New("opgate agent: keys are only loaded by opgate")

func newAgent(upstream string) *Agent {
	return &Agent{own: agent.NewKeyring(), upstream: upstream, approvals: map[string][]*keyMeta{}}
}

// AddKey parses a private key (OpenSSH or PKCS#8) and loads it; ttl 0 keeps it until opgate stops. A host limit
// (approved keys only) lets it sign only on connections bound to that host or not bound at all. A key that is loaded
// already keeps its approvals: the new one is added, with its own end and host.
func (a *Agent) AddKey(pem, ref string, ttl time.Duration, host *hostLimit) error {
	raw, err := ssh.ParseRawPrivateKey([]byte(pem))
	if err != nil {
		return fmt.Errorf("not a private key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return err
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	a.mu.Lock()
	defer a.mu.Unlock()
	live := a.liveLocked(fp)
	if ttl > 0 && len(live) > 0 && live[0].Until.IsZero() {
		return nil // autoloaded already: an approval must not make it expire
	}
	if err := a.own.Add(agent.AddedKey{PrivateKey: raw, Comment: "opgate " + ref}); err != nil {
		return err
	}
	now := time.Now()
	if ttl == 0 { // autoloaded: signs for any host, and approvals add nothing to that
		a.approvals[fp] = []*keyMeta{{Ref: ref, Loaded: now}}
	} else {
		a.approvals[fp] = append(live, &keyMeta{Ref: ref, Loaded: now, Until: now.Add(ttl), Host: host})
	}
	return nil
}

// liveLocked returns the key's approvals that still run, oldest first, and unloads the key when none is left
// (a.mu held).
func (a *Agent) liveLocked(fp string) []*keyMeta {
	now := time.Now()
	return a.keepLocked(fp, func(m *keyMeta) bool { return m.Until.IsZero() || timeLeft(now, m.Until) > 0 })
}

// keepLocked drops the key's approvals that keep refuses and unloads the key when none is left (a.mu held).
func (a *Agent) keepLocked(fp string, keep func(*keyMeta) bool) []*keyMeta {
	left := slices.DeleteFunc(a.approvals[fp], func(m *keyMeta) bool { return !keep(m) })
	if len(left) > 0 {
		a.approvals[fp] = left
		return left
	}
	delete(a.approvals, fp)
	keys, _ := a.own.List()
	for _, k := range keys {
		if pk, err := ssh.ParsePublicKey(k.Blob); err == nil && ssh.FingerprintSHA256(pk) == fp {
			if err := a.own.Remove(pk); err != nil {
				log.Printf("agent: unload %s: %v", fp, err)
			}
		}
	}
	return nil
}

// ownKeys lists the keys that are loaded now; those whose last approval ended are unloaded first.
func (a *Agent) ownKeys() []*agent.Key {
	a.mu.Lock()
	defer a.mu.Unlock()
	for fp := range a.approvals {
		a.liveLocked(fp)
	}
	keys, _ := a.own.List()
	return keys
}

// LoadedRef returns the loaded key from ref, if any (its oldest approval).
func (a *Agent) LoadedRef(ref string) (LoadedKey, bool) {
	for _, k := range a.Loaded() {
		if k.Ref == ref {
			return k, true
		}
	}
	return LoadedKey{}, false
}

// Remove unloads one of opgate's keys (revoked on the phone). Revoke keeps `opgate reload` and a restart from loading an autoloaded key again.
func (a *Agent) Remove(fp string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keepLocked(fp, func(*keyMeta) bool { return false })
}

// EndApproval ends the key's approval that runs until then (revoked on the phone); its other approvals stay.
func (a *Agent) EndApproval(fp string, until time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keepLocked(fp, func(m *keyMeta) bool { return !m.Until.Equal(until) })
}

// HasRef reports whether a key from ref is loaded (and not expired).
func (a *Agent) HasRef(ref string) bool {
	_, ok := a.LoadedRef(ref)
	return ok
}

// LoadedKey is one approval of a key that is loaded now, or its autoload.
type LoadedKey struct {
	FP string
	keyMeta
}

// Loaded lists what opgate's own keys are loaded for: a key with several approvals running is listed once for each.
func (a *Agent) Loaded() []LoadedKey {
	var out []LoadedKey
	for _, k := range a.ownKeys() {
		pk, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		fp := ssh.FingerprintSHA256(pk)
		a.mu.Lock()
		for _, m := range a.approvals[fp] {
			out = append(out, LoadedKey{FP: fp, keyMeta: *m})
		}
		a.mu.Unlock()
	}
	return out
}

// Keys describes what Loaded lists (status).
func (a *Agent) Keys() []string {
	var out []string
	for _, k := range a.Loaded() {
		until := "no lifetime"
		if !k.Until.IsZero() {
			until = "until " + k.Until.Format(time.TimeOnly)
		}
		if k.Host != nil {
			until += ", only " + k.Host.Label()
		}
		out = append(out, fmt.Sprintf("%s %s (%s)", k.FP, k.Ref, until))
	}
	return out
}

func (a *Agent) isOwn(key ssh.PublicKey) bool {
	for _, k := range a.ownKeys() {
		if bytes.Equal(k.Blob, key.Marshal()) {
			return true
		}
	}
	return false
}

// session is one client connection. The asking process chain is looked up once, when first needed. The 1Password
// agent is reached over one connection per session, so a session-bind (the host ssh connects to) reaches the
// signature that follows it; opgate keeps the binding too, for host-limited keys (hostbind.go).
type session struct {
	a     *Agent
	conn  *net.UnixConn
	once  *sync.Once
	procs *[]proc
	up    *upstream
	bind  *binding
}

type upstream struct {
	mu   sync.Mutex
	conn net.Conn
	ag   agent.ExtendedAgent
}

func newSession(a *Agent, c *net.UnixConn) session {
	return session{a: a, conn: c, once: &sync.Once{}, procs: new([]proc), up: &upstream{}, bind: &binding{}}
}

// upstream dials the 1Password agent on first use; the caller holds s.up.mu.
func (s session) upstreamLocked() (agent.ExtendedAgent, error) {
	if s.up.ag == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", s.a.upstream)
		if err != nil {
			return nil, err
		}
		s.up.conn, s.up.ag = c, agent.NewClient(c)
	}
	return s.up.ag, nil
}

func (s session) close() {
	s.up.mu.Lock()
	if s.up.conn != nil {
		s.up.conn.Close()
	}
	s.up.mu.Unlock()
}

// fromAgent: the asking process isn't the owner's own session, so it gets only opgate's keys. That is when an agent
// app is among its ancestors (kernel facts, identity.go), an ancestor has no executable path (deleted while running:
// it can't be told apart, so it counts as an agent), or no ancestor within ownerRootDepth is one of the owner's roots
// (ownerRoot): a process an agent detached (double fork, nohup, setsid, tmux -d) is reparented to launchd and carries
// no agent.
func (s session) fromAgent() bool {
	root := false
	for i, p := range s.callerChain() {
		if i == 0 {
			continue
		}
		if p.Exe == "" || procLabel(p) != "" {
			return true
		}
		root = root || i < ownerRootDepth && ownerRoot(p.Exe)
	}
	return !root
}

// ownerRootDepth: the owner's root must be among the first processes of the chain (the asking one included), as
// before procChain walked to launchd; an agent is looked for in the whole chain.
const ownerRootDepth = 8

var errOwnerKeys = errors.New("opgate agent: agents can't use the owner's 1Password keys (load the key with opgate ssh-add)")

func (s session) callerChain() []proc {
	if s.conn != nil {
		s.once.Do(func() { *s.procs = peerProcs(s.conn) })
	}
	return *s.procs
}

// used counts a signature with one of opgate's own keys for the approval that allowed it and reports it.
func (s session) used(key ssh.PublicKey, m *keyMeta) {
	s.a.mu.Lock()
	m.Uses++
	snap := *m
	s.a.mu.Unlock()
	if s.a.OnUse != nil {
		go s.a.OnUse(snap, ssh.FingerprintSHA256(key), s.callerChain(), s.bind.bound())
	}
}

// approvalFor picks the running approval that lets the key sign on this connection. When several do: one limited to
// the host on a connection bound to it, one without a limit on an unbound connection, then the one that ends last.
// When none does, the refusal is logged and reported.
func (s session) approvalFor(key ssh.PublicKey, data []byte) (*keyMeta, error) {
	fp := ssh.FingerprintSHA256(key)
	bound := s.bind.bound()
	s.a.mu.Lock()
	live := slices.Clone(s.a.liveLocked(fp))
	s.a.mu.Unlock()
	if len(live) == 0 {
		return nil, errors.New("opgate agent: the key's approval has ended")
	}
	fits := func(m *keyMeta) bool { return (m.Host != nil) == bound }
	var best *keyMeta
	var why []string
	for _, m := range live {
		if m.Host != nil {
			if err := s.bind.allows(m.Host, data); err != nil {
				if !slices.Contains(why, err.Error()) {
					why = append(why, err.Error())
				}
				continue
			}
		}
		if best == nil || fits(m) && !fits(best) || fits(m) == fits(best) && m.Until.After(best.Until) {
			best = m
		}
	}
	if best != nil {
		return best, nil
	}
	reason := strings.Join(why, "; ")
	log.Printf("agent: refused %s: %s", fp, reason)
	if s.a.OnRefuse != nil {
		s.a.mu.Lock()
		m := *live[0]
		s.a.mu.Unlock()
		go s.a.OnRefuse(m, fp, s.callerChain(), reason)
	}
	return nil, fmt.Errorf("opgate agent: %s", reason)
}

func (s session) List() ([]*agent.Key, error) {
	keys := s.a.ownKeys()
	if s.fromAgent() {
		return keys, nil
	}
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	if up, err := s.upstreamLocked(); err == nil {
		if more, err := up.List(); err == nil {
			keys = append(keys, more...)
		}
	}
	return keys, nil
}

func (s session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(key, data, 0)
}

func (s session) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if s.a.isOwn(key) {
		own, ok := s.a.own.(agent.ExtendedAgent)
		if !ok {
			return nil, errors.New("opgate agent: the keyring can't sign with flags")
		}
		m, err := s.approvalFor(key, data)
		if err != nil {
			return nil, err
		}
		sig, err := own.SignWithFlags(key, data, flags)
		if err == nil {
			s.used(key, m)
		}
		return sig, err
	}
	if s.fromAgent() {
		log.Printf("agent: refused an agent the owner's key %s", ssh.FingerprintSHA256(key))
		return nil, errOwnerKeys
	}
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	up, err := s.upstreamLocked()
	if err != nil {
		return nil, fmt.Errorf("1Password agent: %w", err)
	}
	sig, err := up.SignWithFlags(key, data, flags)
	if err == nil && s.a.OnUpstream != nil {
		comment := ssh.FingerprintSHA256(key)
		if keys, lerr := up.List(); lerr == nil {
			for _, k := range keys {
				if bytes.Equal(k.Blob, key.Marshal()) && k.Comment != "" {
					comment = k.Comment
				}
			}
		}
		go s.a.OnUpstream(comment, s.callerChain())
	}
	return sig, err
}

func (s session) Add(agent.AddedKey) error       { return errReadOnly }
func (s session) Remove(ssh.PublicKey) error     { return errReadOnly }
func (s session) RemoveAll() error               { return errReadOnly }
func (s session) Lock([]byte) error              { return errReadOnly }
func (s session) Unlock([]byte) error            { return errReadOnly }
func (s session) Signers() ([]ssh.Signer, error) { return nil, errReadOnly }

// Extension records session-bind@openssh.com (the host ssh connects to, for host-limited keys) and passes
// extensions on to the 1Password agent over the session's connection for the owner's sessions, so the binding
// applies to the signature that follows (1Password shows the host in its prompt).
func (s session) Extension(t string, contents []byte) ([]byte, error) {
	if t == sessionBindExt {
		if err := s.bind.bind(contents); err != nil {
			log.Printf("agent: %v", err)
			return nil, err
		}
	}
	if s.fromAgent() {
		if t == sessionBindExt {
			return nil, nil
		}
		return nil, agent.ErrExtensionUnsupported
	}
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	up, err := s.upstreamLocked()
	if err != nil {
		if t == sessionBindExt {
			return nil, nil // bound here
		}
		return nil, agent.ErrExtensionUnsupported
	}
	res, err := up.Extension(t, contents)
	if t == sessionBindExt && err != nil {
		return nil, nil // bound here; the 1Password agent may not take it
	}
	return res, err
}

// Serve listens on path (0600) until the listener fails.
func (a *Agent) Serve(path string) error {
	os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return err
	}
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			s := newSession(a, c)
			defer s.close()
			// ServeAgent returns only with an error; EOF is the client hanging up
			if err := agent.ServeAgent(s, c); !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				log.Printf("agent: %v", err)
			}
		}()
	}
}
