package main

// Host limits for approved ssh keys. `opgate ssh-add --host router` names where the key will be used: opgate looks
// the host's keys up in known_hosts, the page and the push show the host, and the loaded key signs only on agent
// connections that ssh bound to one of those host keys (session-bind@openssh.com, OpenSSH 8.9+). A connection without
// a binding (older clients, other ssh libraries) still signs, as before, and its use is logged as unbound.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const sessionBindExt = "session-bind@openssh.com"

// hostLimit is the host an approved key may sign for: the name the agent gave, what known_hosts was searched for
// (ssh -G's hostkeyalias, or hostname and port) and the host keys found there.
type hostLimit struct {
	Name string
	Addr string
	Keys []ssh.PublicKey
}

// Label is the host for pages and notices: "router (10.0.0.1)", or just the name when that is the address.
func (h *hostLimit) Label() string {
	if h == nil {
		return ""
	}
	if h.Addr == "" || h.Addr == h.Name {
		return h.Name
	}
	return h.Name + " (" + h.Addr + ")"
}

// Fingerprints are the host keys' SHA256 fingerprints with their type.
func (h *hostLimit) Fingerprints() []string {
	var out []string
	for _, k := range h.Keys {
		out = append(out, k.Type()+" "+ssh.FingerprintSHA256(k))
	}
	return out
}

func (h *hostLimit) has(blob []byte) bool {
	for _, k := range h.Keys {
		if bytes.Equal(k.Marshal(), blob) {
			return true
		}
	}
	return false
}

// hostName is what --host takes: an ssh config alias or host name, never an ssh option.
var hostName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,252}$`)

// sshHostKeys resolves a host the way ssh would (ssh -G: aliases, HostKeyAlias, port, known_hosts files) and returns
// its keys from known_hosts. A host without keys there is an error: the limit would match nothing.
func sshHostKeys(name string) (*hostLimit, error) {
	if !hostName.MatchString(name) {
		return nil, fmt.Errorf("not a host name: %q", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/ssh", "-G", "--", name).Output()
	if err != nil {
		return nil, fmt.Errorf("ssh -G %s: %w", name, err)
	}
	return hostLimitFrom(name, string(out))
}

// hostLimitFrom is sshHostKeys with the settings ssh -G printed for name.
func hostLimitFrom(name, settings string) (*hostLimit, error) {
	cfg := map[string]string{}
	for _, l := range strings.Split(settings, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			cfg[k] = v
		}
	}
	host := cfg["hostname"]
	port, _ := strconv.Atoi(cfg["port"])
	if port == 0 {
		port = 22
	}
	if alias := cfg["hostkeyalias"]; alias != "" {
		host, port = alias, 22 // ssh stores an alias without the port, as it does a host on port 22
	}
	files := strings.Fields(cfg["userknownhostsfile"] + " " + cfg["globalknownhostsfile"])
	keys, err := knownHostKeys(files, host, port)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s (%s) has no host key in known_hosts: connect to it once first", name, host)
	}
	addr := host
	if port != 22 {
		addr = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return &hostLimit{Name: name, Addr: addr, Keys: keys}, nil
}

// knownHostKeys lists the keys known_hosts files have for host:port (hashed entries included). The knownhosts
// package only checks a key, so it is asked with a throwaway key and lists the keys it wanted in its error.
func knownHostKeys(files []string, host string, port int) ([]ssh.PublicKey, error) {
	var existing []string
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() {
			existing = append(existing, f)
		}
	}
	if len(existing) == 0 {
		return nil, nil
	}
	cb, err := knownhosts.New(existing...)
	if err != nil {
		return nil, err
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	probe, _ := ssh.NewPublicKey(pub)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	err = cb(addr, &net.TCPAddr{IP: net.IPv4zero, Port: port}, probe)
	var ke *knownhosts.KeyError
	if !errors.As(err, &ke) {
		return nil, err // nil can't happen: the probe key is new
	}
	var keys []ssh.PublicKey
	for _, k := range ke.Want {
		keys = append(keys, k.Key)
	}
	return keys, nil
}

// binding is what ssh told one agent connection about the host it connects to. The last session-bind names the host:
// ssh binds each connection once, a forwarded agent adds the next hop. forwarding sticks once any bind had it, so
// `ssh -A hop` then `ssh router` on the hop (bound to the hop as forwarded, then to the router as direct) still counts
// as a forwarded agent.
type binding struct {
	mu         sync.Mutex
	hostKey    []byte
	sessionID  []byte
	forwarding bool
}

// bind checks and records a session-bind: the host key's signature over the session identifier must verify, so a
// client can't claim a binding to a host it has no session with.
func (b *binding) bind(contents []byte) error {
	var m struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &m); err != nil {
		return fmt.Errorf("session-bind: %w", err)
	}
	hk, err := ssh.ParsePublicKey(m.HostKey)
	if err != nil {
		return fmt.Errorf("session-bind host key: %w", err)
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(m.Signature, sig); err != nil {
		return fmt.Errorf("session-bind signature: %w", err)
	}
	if err := hk.Verify(m.SessionID, sig); err != nil {
		return fmt.Errorf("session-bind: the host key's signature doesn't verify: %w", err)
	}
	b.mu.Lock()
	b.hostKey, b.sessionID, b.forwarding = m.HostKey, m.SessionID, b.forwarding || m.Forwarding
	b.mu.Unlock()
	return nil
}

func (b *binding) bound() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hostKey != nil
}

// allows reports whether a key limited to h may sign data on this connection: unbound connections may (as before
// host limits); a bound one only for the limit's host keys, for the bound session's user authentication, and not
// over a forwarded agent.
func (b *binding) allows(h *hostLimit, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hostKey == nil {
		return nil
	}
	hk, _ := ssh.ParsePublicKey(b.hostKey) // verified in bind
	if !h.has(b.hostKey) {
		return fmt.Errorf("the connection is bound to another host (%s), the key only to %s", ssh.FingerprintSHA256(hk), h.Label())
	}
	if b.forwarding {
		return fmt.Errorf("the agent is forwarded: the key only signs on a direct connection to %s", h.Label())
	}
	var req struct {
		SessionID []byte
		Rest      []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(data, &req); err != nil || !bytes.Equal(req.SessionID, b.sessionID) {
		return fmt.Errorf("not a login to %s on this connection", h.Label())
	}
	return nil
}
