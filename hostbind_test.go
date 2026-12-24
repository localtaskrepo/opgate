package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sessionBind is what ssh sends after the key exchange: the host key, the session identifier and the host's
// signature over it (signer signs; a forged bind passes another key's signature).
func sessionBind(t *testing.T, host, signer ssh.Signer, sessionID []byte, forwarding bool) []byte {
	t.Helper()
	sig, err := signer.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{host.PublicKey().Marshal(), sessionID, ssh.Marshal(sig), forwarding})
}

// userauth is the data ssh asks the agent to sign for a publickey login (RFC 4252 section 7).
func userauth(sessionID []byte, key ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		SessionID []byte
		Msg       byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		Key       []byte
	}{sessionID, 50, "admin", "ssh-connection", "publickey", true, key.Type(), key.Marshal()})
}

// connect serves one agent connection the way Serve does (without a unix socket: no process chain).
func connect(t *testing.T, a *Agent) agent.ExtendedAgent {
	t.Helper()
	c1, c2 := net.Pipe()
	s := newSession(a, nil)
	go func() {
		agent.ServeAgent(s, c1)
		c1.Close()
		s.close()
	}()
	t.Cleanup(func() { c2.Close() })
	return agent.NewClient(c2)
}

func randomSessionID() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func TestHostLimitedKey(t *testing.T) {
	router, other := newSigner(t), newSigner(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "router")
	a := newAgent("/nonexistent")
	limit := &hostLimit{Name: "router", Addr: "10.0.0.1", Keys: []ssh.PublicKey{router.PublicKey()}}
	if err := a.AddKey(string(pem.EncodeToMemory(block)), "op://Agents/opgate router key/private key", time.Hour, limit); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var refused, used []string
	a.OnRefuse = func(m keyMeta, fp string, ps []proc, why string) {
		mu.Lock()
		refused = append(refused, why)
		mu.Unlock()
	}
	a.OnUse = func(m keyMeta, fp string, ps []proc, bound bool) {
		mu.Lock()
		used = append(used, map[bool]string{true: "bound", false: "unbound"}[bound])
		mu.Unlock()
	}
	keys, _ := connect(t, a).List()
	pk, _ := ssh.ParsePublicKey(keys[0].Blob)

	// bound to the approved host: signs
	c, sid := connect(t, a), randomSessionID()
	if _, err := c.Extension(sessionBindExt, sessionBind(t, router, router, sid, false)); err != nil {
		t.Fatalf("session-bind refused: %v", err)
	}
	if _, err := c.Sign(pk, userauth(sid, pk)); err != nil {
		t.Fatalf("refused on the approved host: %v", err)
	}
	// the same connection, data for another session: refused
	if _, err := c.Sign(pk, userauth(randomSessionID(), pk)); err == nil {
		t.Fatal("signed a login for another session")
	}

	// bound to another host: refused and reported
	c, sid = connect(t, a), randomSessionID()
	if _, err := c.Extension(sessionBindExt, sessionBind(t, other, other, sid, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sign(pk, userauth(sid, pk)); err == nil {
		t.Fatal("signed on a connection bound to another host")
	}

	// forwarded agent to the approved host: refused
	c, sid = connect(t, a), randomSessionID()
	c.Extension(sessionBindExt, sessionBind(t, router, router, sid, true))
	if _, err := c.Sign(pk, userauth(sid, pk)); err == nil {
		t.Fatal("signed over a forwarded agent")
	}

	// ssh -A hop, then ssh router on the hop: ssh binds the forwarded connection to the hop (forwarding), then the
	// hop's ssh binds it to the router (not forwarding). Still a forwarded agent: refused
	c, sid = connect(t, a), randomSessionID()
	if _, err := c.Extension(sessionBindExt, sessionBind(t, other, other, randomSessionID(), true)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Extension(sessionBindExt, sessionBind(t, router, router, sid, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sign(pk, userauth(sid, pk)); err == nil {
		t.Fatal("signed for the next hop of a forwarded agent")
	}

	// a bind the host key didn't sign is refused, so the connection stays bound to nothing it can't prove
	c, sid = connect(t, a), randomSessionID()
	if _, err := c.Extension(sessionBindExt, sessionBind(t, router, other, sid, false)); err == nil {
		t.Fatal("accepted a forged session-bind")
	}

	// unbound (old client): signs as before
	if _, err := connect(t, a).Sign(pk, []byte("x")); err != nil {
		t.Fatalf("unbound connection refused: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		r, u, nr, nu := strings.Join(refused, "|"), strings.Join(used, ","), len(refused), len(used)
		mu.Unlock()
		if nr == 4 && nu == 2 {
			if !strings.Contains(r, "another host") || !strings.Contains(r, "not a login") || !strings.Contains(r, "forwarded") {
				t.Fatalf("refusals: %s", r)
			}
			if strings.Count(u, "unbound") != 1 {
				t.Fatalf("uses: %s", u)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refused %s, used %s", r, u)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A refused key is logged with its reference and the reason, and is no use: no activity, no notice, no count.
func TestKeyRefusedIsLoggedNotUsed(t *testing.T) {
	e := newEnv(t)
	e.b.audit = &Audit{path: filepath.Join(t.TempDir(), "audit.jsonl")}
	ref, why := "op://Agents/opgate router key/private key", "connection bound to another host"
	e.b.keyRefused(keyMeta{Ref: ref}, "SHA256:x", []proc{{PID: 1, Args: "ssh other uptime"}}, why)
	raw, err := os.ReadFile(e.b.audit.path)
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		Event, Kind, Reason, Detail string
		Refs                        []string
	}
	if err := json.Unmarshal(raw, &l); err != nil { // also fails on a second line
		t.Fatalf("%v: %s", err, raw)
	}
	if l.Event != "key-refused" || l.Kind != KindSSH || !slices.Equal(l.Refs, []string{ref}) || l.Detail != why || !strings.Contains(l.Reason, "ssh other uptime") {
		t.Errorf("audit line %s", raw)
	}
	if u := auditUses(e.b.audit.path, time.Now()); len(u) != 0 {
		t.Errorf("counted as a use: %v", u)
	}
	e.note.mu.Lock()
	defer e.note.mu.Unlock()
	if len(e.b.activity) != 0 || len(e.note.done) != 0 {
		t.Errorf("recorded as a use: activities %v, notices %v", e.b.activity, e.note.done)
	}
}

// A key without a limit signs on any bound connection, and an agent connection's session-bind is answered (it was
// refused before host limits).
func TestUnlimitedKeyIgnoresBinding(t *testing.T) {
	host := newSigner(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "git")
	a := newAgent("/nonexistent")
	if err := a.AddKey(string(pem.EncodeToMemory(block)), "op://Agents/git/private key", 0, nil); err != nil {
		t.Fatal(err)
	}
	c, sid := connect(t, a), randomSessionID()
	if _, err := c.Extension(sessionBindExt, sessionBind(t, host, host, sid, false)); err != nil {
		t.Fatal(err)
	}
	keys, _ := c.List()
	pk, _ := ssh.ParsePublicKey(keys[0].Blob)
	if _, err := c.Sign(pk, []byte("SSHSIG for a commit")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Extension("other@example.com", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("unknown extension: %v", err)
	}
}

// An approval can't put a host limit on an autoloaded key (it would stop signing for its other hosts).
func TestAutoloadedKeyStaysUnlimited(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "agent")
	p, ref := string(pem.EncodeToMemory(block)), "op://Agents/opgate build key/private key"
	a := newAgent("/nonexistent")
	a.AddKey(p, ref, 0, nil)
	a.AddKey(p, ref, time.Hour, &hostLimit{Name: "router", Keys: []ssh.PublicKey{newSigner(t).PublicKey()}})
	if k, _ := a.LoadedRef(ref); k.Host != nil || !k.Until.IsZero() {
		t.Fatalf("autoloaded key changed: %+v", k)
	}
}

func TestKnownHostKeys(t *testing.T) {
	dir := t.TempDir()
	a, b, c := newSigner(t).PublicKey(), newSigner(t).PublicKey(), newSigner(t).PublicKey()
	lines := knownhosts.Line([]string{"10.0.0.1"}, a) + "\n" +
		knownhosts.Line([]string{knownhosts.HashHostname("10.0.0.1")}, b) + "\n" +
		knownhosts.Line([]string{"[10.0.0.1]:2222"}, c) + "\n"
	f := filepath.Join(dir, "known_hosts")
	os.WriteFile(f, []byte(lines), 0o600)
	got, err := knownHostKeys([]string{f, filepath.Join(dir, "missing")}, "10.0.0.1", 22)
	if err != nil || len(got) != 2 {
		t.Fatalf("port 22: %v %v", got, err)
	}
	got, _ = knownHostKeys([]string{f}, "10.0.0.1", 2222)
	if len(got) != 1 || ssh.FingerprintSHA256(got[0]) != ssh.FingerprintSHA256(c) {
		t.Fatalf("port 2222: %v", got)
	}
	if got, _ := knownHostKeys([]string{f}, "10.0.0.9", 22); len(got) != 0 {
		t.Fatalf("unknown host: %v", got)
	}
	if _, err := sshHostKeys("-oProxyCommand=x"); err == nil {
		t.Fatal("took an ssh option as host")
	}
}

// The entry a host's keys are looked up under, from the settings ssh -G prints: ssh stores a HostKeyAlias without the
// port, a plain host with a port other than 22 as [host]:port.
func TestHostLimitFromSSHConfig(t *testing.T) {
	alias, plain, other := newSigner(t).PublicKey(), newSigner(t).PublicKey(), newSigner(t).PublicKey()
	f := filepath.Join(t.TempDir(), "known_hosts")
	lines := knownhosts.Line([]string{"myalias"}, alias) + "\n" +
		knownhosts.Line([]string{"[10.0.0.1]:42222"}, plain) + "\n" +
		knownhosts.Line([]string{"10.0.0.1"}, other) + "\n"
	if err := os.WriteFile(f, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, settings, label string
		key                   ssh.PublicKey // nil: refused
	}{
		{"alias, port 22", "hostname 10.0.0.1\nport 22\nhostkeyalias myalias", "box (myalias)", alias},
		{"alias, other port", "hostname 10.0.0.1\nport 42222\nhostkeyalias myalias", "box (myalias)", alias},
		{"no alias, port 22", "hostname 10.0.0.1\nport 22", "box (10.0.0.1)", other},
		{"no alias, other port", "hostname 10.0.0.1\nport 42222", "box (10.0.0.1:42222)", plain},
		{"no key for the port", "hostname 10.0.0.1\nport 2222", "", nil},
		{"no key for the alias", "hostname 10.0.0.1\nport 42222\nhostkeyalias elsewhere", "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, err := hostLimitFrom("box", c.settings+"\nuserknownhostsfile "+f+" "+f+"2\nglobalknownhostsfile /dev/null\n")
			if c.key == nil {
				if err == nil || !strings.Contains(err.Error(), "no host key in known_hosts") {
					t.Fatalf("got %+v, %v", h, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(h.Keys) != 1 || !h.has(c.key.Marshal()) || h.Label() != c.label {
				t.Fatalf("label %q, keys %v", h.Label(), h.Fingerprints())
			}
		})
	}
}

func TestSSHRequestWithHost(t *testing.T) {
	e := newEnv(t)
	a := newAuthenticator("approve.example")
	e.enroll(a)
	router := newSigner(t).PublicKey()
	e.b.hosts = func(name string) (*hostLimit, error) {
		if name != "router" {
			return nil, errors.New("no host key in known_hosts")
		}
		return &hostLimit{Name: "router", Addr: "10.0.0.1", Keys: []ssh.PublicKey{router}}, nil
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "router")
	ref := "op://Agents/opgate router key/private key"
	e.store.set(ref, string(pem.EncodeToMemory(block)))
	in := RequestIn{Kind: KindSSH, Refs: []string{ref}, TTL: time.Hour, Reason: "check dnsmasq on the router", Host: "router"}

	if _, err := e.b.Submit(RequestIn{Kind: KindSSH, Refs: []string{ref}, Reason: "check dnsmasq on the router", Host: "nas"},
		[]string{"opgate ssh-add", "claude"}); err == nil || !strings.Contains(err.Error(), "nobody was asked") {
		t.Fatalf("unknown host: %v", err)
	}
	if _, err := e.b.Submit(RequestIn{Kind: KindSecrets, Refs: []string{"op://Agents/Cloudflare/credential"}, Reason: "list the zones",
		Host: "router"}, []string{"opgate read", "claude"}); err == nil {
		t.Fatal("--host on a secrets request")
	}

	r := e.ask(in, "opgate ssh-add", "claude")
	if h := headline(r); !strings.Contains(h, "only router (10.0.0.1)") {
		t.Fatalf("push headline %q", h)
	}
	_, page := e.getPage("/r/" + r.ID)
	if !strings.Contains(page, "Only for host") || !strings.Contains(page, strings.ReplaceAll(ssh.FingerprintSHA256(router), "+", "&#43;")) {
		t.Fatal("page doesn't show the host and its key")
	}
	e.approve(a, r, "", 0x05)
	if res := e.b.Wait(context.Background(), r); res.Status != "approved" {
		t.Fatalf("%+v", res)
	}
	k, ok := e.b.keys.LoadedRef(ref)
	if !ok || k.Host == nil || k.Host.Name != "router" {
		t.Fatalf("loaded without the limit: %+v", k)
	}
}

// The real ssh client against a local server: ssh binds the agent connection (OpenSSH 8.9+), and a key limited to
// another host is refused while the right host logs in.
func TestOpenSSHSessionBind(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh client")
	}
	dir, err := os.MkdirTemp("", "og") //nolint:usetesting // t.TempDir is too long for a unix socket path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	server := newSigner(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	user, _ := ssh.NewSignerFromKey(priv)
	block, _ := ssh.MarshalPrivateKey(priv, "router")
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unknown key")
	}}
	cfg.AddHostKey(server)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveExec(c, cfg)
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	kh := filepath.Join(dir, "known_hosts")
	os.WriteFile(kh, []byte(knownhosts.Line([]string{knownhosts.Normalize(l.Addr().String())}, server.PublicKey())+"\n"), 0o600)

	login := func(limit ssh.PublicKey) error {
		a := newAgent("/nonexistent")
		sock := filepath.Join(dir, "a.sock")
		go a.Serve(sock)
		t.Cleanup(func() { os.Remove(sock) })
		if err := a.AddKey(string(pem.EncodeToMemory(block)), "op://Agents/k/private key", time.Minute,
			&hostLimit{Name: "test", Keys: []ssh.PublicKey{limit}}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100; i++ {
			if _, err := os.Stat(sock); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		out, err := exec.Command(sshBin, "-F", "/dev/null", "-o", "IdentityAgent="+sock, "-o", "UserKnownHostsFile="+kh,
			"-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
			"-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
			"-p", strconv.Itoa(port), "admin@127.0.0.1", "true").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	if err := login(server.PublicKey()); err != nil {
		t.Fatalf("limited to this host: %v", err)
	}
	if err := login(newSigner(t).PublicKey()); err == nil {
		t.Fatal("logged in with a key limited to another host")
	}
}

// serveExec answers one ssh connection: any exec request exits 0.
func serveExec(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, in, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range in {
				r.Reply(r.Type == "exec", nil)
				if r.Type == "exec" {
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					ch.Close()
					return
				}
			}
		}()
	}
}
