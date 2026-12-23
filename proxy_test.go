package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const proxySecret = "sk-real-value-123"

var proxyRef = "op://Agents/Anthropic/credential"

// proxyUpstream is the server behind the proxies; upgraded gets its side of each upgraded connection.
type proxyUpstream struct {
	*httptest.Server
	upgraded chan net.Conn
}

// echoUpstream is a TLS server (HTTP/2 and 1.1) for api.example.test and example.com that echoes the auth headers and
// request URI it gets; the auth headers in the 101's headers when the request asks for an upgrade.
func echoUpstream(t *testing.T) (*proxyUpstream, *x509.CertPool) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "upstream"},
		DNSNames: []string{"api.example.test", "example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	upgraded := make(chan net.Conn, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if up := r.Header.Get("Upgrade"); up != "" {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", up)
			w.Header().Set("Got-Key", r.Header.Get("X-Api-Key"))
			w.Header().Set("Got-Other", r.Header.Get("X-Other"))
			w.WriteHeader(http.StatusSwitchingProtocols)
			c, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("upstream hijack: %v", err)
				return
			}
			upgraded <- c
			return
		}
		w.Write([]byte("host=" + r.Host + " x-api-key=" + r.Header.Get("X-Api-Key") + " x-other=" + r.Header.Get("X-Other") + " uri=" + r.RequestURI + "\n"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &proxyUpstream{srv, upgraded}, pool
}

// proxyEnvTest is a broker whose proxies reach upstream for every host, with its request socket served.
func proxyEnvTest(t *testing.T) (*env, string, *proxyUpstream, *x509.CertPool) {
	e := newEnv(t)
	e.store.set(proxyRef, proxySecret)
	e.b.audit = &Audit{path: filepath.Join(t.TempDir(), "audit.jsonl")}
	srv, pool := echoUpstream(t)
	addr := srv.Listener.Addr().String()
	e.b.proxy.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	e.b.proxy.roots = pool
	sock := filepath.Join(os.TempDir(), "opgate-proxy-"+randomID(4)+".sock") // short: unix socket paths are limited
	t.Cleanup(func() { os.Remove(sock) })
	e.serve(sock)
	return e, sock, srv, pool
}

func TestProxyRunKeepsValueOutOfCommand(t *testing.T) {
	e, sock, _, _ := proxyEnvTest(t)
	dir := t.TempDir()
	t.Setenv("OUT", dir)
	approveWhenAsked(t, e.b)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	script := `env > "$OUT/env"
curl -sS --fail -H "x-api-key: $KEY" -H "X-Other: $KEY" https://api.example.test/v1/messages > "$OUT/matched"`
	vars, refs, _ := parseEnvRefs([]string{"KEY=" + proxyRef})
	code, err := runProxiedOn(c, vars, refs, &ProxySpec{Hosts: []string{"api.example.test"}, Headers: []string{"x-api-key"}},
		"/bin/sh", []string{"sh", "-c", script}, "call the API through the proxy", dir)
	if err != nil || code != 0 {
		t.Fatalf("run: code %d, %v", code, err)
	}
	envDump, _ := os.ReadFile(filepath.Join(dir, "env"))
	if strings.Contains(string(envDump), proxySecret) {
		t.Fatal("the command's environment holds the value")
	}
	if !strings.Contains(string(envDump), "KEY=opgate-placeholder-") || !strings.Contains(string(envDump), "HTTPS_PROXY=http://opgate:") {
		t.Fatalf("no placeholder or proxy in the environment:\n%s", envDump)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "matched"))
	if !strings.Contains(string(got), "x-api-key="+proxySecret+" ") {
		t.Fatalf("the approved header didn't get the value: %q", got)
	}
	if !strings.Contains(string(got), "host=api.example.test x-api-key") || !strings.Contains(string(got), "x-other=opgate-placeholder-") {
		t.Fatalf("another header got the value, or the host changed: %q", got)
	}
	audit, _ := os.ReadFile(e.b.audit.path)
	if !strings.Contains(string(audit), `"event":"proxied"`) || !strings.Contains(string(audit), "https://api.example.test/v1/messages (X-Api-Key)") {
		t.Fatalf("injected request not in the audit log:\n%s", audit)
	}
	if strings.Contains(string(audit), proxySecret) {
		t.Fatal("the audit log holds the value")
	}
	c.Close()
	for i := 0; i < 100 && len(e.b.proxyStatus()) > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if s := e.b.proxyStatus(); len(s) > 0 {
		t.Fatalf("proxy still open after the command ended: %v", s)
	}
}

// A NO_PROXY in the caller's environment doesn't send approved hosts past the listener; local addresses skip every proxy.
func TestProxyRunReplacesNoProxy(t *testing.T) {
	e, sock, _, _ := proxyEnvTest(t)
	hello := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("local server")) })
	plain, secure := httptest.NewServer(hello), httptest.NewTLSServer(hello)
	defer plain.Close()
	defer secure.Close()
	dir := t.TempDir()
	t.Setenv("OUT", dir)
	t.Setenv("PLAIN", plain.URL)
	t.Setenv("SECURE", secure.URL)
	t.Setenv("http_proxy", "http://127.0.0.1:1") // the caller's own proxy, unreachable: a local request must not go there
	script := `curl -sS --fail -m 10 -H "x-api-key: $KEY" https://api.example.test/ > "$OUT/approved" &&
curl -sS --fail -m 10 "$PLAIN" > "$OUT/plain" && curl -sS --fail -m 10 -k "$SECURE" > "$OUT/secure"`
	vars, refs, _ := parseEnvRefs([]string{"KEY=" + proxyRef})
	for _, noProxy := range []string{"api.example.test", "*", ""} {
		t.Setenv("NO_PROXY", noProxy)
		t.Setenv("no_proxy", noProxy)
		approveWhenAsked(t, e.b)
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		code, err := runProxiedOn(c, vars, refs, &ProxySpec{Hosts: []string{"api.example.test"}, Headers: []string{"x-api-key"}},
			"/bin/sh", []string{"sh", "-c", script}, "call the API with NO_PROXY set", dir)
		c.Close()
		if err != nil || code != 0 {
			t.Errorf("NO_PROXY=%q: code %d, %v", noProxy, code, err)
			continue
		}
		for file, want := range map[string]string{"approved": "x-api-key=" + proxySecret + " ", "plain": "local server", "secure": "local server"} {
			if got, _ := os.ReadFile(filepath.Join(dir, file)); !strings.Contains(string(got), want) {
				t.Errorf("NO_PROXY=%q: %s got %q, want %q", noProxy, file, got, want)
			}
		}
	}
}

// startSession approves a proxied request directly and returns its grant.
func startSession(t *testing.T, e *env, spec ProxySpec) *ProxyGrant {
	r := e.ask(RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}, Reason: "call the API through the proxy", Proxy: &spec})
	e.b.decide(r, Result{Status: "approved", By: "test"})
	res := e.b.Wait(context.Background(), r)
	if res.Status != "approved" || res.Proxy == nil || len(res.Secrets) != 0 {
		t.Fatalf("result %+v", res)
	}
	t.Cleanup(func() { e.b.stopProxy(res.Proxy.token, "test over") })
	return res.Proxy
}

// The client hangs up while opgate still reads the values: the proxy started for it closes again.
func TestProxyClosesWhenClientLeavesDuringResolve(t *testing.T) {
	e := newEnv(t)
	e.store.set(proxyRef, proxySecret)
	entered, release := make(chan struct{}), make(chan struct{})
	e.store.resolve = func() { close(entered); <-release }
	r := e.ask(RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}, Reason: "call the API through the proxy",
		Proxy: &ProxySpec{Hosts: []string{"api.example.test"}}})
	decided := make(chan struct{})
	go func() { e.b.decide(r, Result{Status: "approved", By: "test"}); close(decided) }()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the client went away
	waited := make(chan Result)
	go func() { waited <- e.b.Wait(ctx, r) }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if res := <-waited; res.Proxy != nil {
		t.Fatalf("a client that left got a proxy: %+v", res)
	}
	<-decided
	if s := e.b.proxyStatus(); len(s) > 0 {
		t.Fatalf("proxy open for a client that left: %v", s)
	}
}

func proxyClient(g *ProxyGrant, roots *x509.CertPool) *http.Client {
	u, _ := url.Parse(g.URL)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u),
		TLSClientConfig: &tls.Config{RootCAs: roots}}}
}

func get(t *testing.T, c *http.Client, u, key string) string {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("X-Api-Key", key)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	b.Write(buf[:n])
	return b.String()
}

func TestProxyOtherHostsOnlySeePlaceholder(t *testing.T) {
	e, _, _, pool := proxyEnvTest(t)
	g := startSession(t, e, ProxySpec{Hosts: []string{"api.example.test"}, Headers: []string{"x-api-key"}})
	ph := g.Placeholders[proxyRef]
	// example.com isn't approved: a plain tunnel, so the client sees upstream's own certificate and the placeholder
	if got := get(t, proxyClient(g, pool), "https://example.com/", ph); !strings.Contains(got, "x-api-key="+ph) {
		t.Fatalf("unapproved host got %q", got)
	}
	// the approved host through the run's CA gets the value
	ca := x509.NewCertPool()
	ca.AppendCertsFromPEM([]byte(g.CA))
	if got := get(t, proxyClient(g, ca), "https://api.example.test/", ph); !strings.Contains(got, "x-api-key="+proxySecret) {
		t.Fatalf("approved host got %q", got)
	}
}

// Go can't parse these queries (a ";", a bad "%" escape); the server gets them as the command sent them.
func TestProxyKeepsQueryUnchanged(t *testing.T) {
	e, _, _, _ := proxyEnvTest(t)
	g := startSession(t, e, ProxySpec{Hosts: []string{"api.example.test"}, Headers: []string{"x-api-key"}})
	ca := x509.NewCertPool()
	ca.AppendCertsFromPEM([]byte(g.CA))
	c := proxyClient(g, ca)
	for _, uri := range []string{"/v?a=1;b=2&c=3", "/v?q=100%&c=3", "/a%2Fb?x=%zz&y=1", "/v?b=1&a=2&bad=%"} {
		if got := get(t, c, "https://api.example.test"+uri, g.Placeholders[proxyRef]); !strings.HasSuffix(got, " uri="+uri+"\n") {
			t.Errorf("sent %s, the server got %q", uri, got)
		}
	}
}

// A connection opened before the proxy closed gets no value afterwards (keep-alive, a child that outlives the command).
func TestProxyStopEndsOpenConnections(t *testing.T) {
	e, _, _, _ := proxyEnvTest(t)
	g := startSession(t, e, ProxySpec{Hosts: []string{"api.example.test"}, Headers: []string{"x-api-key"}})
	ca := x509.NewCertPool()
	ca.AppendCertsFromPEM([]byte(g.CA))
	c := proxyClient(g, ca)
	ph := g.Placeholders[proxyRef]
	if got := get(t, c, "https://api.example.test/", ph); !strings.Contains(got, "x-api-key="+proxySecret) {
		t.Fatalf("approved host got %q", got)
	}
	e.b.stopProxy(g.token, "the command ended")
	req, _ := http.NewRequest("GET", "https://api.example.test/", nil)
	req.Header.Set("X-Api-Key", ph)
	resp, err := c.Do(req)
	if err != nil {
		return // the connection is gone: nothing was sent
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if strings.Contains(string(buf[:n]), proxySecret) {
		t.Fatalf("an open connection still got the value after the proxy closed: %q", buf[:n])
	}
}

func TestProxyRefusesWithoutToken(t *testing.T) {
	e, _, _, _ := proxyEnvTest(t)
	g := startSession(t, e, ProxySpec{Hosts: []string{"api.example.test"}})
	u, _ := url.Parse(g.URL)
	u.User = url.UserPassword("opgate", "wrong")
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	resp, err := c.Get("https://api.example.test/")
	if err == nil {
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
		t.Fatalf("wrong token: %v", err)
	}
}

func TestProxyCAOnlySignsApprovedHosts(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca, _, err := proxyCA(key, []string{"api.example.test", "*.example.org"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := &proxySession{b: &Broker{now: time.Now}, key: key, ca: ca, leaves: map[string]*tls.Certificate{}}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for host, ok := range map[string]bool{"api.example.test": true, "x.example.org": true, "evil.example": false, "example.test": false} {
		c, err := s.leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots})
		if (err == nil) != ok {
			t.Errorf("%s: verify error %v, want ok=%v", host, err, ok)
		}
	}
}

func TestProxySpecAndGrants(t *testing.T) {
	for _, bad := range []ProxySpec{{}, {Hosts: []string{"api.example.com:0"}}, {Hosts: []string{"api.example.com:x"}},
		{Hosts: []string{"*"}}, {Hosts: []string{"*.com"}}, {Hosts: []string{"*.co.uk"}},
		{Hosts: []string{"*.s3.amazonaws.com"}}, {Hosts: []string{"*.github.io:443"}},
		{Hosts: []string{"localhost"}}, {Hosts: []string{"api.example.com"}, Headers: []string{"Host"}},
		{Hosts: []string{"api.example.com"}, Headers: []string{"bad header"}}} {
		if err := bad.check(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	p := ProxySpec{Hosts: []string{"API.Example.com", "api.example.com:443"}}
	if err := p.check(); err != nil || p.key() != "api.example.com:443;Authorization" {
		t.Fatalf("normalised %+v, %v", p, err)
	}
	if !p.matches("api.example.com.", "443") || p.matches("xapi.example.com", "443") {
		t.Fatal("host matching")
	}
	if p.matches("api.example.com", "8443") {
		t.Fatal("a port the spec doesn't name matched")
	}
	q := ProxySpec{Hosts: []string{"api.example.com:8443"}}
	if q.check() != nil || !q.matches("api.example.com", "8443") || q.matches("api.example.com", "443") {
		t.Fatal("port matching")
	}
	w := ProxySpec{Hosts: []string{"*.example.com"}}
	if w.check() != nil || !w.matches("a.b.example.com", "443") || w.matches("example.com", "443") {
		t.Fatal("wildcard matching")
	}
	// amazonaws.com itself isn't a public suffix, but s3.amazonaws.com is: its buckets are anyone's
	a := ProxySpec{Hosts: []string{"*.amazonaws.com"}}
	if a.check() != nil || a.matches("bucket.s3.amazonaws.com", "443") {
		t.Fatal("a wildcard reached a host under a public suffix below it")
	}
	if old := (ProxySpec{Hosts: []string{"api.example.com"}}); !old.matches("api.example.com", "443") {
		t.Fatal("a stored spec without ports stopped matching 443")
	}
	plain := &Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}}}
	proxied := &Request{RequestIn: RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}, Proxy: &p}}
	if grantKey(plain) == grantKey(proxied) {
		t.Fatal("a proxied approval's grant would release the plain value")
	}
}

// The overview lists an open proxy session with its end, uses notify, and Revoke on its tag closes the listener.
func TestProxyListedAndRevokedFromPhone(t *testing.T) {
	e, _, _, _ := proxyEnvTest(t)
	g := startSession(t, e, ProxySpec{Hosts: []string{"api.example.test"}, Headers: []string{"x-api-key"}})
	var item activeItem
	for _, it := range e.b.activeNow(time.Now()) {
		if it.Kind == "Secrets · proxied command" {
			item = it
		}
	}
	if item.Tag == "" {
		t.Fatalf("proxy session not on the overview: %+v", e.b.activeNow(time.Now()))
	}
	if left := time.Until(time.UnixMilli(item.Until)); left > maxProxyTTL || left < maxProxyTTL-time.Minute {
		t.Fatalf("a session approved without a duration ends in %v, want the %v cap", left, maxProxyTTL)
	}
	ca := x509.NewCertPool()
	ca.AppendCertsFromPEM([]byte(g.CA))
	c := proxyClient(g, ca)
	get(t, c, "https://api.example.test/", g.Placeholders[proxyRef])
	get(t, c, "https://api.example.test/", g.Placeholders[proxyRef])
	a, _ := e.b.getActivity(item.Tag)
	e.note.mu.Lock()
	notices := slices.Clone(e.note.done)
	e.note.mu.Unlock()
	if a.Count != 2 || !slices.Contains(notices, "used 1") || slices.Contains(notices, "used 2") {
		t.Fatalf("uses %d, notices %v: want 2 uses and one notice", a.Count, notices)
	}
	if _, _, err := e.b.Revoke(item.Tag, false); err != nil {
		t.Fatal(err)
	}
	if s := e.b.proxyStatus(); len(s) > 0 {
		t.Fatalf("proxy still open after Revoke: %v", s)
	}
	if conn, err := net.Dial("tcp", strings.SplitN(g.URL, "@", 2)[1]); err == nil {
		conn.Close()
		t.Fatal("the listener still accepts after Revoke")
	}
	for _, it := range e.b.activeNow(time.Now()) {
		if it.Tag == item.Tag {
			t.Fatal("a revoked proxy session is still on the overview")
		}
	}
}

// The duration the owner picks caps the session.
func TestProxyEndsAfterPickedDuration(t *testing.T) {
	e, _, _, _ := proxyEnvTest(t)
	r := e.ask(RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}, Reason: "call the API through the proxy",
		Proxy: &ProxySpec{Hosts: []string{"api.example.test"}}})
	e.b.decide(r, Result{Status: "approved", By: "test", Grant: 15 * time.Minute})
	res := e.b.Wait(context.Background(), r)
	t.Cleanup(func() { e.b.stopProxy(res.Proxy.token, "test over") })
	s := e.b.proxySessions()
	if len(s) != 1 || time.Until(s[0].until) > 15*time.Minute {
		t.Fatalf("sessions %v: want one that ends within 15 min", s)
	}
}

func TestBreakableTitleKeepsPortDigitsTogether(t *testing.T) {
	got := string(breakable("Key <b> → api.example.com:443, sandbox.example.com:8443"))
	if want := "Key &lt;b&gt; → api.example.com<wbr>:443, sandbox.example.com<wbr>:8443"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
