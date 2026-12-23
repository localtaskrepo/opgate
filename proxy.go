package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// `opgate run --proxy`: the approved values stay in the service. The command gets a placeholder in each variable
// and HTTPS_PROXY pointing at a listener of its own; for the approved hosts the listener terminates TLS with a
// throwaway CA (name-constrained to those hosts, its key only in memory), puts the value in place of the
// placeholder in the approved headers and sends the request on. Every other host is tunnelled unchanged, so it
// only ever sees the placeholder. The listener closes when the command exits (the client hangs up), when the owner
// revokes it on the phone (the overview lists it like a grant, with its uses), at the latest after the duration the
// owner picked or maxProxyTTL.

// maxProxyTTL caps a proxied command's session at the longest "same again" the owner can pick for secrets.
var maxProxyTTL = slices.Max(grantChoices)

// ProxySpec is where a proxied request's values may go.
type ProxySpec struct {
	Hosts   []string `json:"hosts"`   // host:port ("*.example.com:443" for its subdomains); check adds :443
	Headers []string `json:"headers"` // request headers the placeholder is replaced in (default Authorization)
}

// ProxyGrant is what the client of an approved proxied request gets instead of the values.
type ProxyGrant struct {
	URL          string            `json:"url"`          // http://opgate:<token>@127.0.0.1:<port>
	CA           string            `json:"ca"`           // PEM: the run's CA, for the command's trust bundle
	Placeholders map[string]string `json:"placeholders"` // reference -> placeholder
	token        string            // the session (the service ends it when the client hangs up)
}

var (
	hostPattern   = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])?$`)
	headerPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// headers whose values frame or route the request: never a place for a secret
var reservedHeaders = []string{"Host", "Content-Length", "Transfer-Encoding", "Connection", "Upgrade", "Te", "Trailer",
	"Proxy-Authorization", "Proxy-Connection", "Keep-Alive"}

// check normalises the spec (lower-case hosts, canonical header names, Authorization by default).
func (p *ProxySpec) check() error {
	if len(p.Hosts) == 0 || len(p.Hosts) > 8 {
		return errors.New("--proxy needs 1 to 8 --host names the values may go to")
	}
	for i, h := range p.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		port := "443"
		if hh, pp, err := net.SplitHostPort(h); err == nil {
			if n, err := strconv.Atoi(pp); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != pp {
				return fmt.Errorf("bad --host %q (bad port)", p.Hosts[i])
			}
			h, port = hh, pp
		}
		if !hostPattern.MatchString(h) {
			return fmt.Errorf("bad --host %q (want a host name like api.example.com or *.example.com, :port if not 443)", p.Hosts[i])
		}
		// a wildcard over a public suffix (*.co.uk, *.s3.amazonaws.com) would cover sites anyone can register
		if d, ok := strings.CutPrefix(h, "*."); ok {
			if _, err := publicsuffix.EffectiveTLDPlusOne(d); err != nil {
				return fmt.Errorf("bad --host %q (%s is a public suffix: name the hosts)", p.Hosts[i], d)
			}
		}
		p.Hosts[i] = net.JoinHostPort(h, port)
	}
	if len(p.Headers) == 0 {
		p.Headers = []string{"Authorization"}
	}
	if len(p.Headers) > 4 {
		return errors.New("at most 4 --header names")
	}
	for i, h := range p.Headers {
		if !headerPattern.MatchString(h) {
			return fmt.Errorf("bad --header %q (want a header name like x-api-key)", h)
		}
		p.Headers[i] = http.CanonicalHeaderKey(h)
		if slices.Contains(reservedHeaders, p.Headers[i]) {
			return fmt.Errorf("--header %s can't carry a secret", h)
		}
	}
	slices.Sort(p.Hosts)
	p.Hosts = slices.Compact(p.Hosts)
	slices.Sort(p.Headers)
	p.Headers = slices.Compact(p.Headers)
	return nil
}

// matches: host and port are one of the spec's. A wildcard covers only hosts of the same registrable domain, so
// *.amazonaws.com doesn't reach bucket.s3.amazonaws.com (s3.amazonaws.com is a public suffix).
func (p *ProxySpec) matches(host, port string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, hp := range p.Hosts {
		h, hport := specHost(hp)
		if port != hport {
			continue
		}
		if d, ok := strings.CutPrefix(h, "*."); ok {
			if !strings.HasSuffix(host, "."+d) {
				continue
			}
			reg, err := publicsuffix.EffectiveTLDPlusOne(host)
			if err == nil && (reg == d || strings.HasSuffix(d, "."+reg)) {
				return true
			}
		} else if host == h {
			return true
		}
	}
	return false
}

// specHost splits a spec entry into host and port (443 for one written before ports were part of the spec).
func specHost(hp string) (host, port string) {
	if h, p, err := net.SplitHostPort(hp); err == nil {
		return h, p
	}
	return hp, "443"
}

func (p *ProxySpec) key() string {
	return strings.Join(p.Hosts, ",") + ";" + strings.Join(p.Headers, ",")
}

// proxyHub holds the running proxied commands' sessions.
type proxyHub struct {
	mu       sync.Mutex
	sessions map[string]*proxySession // token -> session

	// tests: where upstream connections go and which roots upstream certificates are checked against (nil: the
	// system's)
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	roots *x509.CertPool
}

type proxySession struct {
	b       *Broker
	r       *Request // for the audit lines
	token   string
	spec    ProxySpec
	mu      sync.Mutex
	values  map[string]string     // placeholder -> value; nil once closed
	conns   map[net.Conn]struct{} // the command's open connections; nil once closed
	ln      net.Listener
	key     *ecdsa.PrivateKey // the CA's and the leaves' key
	ca      *x509.Certificate
	leafMu  sync.Mutex
	leaves  map[string]*tls.Certificate
	started time.Time
	until   time.Time
	seed    Activity  // the session's activity (overview, uses, Revoke)
	noticed time.Time // the last use notice (at most one a minute)
	stopEnd func()    // of the wait for until
	proxy   *httputil.ReverseProxy
	ctx     context.Context // of every request to an approved host; cancel ends their upstream side
	cancel  context.CancelFunc
}

func proxyActivityKey(id string) string { return "proxy|" + id }

// startProxy opens a listener for an approved proxied request for ttl (0 or more than maxProxyTTL: maxProxyTTL);
// vals are its values by reference.
func (b *Broker) startProxy(r *Request, vals map[string]string, ttl time.Duration) (*ProxyGrant, error) {
	if ttl <= 0 || ttl > maxProxyTTL {
		ttl = maxProxyTTL
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ca, caPEM, err := proxyCA(key, r.Proxy.Hosts, b.now())
	if err != nil {
		return nil, err
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &proxySession{b: b, r: r, token: randomID(16), spec: *r.Proxy, values: map[string]string{}, conns: map[net.Conn]struct{}{}, ln: ln, key: key, ca: ca,
		leaves: map[string]*tls.Certificate{}, started: b.now(), until: b.now().Add(ttl)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.seed = Activity{Kind: "proxy", Title: pageTitle(r), Ref: strings.Join(r.Refs, ", "), ProxyID: r.ID, Until: s.until}
	b.ensureActivity(proxyActivityKey(r.ID), s.seed)
	g := &ProxyGrant{URL: "http://opgate:" + s.token + "@" + ln.Addr().String(), CA: caPEM, Placeholders: map[string]string{}, token: s.token}
	for _, ref := range r.Refs {
		ph := "opgate-placeholder-" + randomID(16)
		g.Placeholders[ref], s.values[ph] = ph, vals[ref]
	}
	h := &b.proxy
	tr := &http.Transport{DialContext: h.dialer(), TLSClientConfig: &tls.Config{RootCAs: h.roots}, ForceAttemptHTTP2: true,
		MaxIdleConns: 16, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 15 * time.Second}
	s.proxy = &httputil.ReverseProxy{Rewrite: s.rewrite, Transport: tr, FlushInterval: -1, ModifyResponse: wholeClose,
		ErrorLog: log.New(io.Discard, "", 0)}
	h.mu.Lock()
	if h.sessions == nil {
		h.sessions = map[string]*proxySession{}
	}
	h.sessions[s.token] = s
	s.stopEnd = b.atEnd(s.until, func() { b.stopProxy(s.token, "time is up") }) // under h.mu: stopProxy reads it
	h.mu.Unlock()
	go s.serve()
	return g, nil
}

// stopProxy closes a session's listener and open connections and forgets its values.
func (b *Broker) stopProxy(token, why string) {
	h := &b.proxy
	h.mu.Lock()
	s := h.sessions[token]
	delete(h.sessions, token)
	h.mu.Unlock()
	if s == nil {
		return
	}
	s.stopEnd()
	s.ln.Close()
	s.mu.Lock()
	conns := s.conns
	s.values, s.conns = nil, nil
	s.mu.Unlock()
	for c := range conns {
		c.Close()
	}
	s.cancel() // an upgraded connection whose upstream stopped reading doesn't notice that c closed
	if tr, ok := s.proxy.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	b.audit.Log(s.r, "proxy-closed", "", why+", open "+b.now().Sub(s.started).Round(time.Second).String())
	b.changes.publish()
}

// over closes the session if its end has passed: just after the Mac woke, atEnd may not have done it yet.
func (s *proxySession) over() bool {
	if timeLeft(s.b.now(), s.until) > 0 {
		return false
	}
	s.b.stopProxy(s.token, "time is up")
	return true
}

// stopProxyID closes the session of request id (Revoke on the phone; the activity has the request ID, not the token).
func (b *Broker) stopProxyID(id, why string) {
	for _, s := range b.proxySessions() {
		if s.r.ID == id {
			b.stopProxy(s.token, why)
		}
	}
}

// proxySessions are the open sessions, oldest first.
func (b *Broker) proxySessions() []*proxySession {
	h := &b.proxy
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*proxySession
	for _, s := range h.sessions {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, c *proxySession) int { return a.started.Compare(c.started) })
	return out
}

// used records a request that got the values: the session's activity and its use notice, at most one a minute.
func (s *proxySession) used(what string) {
	now := s.b.now()
	d := askerOf(s.r)
	act := s.b.recordUse(proxyActivityKey(s.r.ID), s.seed, Use{Time: now, Agent: d.Agent, Command: what,
		Context: agentCommand(s.r.Caller), Folder: s.r.Cwd, Project: d.Project, Root: d.Root, Chain: s.r.Caller})
	s.mu.Lock()
	notify := act.Count == 1 || now.Sub(s.noticed) >= time.Minute
	if notify {
		s.noticed = now
	}
	s.mu.Unlock()
	if notify {
		if err := s.b.notify.Used(act, s.b.activityURL(act.Tag)); err != nil {
			s.b.audit.Log(s.r, "notify-failed", "", err.Error())
		}
	}
}

// proxyStatus lists the open sessions (opgate status; no values, no tokens).
func (b *Broker) proxyStatus() []string {
	h := &b.proxy
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, s := range h.sessions {
		out = append(out, fmt.Sprintf("%s %s -> %s (headers %s) since %s", s.r.ID, strings.Join(s.r.Refs, ", "),
			strings.Join(s.spec.Hosts, ", "), strings.Join(s.spec.Headers, ", "), s.started.Format(time.TimeOnly)))
	}
	slices.Sort(out)
	return out
}

func (h *proxyHub) dialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if h.dial != nil {
		return h.dial
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext
}

// proxyCA makes the run's CA: valid for the approved hosts only (name constraints; no IP addresses), for a day.
func proxyCA(key *ecdsa.PrivateKey, hosts []string, now time.Time) (*x509.Certificate, string, error) {
	var permitted []string
	for _, hp := range hosts {
		h, _ := specHost(hp)
		if d, ok := strings.CutPrefix(h, "*."); ok {
			permitted = append(permitted, "."+d)
		} else {
			permitted = append(permitted, h)
		}
	}
	_, all4, _ := net.ParseCIDR("0.0.0.0/0")
	_, all6, _ := net.ParseCIDR("::/0")
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "opgate proxy " + randomID(4), Organization: []string{"opgate"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(24 * time.Hour),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permitted,
		ExcludedIPRanges:            []*net.IPNet{all4, all6},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	return ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func (s *proxySession) leaf(host string) (*tls.Certificate, error) {
	s.leafMu.Lock()
	defer s.leafMu.Unlock()
	if c, ok := s.leaves[host]; ok {
		return c, nil
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := s.b.now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.ca, &s.key.PublicKey, s.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, s.ca.Raw}, PrivateKey: s.key}
	s.leaves[host] = c
	return c, nil
}

func (s *proxySession) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return // closed by stopProxy
		}
		go s.handle(c)
	}
}

// handle answers one CONNECT: the approved hosts through the TLS-terminating proxy, everything else as a plain tunnel.
func (s *proxySession) handle(c net.Conn) {
	defer c.Close()
	if s.over() {
		return
	}
	s.mu.Lock()
	if s.conns == nil { // closed meanwhile
		s.mu.Unlock()
		return
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c) // a no-op on the nil map once closed
		s.mu.Unlock()
	}()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	reply := func(code int, extra string) {
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", code, http.StatusText(code), extra)
	}
	if !s.authorized(req.Header.Get("Proxy-Authorization")) {
		reply(http.StatusProxyAuthRequired, "Proxy-Authenticate: Basic realm=\"opgate\"\r\n")
		return
	}
	if req.Method != http.MethodConnect {
		reply(http.StatusMethodNotAllowed, "") // plain http never gets a secret
		return
	}
	host, port, err := net.SplitHostPort(req.Host)
	if err != nil || host == "" {
		reply(http.StatusBadRequest, "")
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if !s.spec.matches(host, port) {
		up, err := s.b.proxy.dialer()(context.Background(), "tcp", req.Host)
		if err != nil {
			reply(http.StatusBadGateway, "")
			return
		}
		defer up.Close()
		fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		tunnel(c, br, up)
		return
	}
	fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	cert, err := s.leaf(strings.ToLower(host))
	if err != nil {
		log.Printf("proxy: certificate for %s: %v", host, err)
		return
	}
	tc := tls.Server(&bufConn{Conn: c, r: br}, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12})
	target := strings.ToLower(host)
	if port != "443" {
		target = net.JoinHostPort(target, port)
	}
	l := newOneConnListener(tc)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, in *http.Request) {
			if s.over() {
				return
			}
			in.URL.Scheme, in.URL.Host = "https", target
			s.proxy.ServeHTTP(&upgradeWriter{ResponseWriter: w, l: l}, in)
		}),
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	srv.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed { // a hijacked connection (WebSocket) closes l itself: upgradedConn
			l.Close()
		}
	}
	_ = srv.Serve(l)
}

// rewrite sends the request to the CONNECT target (never its Host header's) and swaps placeholders for values in
// the approved headers only.
func (s *proxySession) rewrite(pr *httputil.ProxyRequest) {
	pr.Out.URL.Scheme, pr.Out.URL.Host = pr.In.URL.Scheme, pr.In.URL.Host
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery // ReverseProxy dropped the parameters Go can't parse
	pr.Out.Host = ""
	var used []string
	s.mu.Lock()
	values := s.values // nil once closed: the placeholders stay
	s.mu.Unlock()
	for _, name := range s.spec.Headers {
		vs := pr.Out.Header.Values(name)
		for i, v := range vs {
			if vs[i] = fillHeader(v, values); vs[i] != v {
				used = append(used, name)
			}
		}
	}
	if len(used) > 0 {
		slices.Sort(used)
		what := fmt.Sprintf("%s https://%s%s", pr.In.Method, pr.In.URL.Host, short(pr.In.URL.Path, 200))
		s.b.audit.Log(s.r, "proxied", "", what+" ("+strings.Join(slices.Compact(used), ", ")+")")
		s.used(what)
	}
}

// fillHeader puts the values (by placeholder) in place of the placeholders in a header value, also inside the base64
// of Basic auth. Without a placeholder it returns v as it was.
func fillHeader(v string, values map[string]string) string {
	fill := func(s string) string {
		for ph, val := range values {
			s = strings.ReplaceAll(s, ph, val)
		}
		return s
	}
	if scheme, enc, ok := strings.Cut(v, " "); ok && strings.EqualFold(scheme, "Basic") {
		if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc)); err == nil {
			if filled := fill(string(dec)); filled != string(dec) {
				return scheme + " " + base64.StdEncoding.EncodeToString([]byte(filled))
			}
			return v
		}
	}
	return fill(v)
}

func (s *proxySession) authorized(h string) bool {
	raw, ok := strings.CutPrefix(h, "Basic ")
	if !ok {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	_, pass, _ := strings.Cut(string(dec), ":")
	return subtle.ConstantTimeCompare([]byte(pass), []byte(s.token)) == 1
}

// tunnel copies both ways until either side ends; br may hold bytes the client already sent.
func tunnel(c net.Conn, br *bufio.Reader, up net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// An upgraded connection (WebSocket) ends as a whole when either side closes: wholeClose and upgradedConn hide
// CloseWrite from ReverseProxy, which would otherwise pass on a half-close and wait for the other side.
func wholeClose(res *http.Response) error {
	if rwc, ok := res.Body.(io.ReadWriteCloser); ok && res.StatusCode == http.StatusSwitchingProtocols {
		res.Body = struct{ io.ReadWriteCloser }{rwc}
	}
	return nil
}

// upgradeWriter hands ReverseProxy an upgradedConn when it takes over the connection.
type upgradeWriter struct {
	http.ResponseWriter
	l *oneConnListener
}

func (w *upgradeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *upgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &upgradedConn{Conn: c, l: w.l}, brw, nil
}

// upgradedConn keeps the listener, and with it handle, open until the connection closes.
type upgradedConn struct {
	net.Conn
	l *oneConnListener
}

func (c *upgradedConn) Close() error {
	defer c.l.Close()
	return c.Conn.Close()
}

// bufConn reads through the bufio.Reader that read the CONNECT line (it may already hold the TLS ClientHello).
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// oneConnListener hands http.Server a single connection, then blocks until closed.
type oneConnListener struct {
	c      net.Conn
	once   sync.Once
	closed chan struct{}
	mu     sync.Mutex
	taken  bool
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{c: c, closed: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.taken {
		l.taken = true
		l.mu.Unlock()
		return l.c, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return l.c.LocalAddr() }
