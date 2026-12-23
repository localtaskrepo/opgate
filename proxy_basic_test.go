package main

import (
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func echoAuthorization(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, r.Header.Get("Authorization"))
}

func basic(userPass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(userPass))
}

// curl -u and git send the key base64-encoded: the approved host gets the value, as password and as user name.
func TestProxyBasicAuthFromCommands(t *testing.T) {
	e, sock, srv, _ := proxyEnvTest(t)
	gotGit := make(chan string, 10)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/info/refs") {
			echoAuthorization(w, r)
			return
		}
		if a := r.Header.Get("Authorization"); a != "" {
			gotGit <- a
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	dir := t.TempDir()
	t.Setenv("OUT", dir)
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	approveWhenAsked(t, e.b)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	script := `curl -sS --fail -u "me:$KEY" https://api.example.test/ > "$OUT/password" &&
login="$KEY:" && curl -sS --fail -u "$login" https://api.example.test/ > "$OUT/user" || exit 1
git -c credential.helper= ls-remote "https://me:$KEY@api.example.test/repo.git" 2> "$OUT/git"; exit 0`
	vars, refs, _ := parseEnvRefs([]string{"KEY=" + proxyRef})
	code, err := runProxiedOn(c, vars, refs, &ProxySpec{Hosts: []string{"api.example.test"}},
		"/bin/sh", []string{"sh", "-c", script}, "call the API with Basic auth", dir)
	if err != nil || code != 0 {
		t.Fatalf("run: code %d, %v", code, err)
	}
	for file, want := range map[string]string{"password": basic("me:" + proxySecret), "user": basic(proxySecret + ":")} {
		if got, _ := os.ReadFile(filepath.Join(dir, file)); string(got) != want {
			t.Errorf("key as %s: the server got %q, want %q", file, got, want)
		}
	}
	select {
	case got := <-gotGit:
		if want := basic("me:" + proxySecret); got != want {
			t.Errorf("git: the server got %q, want %q", got, want)
		}
	default:
		out, _ := os.ReadFile(filepath.Join(dir, "git"))
		t.Errorf("git sent no Authorization: %s", out)
	}
	audit, _ := os.ReadFile(e.b.audit.path)
	if !strings.Contains(string(audit), `"event":"proxied"`) || !strings.Contains(string(audit), "https://api.example.test/ (Authorization)") {
		t.Errorf("replaced request not in the audit log:\n%s", audit)
	}
	for _, sent := range []string{proxySecret, basic("me:" + proxySecret), basic(proxySecret + ":")} {
		if strings.Contains(string(audit), strings.TrimPrefix(sent, "Basic ")) {
			t.Error("the audit log holds the value")
		}
	}
}

func TestProxyBasicAuthValues(t *testing.T) {
	e, _, srv, pool := proxyEnvTest(t)
	srv.Config.Handler = http.HandlerFunc(echoAuthorization)
	g := startSession(t, e, ProxySpec{Hosts: []string{"api.example.test"}})
	ph := g.Placeholders[proxyRef]
	ca := x509.NewCertPool()
	ca.AppendCertsFromPEM([]byte(g.CA))
	send := func(c *http.Client, url, auth string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("Authorization", auth)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return string(got)
	}
	approved := proxyClient(g, ca)
	for name, c := range map[string]struct{ sent, want string }{
		"lower-case scheme":        {"basic" + strings.TrimPrefix(basic("me:"+ph), "Basic"), "basic" + strings.TrimPrefix(basic("me:"+proxySecret), "Basic")},
		"value is the credentials": {"Basic " + ph, "Basic " + proxySecret},
		"no placeholder":           {basic("me:other"), basic("me:other")},
		"broken base64":            {basic("me:"+ph) + "!", basic("me:"+ph) + "!"},
	} {
		if got := send(approved, "https://api.example.test/", c.sent); got != c.want {
			t.Errorf("%s: the server got %q, want %q", name, got, c.want)
		}
	}
	if got := send(proxyClient(g, pool), "https://example.com/", basic("me:"+ph)); got != basic("me:"+ph) {
		t.Errorf("a host that isn't approved got %q", got)
	}
}
