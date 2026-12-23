package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// systemBundle is macOS's PEM bundle of the public roots (the base of the command's trust bundle).
const systemBundle = "/etc/ssl/cert.pem"

// localAddrs is the command's NO_PROXY: never an approved host (those have a dot and aren't IP addresses).
const localAddrs = "localhost,127.0.0.1,::1"

// runProxied is `opgate run --proxy`: ask with the hosts, then run the command with placeholders and the run's
// proxy, staying connected (the service closes the proxy when this process hangs up). It returns the command's
// exit code.
func runProxied(envs []string, spec *ProxySpec, argv []string, reason, cwd string) (int, error) {
	if len(argv) == 0 || len(envs) == 0 {
		return 0, errors.New("usage: opgate run --proxy --host HOST [--header NAME] --reason TEXT --env VAR=op://... -- CMD [ARGS]")
	}
	vars, refs, err := parseEnvRefs(envs)
	if err != nil {
		return 0, err
	}
	if err := spec.check(); err != nil {
		return 0, err
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return 0, err
	}
	c, err := dial()
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return runProxiedOn(c, vars, refs, spec, path, argv, reason, cwd)
}

func runProxiedOn(c net.Conn, vars map[string]string, refs []string, spec *ProxySpec, path string, argv []string,
	reason, cwd string) (int, error) {
	in := RequestIn{Kind: KindSecrets, Refs: refs, Reason: reason, Runs: short(strings.Join(argv, " "), 200),
		Cwd: cwd, Proxy: spec}
	res, c, err := requestAgain(c, in, "")
	defer c.Close()
	if err != nil {
		return 0, err
	}
	if res.Proxy == nil { // a service from before --proxy ignores it and sends the values: don't pass them on
		return 0, errors.New("the running opgate service doesn't support --proxy (update it: install.sh); nothing was run")
	}
	dir, err := os.MkdirTemp("", "opgate-proxy-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	env, err := proxyEnv(os.Environ(), vars, res.Proxy, dir)
	if err != nil {
		return 0, err
	}
	cmd := &exec.Cmd{Path: path, Args: argv, Env: env, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	sig := make(chan os.Signal, 4)
	// SIGINT from the terminal reaches the command too (same process group): only don't die of it here
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	go func() {
		for s := range sig {
			if s != syscall.SIGINT {
				_ = cmd.Process.Signal(s) // fails only once the command has exited
			}
		}
	}()
	err = cmd.Wait()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ee.ExitCode(), nil
	default:
		return 0, err
	}
}

// parseEnvRefs reads --env NAME=op://... (each reference once in refs).
func parseEnvRefs(envs []string) (map[string]string, []string, error) {
	vars := map[string]string{}
	var refs []string
	for _, e := range envs {
		k, v, ok := strings.Cut(e, "=")
		if !ok || k == "" || !secretRef(v) {
			return nil, nil, fmt.Errorf("bad --env %q (want NAME=op://... or NAME=local://...)", e)
		}
		vars[k] = v
		if !slices.Contains(refs, v) {
			refs = append(refs, v)
		}
	}
	return vars, refs, nil
}

// proxyEnv is the command's environment: each variable's placeholder, the proxy (for all but local addresses), and a
// trust bundle (the system's roots plus the run's CA, written to dir) for the usual TLS stacks: OpenSSL/LibreSSL,
// curl, Python, git, Node.
func proxyEnv(environ []string, vars map[string]string, g *ProxyGrant, dir string) ([]string, error) {
	caFile := filepath.Join(dir, "opgate-ca.pem")
	if err := os.WriteFile(caFile, []byte(g.CA), 0o600); err != nil {
		return nil, err
	}
	base := os.Getenv("SSL_CERT_FILE")
	if base == "" {
		base = systemBundle
	}
	roots, err := os.ReadFile(base)
	if err != nil {
		return nil, fmt.Errorf("reading the system roots for the trust bundle: %w", err)
	}
	bundle := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(bundle, append(append(roots, '\n'), g.CA...), 0o600); err != nil {
		return nil, err
	}
	set := map[string]string{
		"HTTPS_PROXY": g.URL, "https_proxy": g.URL,
		"NO_PROXY": localAddrs, "no_proxy": localAddrs, // the caller's could send an approved host past the listener
		"SSL_CERT_FILE": bundle, "CURL_CA_BUNDLE": bundle, "REQUESTS_CA_BUNDLE": bundle, "GIT_SSL_CAINFO": bundle,
		"NODE_EXTRA_CA_CERTS": caFile, "NODE_USE_ENV_PROXY": "1",
	}
	for name, ref := range vars {
		ph, ok := g.Placeholders[ref]
		if !ok {
			return nil, fmt.Errorf("no placeholder for %s", ref)
		}
		set[name] = ph
	}
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		if k, _, _ := strings.Cut(kv, "="); set[k] == "" {
			out = append(out, kv)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out, nil
}
