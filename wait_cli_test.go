package main

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

// runCLI runs main() with args in a child process, the test binary, against the service at sock.
func runCLI(t *testing.T, sock, stdin string, env []string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIChild$")
	cmd.Env = append(os.Environ(), "OPGATE_TEST_CLI_ARGS="+strings.Join(args, "\x1f"), "OPGATE_SOCKET="+sock, "OPGATE_REASON=",
		"OPGATE_WAIT=", "HOME="+t.TempDir())
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestCLIChild is runCLI's child process, not a test of its own.
func TestCLIChild(t *testing.T) {
	if args := os.Getenv("OPGATE_TEST_CLI_ARGS"); args != "" {
		os.Args = append([]string{"opgate"}, strings.Split(args, "\x1f")...)
		main()
	}
}

// The CLI's --wait and $OPGATE_WAIT reach the service, which records how long each request waits and denies it.
func TestCLIWaitReachesService(t *testing.T) {
	e, sock, _, _ := proxyEnvTest(t)
	e.b.cfg.MaxWait = Duration{2 * time.Hour}
	for _, c := range []struct {
		name, env string
		flag      []string
		want      time.Duration
	}{
		{"default", "", nil, 2 * time.Hour},
		{"OPGATE_WAIT", "40m", nil, 40 * time.Minute},
		{"flag over OPGATE_WAIT", "40m", []string{"--wait", "25m"}, 25 * time.Minute},
		{"flag over max_wait", "", []string{"--wait", "5h"}, 2 * time.Hour},
	} {
		args := append(append([]string{"ssh-add"}, c.flag...), "--reason", "load the deploy key", proxyRef)
		got := make(chan time.Duration, 1)
		whenAsked(t, e.b, func(r *Request) {
			got <- r.Expires.Sub(r.Created)
			e.b.decide(r, Result{Status: "denied", By: "test"})
		})
		out, err := runCLI(t, sock, "", []string{"OPGATE_WAIT=" + c.env}, args...)
		select {
		case w := <-got:
			if w != c.want {
				t.Errorf("%s: waits %v, want %v (%v: %s)", c.name, w, c.want, err, out)
			}
		default:
			t.Errorf("%s: the service got no request (%v: %s)", c.name, err, out)
		}
		if err == nil || !strings.Contains(out, "denied") {
			t.Errorf("%s: want denied, got %v: %s", c.name, err, out)
		}
	}
}

// read, ssh-add and store take their options after the reference too, as if they came first.
func TestCLIOptionsAfterReference(t *testing.T) {
	e, sock, _, _ := proxyEnvTest(t)
	newFakeVault(e)
	e.b.hosts = func(name string) (*hostLimit, error) { return &hostLimit{Name: name}, nil }
	const why = "check the order of the options"
	const ref2 = "local://Agents/Other/key"
	e.store.set(ref2, "other")
	for _, c := range []struct {
		args []string
		want RequestIn // Wait: how long it waits for the decision
	}{
		{[]string{"read", proxyRef, "--reason", why, "--wait", "25m"}, RequestIn{Kind: KindSecrets, Refs: []string{proxyRef}, Wait: 25 * time.Minute}},
		{[]string{"read", proxyRef, "--reason=" + why, ref2, "--wait=25m"}, RequestIn{Kind: KindSecrets, Refs: []string{proxyRef, ref2}, Wait: 25 * time.Minute}},
		{[]string{"ssh-add", proxyRef, "--ttl", "20m", "--host", "router", "--reason", why, "--wait", "25m"},
			RequestIn{Kind: KindSSH, Refs: []string{proxyRef}, TTL: 20 * time.Minute, Host: "router", Wait: 25 * time.Minute}},
		{[]string{"store", storeRef, "--reason", why, "--wait", "25m"}, RequestIn{Kind: KindStore, Refs: []string{storeRef}, Wait: 25 * time.Minute}},
	} {
		got := make(chan RequestIn, 1)
		whenAsked(t, e.b, func(r *Request) {
			got <- RequestIn{Kind: r.Kind, Refs: r.Refs, TTL: r.TTL, Host: r.Host, Reason: r.Reason, Wait: r.Expires.Sub(r.Created)}
			e.b.decide(r, Result{Status: "denied", By: "test"})
		})
		out, err := runCLI(t, sock, storeValue, nil, c.args...)
		select {
		case in := <-got:
			c.want.Reason = why
			if !reflect.DeepEqual(in, c.want) {
				t.Errorf("%q asks %+v, want %+v", c.args, in, c.want)
			}
		default:
			t.Fatalf("%q: the service got no request (%v: %s)", c.args, err, out)
		}
	}
	for _, args := range [][]string{{"read", proxyRef}, {"ssh-add", proxyRef, "--ttl", "20m"}, {"store", storeRef}} {
		if out, err := runCLI(t, sock, "", nil, args...); err == nil || !strings.Contains(out, "no reason given") {
			t.Errorf("%q without a reason: %v: %s", args, err, out)
		}
	}
	if out, err := runCLI(t, sock, "", nil, "read", proxyRef, "--resaon", why); err == nil || !strings.Contains(out, "-resaon") {
		t.Errorf("an unknown option after the reference isn't named: %v: %s", err, out)
	}
}

// What follows opgate run's command belongs to that command, with or without "--"; so does what follows "--" elsewhere.
func TestParseArgsStopsWhereItMust(t *testing.T) {
	for _, c := range []struct{ line, reason, rest string }{
		{"run --reason a -- cmd --reason x", "a", "cmd --reason x"},
		{"run --reason a cmd --reason x", "a", "cmd --reason x"},
		{"run --reason a cmd -- --reason x", "a", "cmd -- --reason x"},
		{"read ref --reason a -- --reason x", "a", "ref --reason x"},
		{"read --reason a -- ref --reason x", "a", "ref --reason x"},
		{"read --reason a ref --reason b ref2", "b", "ref ref2"}, // the last one wins
		{"read --reason a", "a", ""},
	} {
		words := strings.Fields(c.line)
		fs := flag.NewFlagSet(words[0], flag.ContinueOnError)
		reason := fs.String("reason", "", "")
		if err := parseArgs(fs, words[1:]); err != nil || *reason != c.reason || strings.Join(fs.Args(), " ") != c.rest {
			t.Errorf("%s: reason %q, rest %q, %v", c.line, *reason, fs.Args(), err)
		}
	}
}
