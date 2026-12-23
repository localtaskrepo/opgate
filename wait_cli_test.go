package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The CLI's --wait and $OPGATE_WAIT reach the service: the test binary runs main() as `opgate ssh-add` in a child
// process against a test service, which records how long each request waits and denies it.
func TestCLIWaitReachesService(t *testing.T) {
	if args := os.Getenv("OPGATE_TEST_CLI_ARGS"); args != "" { // the child: run the real command line
		os.Args = append([]string{"opgate"}, strings.Split(args, "\x1f")...)
		main()
		return
	}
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
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIWaitReachesService$")
		cmd.Env = append(os.Environ(), "OPGATE_TEST_CLI_ARGS="+strings.Join(args, "\x1f"), "OPGATE_SOCKET="+sock,
			"OPGATE_WAIT="+c.env, "HOME="+t.TempDir())
		got := make(chan time.Duration, 1)
		whenAsked(t, e.b, func(r *Request) {
			got <- r.Expires.Sub(r.Created)
			e.b.decide(r, Result{Status: "denied", By: "test"})
		})
		out, err := cmd.CombinedOutput()
		cancel()
		select {
		case w := <-got:
			if w != c.want {
				t.Errorf("%s: waits %v, want %v (%v: %s)", c.name, w, c.want, err, out)
			}
		default:
			t.Errorf("%s: the service got no request (%v: %s)", c.name, err, out)
		}
		if err == nil || !strings.Contains(string(out), "denied") {
			t.Errorf("%s: want denied, got %v: %s", c.name, err, out)
		}
	}
}
