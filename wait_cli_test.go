package main

import (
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
		cmd := exec.Command(os.Args[0], "-test.run=^TestCLIWaitReachesService$")
		cmd.Env = append(os.Environ(), "OPGATE_TEST_CLI_ARGS="+strings.Join(args, "\x1f"), "OPGATE_SOCKET="+sock,
			"OPGATE_WAIT="+c.env, "HOME="+t.TempDir())
		got := make(chan time.Duration, 1)
		go func() {
			for i := 0; i < 1000; i++ {
				if p := e.b.Pending(); len(p) > 0 {
					got <- p[0].Expires.Sub(p[0].Created)
					e.b.decide(p[0], Result{Status: "denied", By: "test"})
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			got <- -1
		}()
		out, err := cmd.CombinedOutput()
		if w := <-got; w != c.want {
			t.Errorf("%s: waits %v, want %v (%v: %s)", c.name, w, c.want, err, out)
		}
		if err == nil || !strings.Contains(string(out), "denied") {
			t.Errorf("%s: want denied, got %v: %s", c.name, err, out)
		}
	}
}
