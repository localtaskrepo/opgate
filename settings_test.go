package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cli runs a command line ("opgate" or "op" first) as its own process with home as the home folder.
func cli(t *testing.T, home string, env []string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInvalidSettings$")
	cmd.Env = append(os.Environ(), "HOME="+home, "OPGATE_MODE=", "OPGATE_REASON=test the settings", "OPGATE_SOCKET="+filepath.Join(home, "none.sock"),
		"OPGATE_TEST_SETTINGS_ARGS="+strings.Join(args, "\x1f"))
	cmd.Env = append(cmd.Env, env...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

// settingsHome is a home folder with these files in ~/.config/opgate.
func settingsHome(t *testing.T, files map[string]string) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".config/opgate")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// A mode or timing setting that can't be used is told once on stderr, with the value used instead, and stops nothing.
func TestInvalidSettings(t *testing.T) {
	if args := os.Getenv("OPGATE_TEST_SETTINGS_ARGS"); args != "" { // the child: run the real command line
		os.Args = strings.Split(args, "\x1f")
		main()
		os.Exit(0)
	}
	realOp := "OPGATE_REAL_OP=" + fakeOp(t, false)
	const (
		ref     = "op://Agents/app/token"
		envMsg  = `$OPGATE_MODE: "Touchid" is not auto, phone or touchid; using `
		fileMsg = `~/.config/opgate/mode: "Phone" is not auto, phone or touchid; using auto`
		timing  = `{"op_timeout":"10m","away_idle":"5m","max_wait":"30s"}`
		opMsg   = "~/.config/opgate/config.json: op_timeout 10m0s is not within 5s to 5m; using 30s"
		waitMsg = "~/.config/opgate/config.json: max_wait 30s is not within 1m to 24h; using 2h0m0s"
	)
	for _, c := range []struct {
		name   string
		files  map[string]string
		env    []string
		args   []string
		stdout string
		want   []string // each once on stderr; none: stderr has no message about a setting
	}{
		{"env, valid file", map[string]string{"mode": "phone\n"}, []string{"OPGATE_MODE=Touchid"}, []string{"opgate", "mode"}, "phone\n", []string{envMsg + "phone"}},
		{"env, no file", nil, []string{"OPGATE_MODE=Touchid"}, []string{"opgate", "mode"}, "auto\n", []string{envMsg + "auto"}},
		{"file", map[string]string{"mode": "Phone\n"}, nil, []string{"opgate", "mode"}, "auto\n", []string{fileMsg}},
		{"both", map[string]string{"mode": "Phone\n"}, []string{"OPGATE_MODE=Touchid"}, []string{"opgate", "mode"}, "auto\n", []string{envMsg + "auto", fileMsg}},
		{"valid env over a bad file", map[string]string{"mode": "Phone\n"}, []string{"OPGATE_MODE=touchid"}, []string{"opgate", "mode"}, "touchid\n", nil},
		{"nothing set", nil, nil, []string{"opgate", "mode"}, "auto\n", nil},
		{"opgate read", map[string]string{"mode": "touchid\n", "config.json": timing}, []string{"OPGATE_MODE=Touchid", realOp},
			[]string{"opgate", "read", ref}, "from-op\n", []string{envMsg + "touchid", opMsg, waitMsg}},
		{"op read", map[string]string{"mode": "Phone\n", "config.json": timing}, []string{realOp},
			[]string{"op", "read", "--no-newline", ref}, "from-op", []string{fileMsg, opMsg, waitMsg}},
	} {
		t.Run(c.name, func(t *testing.T) {
			stdout, stderr, code := cli(t, settingsHome(t, c.files), c.env, c.args...)
			if code != 0 || stdout != c.stdout {
				t.Errorf("exit %d, stdout %q, want %q (stderr %s)", code, stdout, c.stdout, stderr)
			}
			for _, w := range c.want {
				if strings.Count(stderr, w) != 1 {
					t.Errorf("want once %q in stderr:\n%s", w, stderr)
				}
			}
			if n := strings.Count(stderr, "; using "); n != len(c.want) {
				t.Errorf("%d messages, want %d:\n%s", n, len(c.want), stderr)
			}
		})
	}
}

// A timing value outside its range leaves the valid ones in the same file in place.
func TestTimingOutsideRangeKeepsTheRest(t *testing.T) {
	t.Setenv("HOME", settingsHome(t, map[string]string{"config.json": `{"op_timeout":"10m","away_idle":"5m","max_wait":"30s"}`}))
	c := loadConfig()
	def := defaultConfig()
	if c.AwayIdle.Duration != 5*time.Minute || c.OpTimeout != def.OpTimeout || c.MaxWait != def.MaxWait {
		t.Errorf("away_idle %v, op_timeout %v, max_wait %v", c.AwayIdle, c.OpTimeout, c.MaxWait)
	}
}

// Settings files that can't be read (here: folders) are told and don't stop anything.
func TestUnreadableSettings(t *testing.T) {
	home := settingsHome(t, nil)
	for _, name := range []string{"mode", "config.json"} {
		if err := os.Mkdir(filepath.Join(home, ".config/opgate", name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	stdout, stderr, code := cli(t, home, []string{"OPGATE_REAL_OP=" + fakeOp(t, false)}, "opgate", "read", "op://Agents/app/token")
	if code != 0 || stdout != "from-op\n" {
		t.Errorf("exit %d, stdout %q", code, stdout)
	}
	for _, w := range []string{"~/.config/opgate/mode ignored: ", "~/.config/opgate/config.json ignored: "} {
		if strings.Count(stderr, w) != 1 {
			t.Errorf("want once %q in stderr:\n%s", w, stderr)
		}
	}
}

func TestModeTakesOneArgument(t *testing.T) {
	home := settingsHome(t, map[string]string{"mode": "auto\n"})
	stdout, stderr, code := cli(t, home, nil, "opgate", "mode", "phone", "touchid")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "usage: opgate mode [auto|phone|touchid]") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".config/opgate/mode")); string(b) != "auto\n" {
		t.Errorf("mode file %q", b)
	}
}
