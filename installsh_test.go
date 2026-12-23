package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// installStub stands in for every command install.sh runs that builds, signs or reaches this Mac's keychain and
// launchd, and, copied by `go build`, for the new build. It logs its calls; $FAIL names the one that fails (final:
// handover --final), $HANDOVER is the first handover's exit code.
const installStub = `#!/bin/bash
name=${0##*/}
echo "$name $*" >> "$CALLS"
case "$name $1" in
"$FAIL") echo "$FAIL failed" >&2; exit 1 ;;
"go build")
  while [ "$1" != -o ]; do shift; done
  cp "$0" "$2" ;;
"codesign -d") echo "designated => stub" ;;
"opgate.new handover")
  [ "$2" = --final ] || exit "$HANDOVER"
  [ "$FAIL" != final ] ;;
"launchctl print") echo "state = running" ;;
esac
`

// runInstall runs install.sh with an empty HOME and the stubs, and returns its exit code, stderr and the calls made.
func runInstall(t *testing.T, handover, fail string, args ...string) (code int, stderr string, calls []string) {
	t.Helper()
	return runInstallIn(t, filepath.Join(t.TempDir(), "home"), handover, fail, args...)
}

// runInstallIn is runInstall with the given HOME.
func runInstallIn(t *testing.T, home, handover, fail string, args ...string) (code int, stderr string, calls []string) {
	t.Helper()
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "bin"), filepath.Join(dir, "calls")
	for _, d := range []string{filepath.Join(home, "Library/LaunchAgents"), bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"go", "security", "codesign", "plutil", "launchctl", "sleep"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(installStub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var errOut strings.Builder
	c := exec.Command("/bin/bash", append([]string{"install.sh"}, args...)...)
	c.Env = []string{"HOME=" + home, "PATH=" + bin + ":/usr/bin:/bin", "CALLS=" + log, "HANDOVER=" + handover, "FAIL=" + fail}
	c.Stderr = &errOut
	if err := c.Run(); err != nil && c.ProcessState == nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return c.ProcessState.ExitCode(), errOut.String(), strings.Split(strings.TrimSpace(string(b)), "\n")
}

const macPrompt = "opgate.new keychain-check" // without --fresh: opens the keychain prompt at the Mac

func TestInstallPhoneOnlyNeverAsksAtTheMac(t *testing.T) {
	code, stderr, calls := runInstall(t, "3", "", "--phone-only")
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	last := lines[len(lines)-1]
	if code != 1 || !strings.HasPrefix(last, "not installed: ") || !strings.HasSuffix(last, "; opgate keeps running the old build") {
		t.Errorf("exit %d, last stderr line %q", code, last)
	}
	if slices.Contains(calls, macPrompt) {
		t.Error("asked at the Mac")
	}
	if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "launchctl ") }) {
		t.Errorf("touched the running opgate: %q", calls)
	}
}

func TestInstallPhoneOnlyInstallsAfterTheHandover(t *testing.T) {
	code, stderr, calls := runInstall(t, "0", "", "--phone-only")
	if code != 0 || slices.Contains(calls, macPrompt) || !slices.Contains(calls, "opgate.new keychain-check --fresh") {
		t.Errorf("exit %d, calls %q\n%s", code, calls, stderr)
	}
}

func TestInstallWithoutOptionAsksAtTheMac(t *testing.T) {
	code, stderr, calls := runInstall(t, "3", "")
	if code != 0 || !slices.Contains(calls, macPrompt) {
		t.Errorf("exit %d, calls %q\n%s", code, calls, stderr)
	}
}

// The logs are for the owner only; the standing rules' folder in between stays one that can be opened.
func TestInstallLogModes(t *testing.T) {
	for _, before := range []os.FileMode{0o700, 0o600} { // 0600: left by an earlier install.sh
		home := t.TempDir()
		logs := filepath.Join(home, "Library/Logs/opgate")
		standing := filepath.Join(logs, "standing")
		if err := os.MkdirAll(standing, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(logs, "audit.jsonl"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(standing, before); err != nil {
			t.Fatal(err)
		}
		if code, stderr, _ := runInstallIn(t, home, "0", ""); code != 0 {
			t.Fatalf("exit %d\n%s", code, stderr)
		}
		for name, want := range map[string]os.FileMode{"standing": 0o700, "audit.jsonl": 0o600, "opgate.log": 0o600} {
			fi, err := os.Stat(filepath.Join(logs, name))
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != want {
				t.Errorf("standing %o before: %s is %o after, want %o", before, name, got, want)
			}
		}
	}
}

func TestInstallUnknownOptionFailsBeforeBuilding(t *testing.T) {
	for _, args := range [][]string{{"--phone"}, {"--phone-only", "x"}, {""}} {
		code, stderr, calls := runInstall(t, "0", "", args...)
		if code == 0 || !strings.Contains(stderr, "unknown option") || !slices.Equal(calls, []string{""}) {
			t.Errorf("%q: exit %d, stderr %q, calls %q", args, code, stderr, calls)
		}
	}
}

// Whoever runs --phone-only unattended tells "not approved" from "broken" by the `not installed:` line.
func TestInstallBrokenBuildIsNotReportedAsNotInstalled(t *testing.T) {
	for _, fail := range []string{"go test", "go build"} {
		code, stderr, calls := runInstall(t, "0", fail, "--phone-only")
		if code == 0 || !strings.Contains(stderr, fail+" failed") || strings.Contains(stderr, "not installed:") {
			t.Errorf("%s: exit %d, stderr %q, calls %q", fail, code, stderr, calls)
		}
	}
}

// The last copy comes right before the restart, after everything that can still stop the install.
func TestInstallLastCopyBeforeTheRestart(t *testing.T) {
	const final = "opgate.new handover --final"
	for _, handover := range []string{"0", "3"} {
		code, stderr, calls := runInstall(t, handover, "")
		i := slices.Index(calls, final)
		if code != 0 || i < 1 || calls[i-1] != "opgate.new keychain-check --fresh" || !strings.HasPrefix(calls[i+1], "plutil ") {
			t.Errorf("handover %s: exit %d, calls %q\n%s", handover, code, calls, stderr)
		}
	}
	code, stderr, calls := runInstall(t, "0", "final", "--phone-only")
	if code != 1 || !strings.Contains(stderr, "not installed: ") || calls[len(calls)-1] != final {
		t.Errorf("last copy failed: exit %d, stderr %q, calls %q", code, stderr, calls)
	}
}
