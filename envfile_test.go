package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeEnvFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// echoRefs answers each reference with "<reference>", so a test sees exactly what was asked for.
func echoRefs(refs []string) (map[string]string, error) {
	vals := map[string]string{}
	for _, r := range refs {
		vals[r] = "<" + r + ">"
	}
	return vals, nil
}

func TestEnvFileSyntax(t *testing.T) {
	long := strings.Repeat("x", 70_000)
	shell := []string{"APP=dev", "SHELL_REF=op://V/shell/f", "BLANK="}
	for _, c := range []struct {
		name, body string
		want       []string // after the shell's own variables
	}{
		{"line over 64 KB", "BIG=" + long + "\nAFTER=op://V/I/h\n", []string{"BIG=" + long, "AFTER=<op://V/I/h>"}},
		{"empty lines and comments", "\n  \n# A=1\n  # B=2\nC=3", []string{"C=3"}},
		{"empty value", "A=\nB=\"\"\nC= # note\n", []string{"A=", "B=", "C="}},
		{"CRLF and byte order mark", "\ufeffA=1\r\nB=\"2\"\r\n", []string{"A=1", "B=2"}},
		{"space around name and value", " A =  x y \t\nB = \" x \"\n", []string{"A=x y", "B= x "}},
		{"export", "export A=1\nexport\tB=\"op://V/I/f\"\nexport=2\n", []string{"A=1", "B=<op://V/I/f>", "export=2"}},

		{"inline comment", "A=op://V/I/f # note\nB=\"x # y\" # it's\nC='x'\t# n\n", []string{"A=<op://V/I/f>", "B=x # y", "C=x"}},
		// Not documented; chosen: # starts a comment only after a space or tab, as in a shell.
		{"# without a space", "A=op://V/I/pass#1\nB=#fff\nC=http://h/#top\n", []string{"A=<op://V/I/pass#1>", "B=#fff", "C=http://h/#top"}},

		{"inner quotes", "A=\"say 'hi'\"\nB='say \"hi\"'\nC={\"foo\":\"bar\"}\nD=it's\nE=x\"\n",
			[]string{"A=say 'hi'", `B=say "hi"`, `C={"foo":"bar"}`, "D=it's", `E=x"`}},
		{"multi-line quoted", "A=\"one\n # two\nB=3\" # note\nC='x\n\ny'\nD=4\n", []string{"A=one\n # two\nB=3", "C=x\n\ny", "D=4"}},

		{"variables", "A=op://$APP/I/f\nB=\"${APP}-$APP.x\"\nC=${ APP }\nD='$APP ${APP}'\nE=[$BLANK]\n",
			[]string{"A=<op://dev/I/f>", "B=dev-dev.x", "C=dev", "D=$APP ${APP}", "E=[]"}},
		{"variable from the same file", "S=value\nO=${S}\nR=op://V/I/f\nR2=$R\nT=$SHELL_REF\n",
			[]string{"S=value", "O=value", "R=<op://V/I/f>", "R2=<op://V/I/f>", "T=<op://V/shell/f>"}},
		{"default", "A=op://${VAULT:-dev}/I/f\nB=${APP:-x}\nC=${NONE:-}\nD=[${BLANK:-x}]\n", []string{"A=<op://dev/I/f>", "B=dev", "C=", "D=[]"}},
		{"$ that names no variable", "A=5$\nB=$1\nC=\"$ x\"\n", []string{"A=5$", "B=$1", "C=$ x"}},

		// Which characters can be escaped isn't documented; chosen: $ " ' \ and #.
		{"escapes", `A="\$APP \"q\" \\ \' \#"` + "\n" + `B=\$APP x \# y \\` + "\n", []string{`A=$APP "q" \ ' #`, `B=$APP x # y \`}},
		// Not documented; chosen: in single quotes a \ is an ordinary character, as in a shell.
		{"\\ in single quotes", `A='\d+\n\$'` + "\n", []string{`A=\d+\n\$`}},
		{"scheme ending in op", "A=x desktop://y\n", []string{"A=x desktop://y"}},
	} {
		env, err := runEnv(shell, []string{writeEnvFile(t, c.body)}, echoRefs)
		want := append([]string{"APP=dev", "SHELL_REF=<op://V/shell/f>", "BLANK="}, c.want...)
		if err != nil || !slices.Equal(env, want) {
			t.Errorf("%s: %v\n got %.300q\nwant %.300q", c.name, err, env, want)
		}
	}
}

// What opgate doesn't follow is refused with the file and line, before anything is asked for and without the value.
func TestEnvFileRefusals(t *testing.T) {
	for _, c := range []struct {
		name, body, line string
	}{
		{"no =", "A=1\nSeCrEt\n", ":2:"},
		{"export without a value", "export SeCrEt\n", ":1:"},
		{"no name", "=SeCrEt\n", ":1:"},
		{"template in the name", "$SeCrEt=1\n", ":1:"},
		{"rest of an unquoted key", "K=-----BEGIN\nSeCrEt+/x==\n", ":2:"},
		{"quote not closed", "A=1\nB=\"SeCrEt\nC=2\n", ":2:"},
		{"single quote not closed", "B='SeCrEt\n", ":1:"},
		{"text after the quote", "A=\"\n\nx\" SeCrEt\n", ":3:"},
		{"# right after the quote", "A=\"x\"#SeCrEt\n", ":1:"},
		{"unescaped inner quotes", "A=\"{\"k\":\"SeCrEt\"}\"\n", ":1:"},
		{"# in inner quotes", "A={\"k\":\"SeCrEt # x\"}\n", ":1:"},
		{"undefined variable", "A=1\n\nB=pa$SeCrEt\n", ":3:"}, // not documented what it gives; chosen: refused
		{"undefined variable in quotes", "A=\"x\n${SeCrEt}\"\n", ":2:"},
		{"variable defined later", "A=$SeCrEt\nSeCrEt=1\n", ":1:"},
		{"${ not closed", "A=${SeCrEt\nB=}\n", ":1:"},
		{"not a name in ${}", "A=${SeCrEt!x}\n", ":1:"},
		{"variable in a default", "A=${NONE:-$SeCrEt}\n", ":1:"},
		{"unknown escape", `A="SeCrEt\n"` + "\n", ":1:"},
		{"\\ at the end of the line", "A=SeCrEt\\\nB=1\n", ":1:"},
		{"reference in a longer value", "A=1\nB=https://u:op://V/SeCrEt/f@h\n", ":2:"},
		{"template", "A={{ op://V/SeCrEt/f }}\n", ":1:"},
		{"reference in a longer value through a variable", "A=op://V/SeCrEt/f\nB=u:$A\n", ":2:"},
		{"not UTF-8", "A=1\nB=SeCrEt\xff\n", ":2:"},
		{"NUL", "A=1\nB=SeCrEt\x00\n", ":2:"},
		{"carriage return only", "A=SeCrEt\rB=1\n", ":1:"},
	} {
		f := writeEnvFile(t, "REF=op://V/I/f\n"+c.body)
		// the first line only makes sure there is something to ask for
		line := ":" + string(c.line[1]+1) + ":"
		env, err := runEnv(nil, []string{f}, func([]string) (map[string]string, error) {
			t.Errorf("%s: asked for the references", c.name)
			return nil, errors.New("asked")
		})
		if err == nil || env != nil || !strings.HasPrefix(err.Error(), f+line) || strings.Contains(err.Error(), "SeCrEt") {
			t.Errorf("%s: want an error at line %s without the value, got %q %v", c.name, line, env, err)
		}
	}
}

func TestEnvFilePrecedence(t *testing.T) {
	first, last := writeEnvFile(t, "A=first\nB=first\n"), writeEnvFile(t, "B=last\nC=$A $B $S\nB=again\n")
	env, err := runEnv([]string{"A=shell", "S=shell"}, []string{first, last}, echoRefs)
	if want := []string{"A=first", "S=shell", "B=again", "C=first last shell"}; err != nil || !slices.Equal(env, want) {
		t.Fatalf("%q %v, want %q", env, err, want)
	}
}

// An unreadable env file stops the run; a pipe too, as opgate reads env files more than once.
func TestEnvFileUnreadable(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{t.TempDir(), pipe, filepath.Join(t.TempDir(), "missing")} {
		done := make(chan error, 1)
		go func() {
			_, err := runEnv([]string{"A=op://V/I/f"}, []string{f}, func([]string) (map[string]string, error) {
				return nil, errors.New("asked")
			})
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), f) {
				t.Errorf("%s: %v", f, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still reading", f)
		}
	}
	if env, err := runEnv(nil, []string{os.DevNull}, echoRefs); err != nil || len(env) != 0 {
		t.Errorf("%s: %v %v", os.DevNull, env, err)
	}
}

// Local vault references are found however the env file writes them; a file opgate can't read goes to the real op only
// when it can't hold one.
func TestEnvFileLocalRefs(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		file string
		real bool
	}{
		{"after a long line", writeEnvFile(t, "BIG="+strings.Repeat("x", 70_000)+"\nA=local://home/a/b\n"), false},
		{"through a variable", writeEnvFile(t, "V=home\nA=\"local://${V}/a/b\" # note\n"), false},
		{"only in a comment", writeEnvFile(t, "A=op://V/I/f # was local://home/a/b\n"), true},
		{"refused syntax with a local reference", writeEnvFile(t, "A=local://home/a/b\nB=$NONE\n"), false},
		{"refused syntax without one", writeEnvFile(t, "A=op://V/I/f\nB=$NONE\n"), true},
		{"a pipe", pipe, false},
		{"missing", filepath.Join(t.TempDir(), "missing"), true},
	} {
		if got := toRealOp([]string{"run", "--env-file", c.file, "--", "env"}, nil, ModeTouchID); got != c.real {
			t.Errorf("%s: real op %v, want %v", c.name, got, c.real)
		}
	}
	if toRealOp([]string{"run", "--env-file", writeEnvFile(t, "B=$NONE\n"), "--", "env"}, []string{"A=local://home/a/b"}, ModeTouchID) {
		t.Error("a local reference in the environment went to the real op")
	}
}
