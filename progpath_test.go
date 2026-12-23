package main

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// fmtCmdText runs fmtCmd of web/app.js in macOS's JavaScript engine with a minimal document, and returns what the
// pages then show of each command: its lines, without tooltips.
func fmtCmdText(t *testing.T, cmds []string) []string {
	t.Helper()
	js, err := web.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, src, ok := strings.Cut(string(js), "\nfunction shellLex(")
	src, _, ok2 := strings.Cut(src, "\n// fmtInto ")
	if !ok || !ok2 {
		t.Fatal("app.js: shellLex and fmtCmd not found")
	}
	in, _ := json.Marshal(cmds)
	script := `class El {
  constructor() { this.childNodes = []; }
  appendChild(n) { this.childNodes.push(n); return n; }
  append(s) { this.childNodes.push({ textContent: s }); }
  get lastChild() { const kids = this.childNodes; return { after: n => kids.push(n) }; }
  set textContent(s) { this.childNodes = [{ textContent: s }]; }
  get textContent() { return this.childNodes.map(n => n.textContent).join(''); }
}
const document = { createElement: () => new El(), createDocumentFragment: () => new El(), createTextNode: s => ({ textContent: s }) };
function shellLex(` + src + `
JSON.stringify(` + string(in) + `.map(c => fmtCmd(c).childNodes.map(l => l.textContent).join('\n')));`
	out, err := exec.Command("/usr/bin/osascript", "-l", "JavaScript", "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("osascript: %v\n%s", err, out)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil || len(got) != len(cmds) {
		t.Fatalf("osascript printed %q (%v)", out, err)
	}
	return got
}

// A phone shows no tooltips, so a program in the home or scratch folder keeps its path on the page.
func TestPagesShowTheProgramsPath(t *testing.T) {
	t.Setenv("HOME", "/Users/me")
	scratch := "/private/tmp/claude-501/-Users-me-Development-webapp/a9189031-2b1b-4eab-beef-5bf443cb6193/"
	tests := []struct{ cmd, want string }{
		{"~/.local/bin/opgate read op://Agents/k/v", "~/.local/bin/opgate read op://Agents/k/v"},
		{"/Users/me/bin/x --yes", "~/bin/x --yes"},
		{"cd /x && A=b ~/bin/x --yes", "cd /x\n&& A=b ~/bin/x --yes"},
		{scratch + "x.sh up", "…/x.sh up"},
		{"/opt/homebrew/bin/node ~/x.js", "node ~/x.js"},
	}
	var cmds []string
	for _, tt := range tests {
		cmds = append(cmds, shownCmd(tt.cmd, ""))
	}
	for i, got := range fmtCmdText(t, cmds) {
		if got != tests[i].want {
			t.Errorf("%q shows as %q, want %q", tests[i].cmd, got, tests[i].want)
		}
	}
}
