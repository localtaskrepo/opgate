package main

import (
	"html/template"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Asker is the human-readable version of a request's process chain: which agent app asked, the command it ran and
// the script (if any) that called opgate.
type Asker struct {
	Agent   string // "Claude Code (VS Code)", "Codex", "Terminal", or ""
	Command string // the command the agent ran, unwrapped from the agent's shell wrapper
	Script  string // base name of the script that called opgate, e.g. "cf-dns.sh"
	Project string // the repository the agent works in, "webapp"; "homelab → webapp" when the asking process is in another
	Root    string // that repository's folder (its lotar icon)
}

// unwrapShell returns the command inside an agent's shell wrapper: Claude Code runs
// `bash -c source <snapshot> && ... && eval '<command>' < /dev/null && pwd -P >| ...`.
func unwrapShell(cmd string) string {
	i := strings.Index(cmd, "eval '")
	if i < 0 {
		return cmd
	}
	rest := cmd[i+len("eval '"):]
	var b strings.Builder
	for j := 0; j < len(rest); j++ {
		// a quote inside the command: bash writes it as '\'' , Claude Code as '"'"'
		if strings.HasPrefix(rest[j:], `'\''`) {
			b.WriteByte('\'')
			j += 3
			continue
		}
		if strings.HasPrefix(rest[j:], `'"'"'`) {
			b.WriteByte('\'')
			j += 4
			continue
		}
		if rest[j] == '\'' {
			break
		}
		b.WriteByte(rest[j])
	}
	return strings.TrimSpace(b.String())
}

// describe reads a chain known only by command lines (audit log, tests); live requests use identify() with the
// kernel's facts (Request.Asker).
func describe(chain []string) Asker {
	a, _ := identify(procsFromArgs(chain))
	return a
}

// askerOf is who asked: the kernel-checked Asker of a live request, else what the command lines say.
func askerOf(r *Request) Asker {
	if r.Asker != (Asker{}) {
		return r.Asker
	}
	return describe(r.Caller)
}

// short cuts s to n characters on a word boundary.
func short(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	cut := n
	for i := n; i > n/2; i-- {
		if r[i] == ' ' {
			cut = i
			break
		}
	}
	return string(r[:cut]) + " …"
}

// refBody is a reference without its scheme (op:// or local://).
func refBody(ref string) string {
	if b, ok := strings.CutPrefix(ref, localScheme); ok {
		return b
	}
	return strings.TrimPrefix(ref, "op://")
}

// friendlyItem is the item title of a reference without the "opgate " prefix: "router key".
func friendlyItem(ref string) string {
	p := strings.Split(refBody(ref), "/")
	if len(p) < 2 {
		return ref
	}
	return strings.TrimSuffix(strings.TrimPrefix(p[1], "opgate "), "?document")
}

func capitalize(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// firstRef is the request's first reference ("" for a malformed audit line without one).
func firstRef(r *Request) string {
	if len(r.Refs) == 0 {
		return ""
	}
	return r.Refs[0]
}

var portSuffix = regexp.MustCompile(`:[0-9]+\b`)

// breakable is a title for a headline: it may wrap before a host's port, never inside it (sandbox.example.com
// <wbr>:8443), so narrow screens don't split the port's digits.
func breakable(s string) template.HTML {
	return template.HTML(portSuffix.ReplaceAllString(template.HTMLEscapeString(s), "<wbr>$0"))
}

// pageTitle is the short headline of the page: "Router key for 1 h", "Cloudflare DNS token" (fields, script and
// agent are shown next to it).
func pageTitle(r *Request) string {
	if r.Kind == KindSSH {
		return capitalize(friendlyItem(firstRef(r))) // the duration is on the switch, where the owner can change it
	}
	if r.Kind == KindRestore {
		return "Load " + friendlyItem(firstRef(r)) + " again"
	}
	if r.Kind == KindStore {
		p, _ := splitRef(firstRef(r))
		return "Save " + p.Item // the field and the vault are below it
	}
	if r.Kind != KindSecrets {
		return capitalize(summary(r))
	}
	var items []string
	for _, ref := range r.Refs {
		if it := friendlyItem(ref); !slices.Contains(items, it) {
			items = append(items, it)
		}
	}
	t := capitalize(strings.Join(items, " + "))
	if r.Proxy != nil {
		t += " → " + strings.Join(r.Proxy.Hosts, ", ")
	}
	return t
}

// shortHome writes the owner's own home folder as ~, in a path or anywhere in a command. Another user's home and
// /Users inside a longer path or URL stay as they are.
func shortHome(s string) string {
	h, err := os.UserHomeDir()
	if err != nil || len(h) < 2 {
		return s
	}
	var b strings.Builder
	for from := 0; ; {
		i := strings.Index(s[from:], h)
		if i < 0 {
			return b.String() + s[from:]
		}
		i += from
		end := i + len(h)
		b.WriteString(s[from:i])
		if (i == 0 || strings.IndexByte(" \t\n'\"=(<>", s[i-1]) >= 0) && (end == len(s) || strings.IndexByte("/ \t\n'\"):;<>|&", s[end]) >= 0) {
			b.WriteByte('~')
		} else {
			b.WriteString(h)
		}
		from = end
	}
}

var (
	// a shell word with its quotes, a separator, or a quote that never closes
	cmdToken   = regexp.MustCompile("(?s)(?:[^\\s'\"\\\\;|&()`]|\\\\.|'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\")+|[\\n;|&()`]|\\S")
	assignment = regexp.MustCompile(`^[A-Za-z_]\w*=`)
	dqEscape   = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`")
)

// opgate's options (main.go) by whether the next word is their value. One missing here ends opgate's part of the
// command, so what follows is shown.
var optionTakesValue = map[string]bool{"reason": true, "env": true, "host": true, "header": true, "ttl": true, "wait": true,
	"name": true, "proxy": false, "fresh": false, "final": false}

// the part of a command that elideReason is in
const (
	atStart       = iota // before the program
	atSubcommand         // after opgate or op
	atOption             // opgate's options, up to where parseArgs (main.go) stops reading them
	atOptionValue        // the value of an option
	atReason             // the value of --reason
	atRest               // arguments of any other command: never touched
)

// elideReason writes opgate's own reason in a command as "…": the first --reason among an opgate or op command's
// options, or OPGATE_REASON= in front of a command. Only a value that shown accepts is left out, or the words of
// unquoted (if any) as the option's value; arguments of the command opgate runs never are.
func elideReason(cmd, unquoted string, shown func(value string) bool) string {
	var b strings.Builder
	done, pos := 0, 0 // written to b; read
	elide := func(from, to int) {
		if to > from && shown(cmd[from:to]) {
			b.WriteString(cmd[done:from] + "…")
			done = to
		}
	}
	option := func(from, to int) {
		if unquoted != "" && strings.HasPrefix(cmd[from:]+" ", unquoted+" ") {
			b.WriteString(cmd[done:from] + "…")
			done = from + len(unquoted)
			pos = done
			return
		}
		elide(from, to)
	}
	at, prog, anywhere := atStart, "", false // anywhere: options may follow the references
	for {
		loc := cmdToken.FindStringIndex(cmd[pos:])
		if loc == nil {
			return b.String() + cmd[done:]
		}
		from, to := pos+loc[0], pos+loc[1]
		tok := cmd[from:to]
		pos = to
		switch {
		case len(tok) == 1 && strings.Contains("\n;|&()`", tok):
			at = atStart
			if tok == ")" {
				at = atRest
			}
		case tok == "\\\n": // the command goes on in the next line
		case at == atStart && assignment.MatchString(tok):
			if strings.HasPrefix(tok, "OPGATE_REASON=") {
				elide(from+len("OPGATE_REASON="), to)
			}
		case at == atStart && tok == "export":
		case at == atStart:
			at = atRest
			if prog = path.Base(tok); prog == "opgate" || prog == "op" {
				at = atSubcommand
			}
		case at == atSubcommand:
			at, anywhere = atOption, prog == "opgate" && optionsAnywhere[tok]
		case at == atOptionValue:
			at = atOption
		case at == atReason:
			option(from, to)
			at = atRest
		case at == atOption:
			name, _, inline := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-"), "=")
			takesValue, known := optionTakesValue[name]
			switch {
			case anywhere && tok[0] != '-': // a reference
			case !known || tok[0] != '-':
				at = atRest
			case name == "reason" && inline:
				option(from+strings.Index(tok, "=")+1, to)
				at = atRest
			case name == "reason":
				at = atReason
			case takesValue && !inline:
				at = atOptionValue
			}
		}
	}
}

// unquote is what the shell makes of a word that is quoted as a whole, or not at all.
func unquote(w string) string {
	if n := len(w); n >= 2 && w[0] == w[n-1] {
		switch w[0] {
		case '\'':
			return w[1 : n-1]
		case '"':
			return dqEscape.Replace(w[1 : n-1])
		}
	}
	return w
}

// hideReason leaves the reason out of a command that is shown below it: only where the text is the same, so nothing
// is hidden that the page doesn't show.
func hideReason(cmd, reason string) string {
	if reason == "" {
		return cmd
	}
	shown := func(v string) bool {
		return shortPaths(strings.Join(strings.Fields(unquote(v)), " ")) == reason
	}
	// ps reports arguments without their quotes: the reason's words after --reason are one value
	unquoted := ""
	if strings.Contains(reason, " ") && !strings.ContainsAny(reason, `"\$`+"`") {
		unquoted = reason
	}
	return elideReason(cmd, unquoted, shown)
}

// shownCmd is a command as the pages show it below its reason; the full command lines stay in the process chain.
func shownCmd(cmd, reason string) string { return shortPaths(hideReason(cmd, reason)) }

// runsSuffix is what `opgate run` adds to the agent's reason: " (runs: <command>)".
var runsSuffix = regexp.MustCompile(`\s*\(runs: (.*)\)\s*$`)

// joinRuns appends the command `opgate run` sent in its own request field to the reason as " (runs: <command>)",
// which the pages show as the command that gets the secrets. A reason that already ends in that form gets brackets
// instead, so a client can't name a command it doesn't run.
func joinRuns(reason, runs string) string {
	reason = runsSuffix.ReplaceAllString(reason, " [runs: $1]")
	if runs != "" {
		reason += " (runs: " + runs + ")"
	}
	return reason
}

// splitReason separates the agent's own words from the command `opgate run` appended to them, so the pages show the
// reason once and the command where commands go. Paths in the reason are shortened like in commands.
func splitReason(reason string) (why, runs string) {
	m := runsSuffix.FindStringSubmatchIndex(reason)
	if m == nil {
		return shortPaths(reason), ""
	}
	return shortPaths(strings.TrimSpace(reason[:m[0]])), reason[m[2]:m[3]]
}

// reasonOnly is the agent's reason without the appended command.
func reasonOnly(reason string) string {
	why, _ := splitReason(reason)
	return why
}
