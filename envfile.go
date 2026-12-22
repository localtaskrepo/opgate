package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Env files (`op run --env-file`) follow 1Password's syntax rules
// (https://www.1password.dev/cli/secrets-environment-variables/). What opgate doesn't support, or what the rules leave
// open and could be misread, is refused with the file and line. An error never quotes the file: a broken line, even
// what looks like a name, can be part of a secret.

var errNotRegular = errors.New("not a regular file (opgate reads an env file more than once, so a pipe won't do)")

// readEnvFile reads by position: /dev/stdin and /dev/fd/N share their offset with later readers of the same file.
func readEnvFile(name string) (string, error) {
	if name == os.DevNull {
		return "", nil
	}
	st, err := os.Stat(name) // before opening: that waits for a pipe's writer
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s: %w", name, errNotRegular)
	}
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.NewSectionReader(f, 0, st.Size()))
	return string(data), err
}

var (
	envName      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)
	envExport    = regexp.MustCompile(`^export[ \t]+`)
	envVar       = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z0-9_]*)`)
	envVarBraces = regexp.MustCompile(`^\$\{[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*(:-[^$\\"'{}\n]*)?\}`)
	envAfter     = regexp.MustCompile(`^[ \t]*($|\n|[ \t]#)`) // what may follow a closing quote
	refInside    = regexp.MustCompile(`[^A-Za-z0-9](op|local)://`)
)

// envParser reads one env file; s is what is left of it.
type envParser struct {
	s      string
	line   int
	lookup func(name string) (string, bool)
}

// parseEnvFile calls set for each variable in order. lookup gives the value of a $VAR: the variables set so far.
func parseEnvFile(name, data string, lookup func(string) (string, bool), set func(k, v string)) error {
	p := &envParser{s: strings.ReplaceAll(strings.TrimPrefix(data, "\ufeff"), "\r\n", "\n"), line: 1, lookup: lookup}
	for p.s != "" {
		k, v, err := p.statement()
		if err != nil {
			return fmt.Errorf("%s:%d: %w", name, p.line, err)
		}
		if k != "" {
			set(k, v)
		}
		p.skipLine()
	}
	return nil
}

func (p *envParser) take(n int) string {
	t := p.s[:n]
	p.s = p.s[n:]
	p.line += strings.Count(t, "\n")
	return t
}

func (p *envParser) skipLine() {
	if i := strings.IndexByte(p.s, '\n'); i >= 0 {
		p.take(i + 1)
	} else {
		p.s = ""
	}
}

func (p *envParser) skipBlanks() { p.s = strings.TrimLeft(p.s, " \t") }

// statement reads one KEY=VALUE up to its line end or comment; an empty name for an empty or comment line.
func (p *envParser) statement() (k, v string, err error) {
	line, _, _ := strings.Cut(p.s, "\n")
	if t := strings.TrimSpace(line); t == "" || t[0] == '#' {
		return "", "", nil
	}
	key, _, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", errors.New("no NAME=VALUE (a value over several lines needs quotes)")
	}
	k = envExport.ReplaceAllString(strings.TrimSpace(key), "")
	if !envName.MatchString(k) {
		return "", "", errors.New("a variable name has only letters, digits, _, . and -, and doesn't start with a digit")
	}
	p.take(len(key) + 1)
	start := p.line
	if v, err = p.value(); err != nil {
		return "", "", err
	}
	if refInside.MatchString(v) {
		p.line = start
		return "", "", errors.New("a reference inside a longer value or a template isn't supported: " +
			"the whole value must be the op:// or local:// reference")
	}
	return k, v, nil
}

func (p *envParser) value() (string, error) {
	unspaced := p.s
	p.skipBlanks()
	if p.s == "" || p.s[0] != '"' && p.s[0] != '\'' {
		p.s = unspaced // a # after a space starts a comment here too
		return p.unquoted()
	}
	start := p.line
	quote := p.take(1)[0]
	var v strings.Builder
	for {
		if p.s == "" {
			p.line = start
			return "", errors.New("the quote that starts the value isn't closed")
		}
		if p.s[0] == quote {
			p.take(1)
			break
		}
		part, err := p.next(quote == '\'')
		if err != nil {
			return "", err
		}
		v.WriteString(part)
	}
	if !envAfter.MatchString(p.s) {
		return "", errors.New(`text after the closing quote (write a quote inside the value as \", and a space before a # comment)`)
	}
	return v.String(), nil
}

func (p *envParser) unquoted() (string, error) {
	var v strings.Builder
	quotes := map[byte]int{}
	kept := 0 // the length up to the last character that isn't a trailing blank
	blank := false
	for p.s != "" && p.s[0] != '\n' {
		c := p.s[0]
		if c == '#' && blank {
			if quotes['"']%2 == 1 || quotes['\'']%2 == 1 {
				return "", errors.New("a # after an open quote inside the value: put quotes around the whole value")
			}
			break
		}
		quotes[c]++
		part, err := p.next(false)
		if err != nil {
			return "", err
		}
		v.WriteString(part)
		if blank = c == ' ' || c == '\t'; !blank {
			kept = v.Len()
		}
	}
	return strings.TrimLeft(v.String()[:kept], " \t"), nil
}

// next takes one character, escape or variable and returns what it stands for.
func (p *envParser) next(literal bool) (string, error) {
	r, n := utf8.DecodeRuneInString(p.s)
	switch {
	case r == utf8.RuneError && n == 1:
		return "", errors.New("not UTF-8 text")
	case r == 0 || r == '\r':
		return "", errors.New("a control character (NUL or a carriage return without a line feed)")
	case literal:
	case r == '\\':
		if len(p.s) < 2 || !strings.ContainsRune(`$"'\#`, rune(p.s[1])) {
			return "", errors.New(`a \ escapes only $ " ' \ and #: write \\ for a \, or put the value in single quotes`)
		}
		return p.take(2)[1:], nil
	case r == '$':
		return p.variable()
	}
	return p.take(n), nil
}

func (p *envParser) variable() (string, error) {
	m := envVar.FindStringSubmatch(p.s)
	def, hasDef := "", false
	if strings.HasPrefix(p.s, "${") {
		if m = envVarBraces.FindStringSubmatch(p.s); m == nil {
			return "", errors.New(`${ starts neither ${NAME} nor ${NAME:-plain default}: write \$ for a $, or put the value in single quotes`)
		}
		def, hasDef = strings.CutPrefix(m[2], ":-")
	}
	if m == nil {
		return p.take(1), nil
	}
	v, ok := p.lookup(m[1])
	if !ok && !hasDef {
		return "", errors.New(`a $ names a variable that isn't set: write \$ for a $, or put the value in single quotes`)
	}
	p.take(len(m[0]))
	if !ok {
		return def, nil
	}
	return v, nil
}
