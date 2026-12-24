// opgate: phone-approved access to a 1Password vault for agents on this Mac.
//
// Agents ask for secrets (or an ssh key for a while) with a reason; the owner gets a push, reviews the request on
// the approval page (publicURL) and approves with a passkey. Secrets come from a 1Password service account whose token
// only this binary can read from the keychain; with write access, it also saves new items. See README.md and
// SECURITY.md.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const version = "0.28.0"

const usage = `opgate: phone-approved 1Password access for agents

  opgate read  --reason TEXT REF...             print the values (one per line) after approval
  opgate run   --reason TEXT --env VAR=REF... -- CMD [ARGS]   run CMD with the values in its environment
  opgate run   --proxy --host HOST... [--header NAME...] --reason TEXT --env VAR=REF... -- CMD [ARGS]
                                                CMD gets placeholders; opgate adds the values to requests to HOST
  opgate ssh-add --reason TEXT [--ttl 15m] [--host NAME] REF
                                                load an ssh key into opgate's agent for a while (only for NAME)
  opgate store --reason TEXT REF                save the value on stdin as a new 1Password item after approval (never
                                                changes an existing item; one newline at the end is dropped)
  opgate mode [auto|phone|touchid]              show or set how secrets are fetched (also for "op read/run")
  opgate guide                                  how agents should use opgate (print this into your context)
  opgate status                                 pending requests, loaded keys and standing rules
  opgate creds [show ID|unused|validate]        the credential map: status, expiry, last use (no values)
  opgate reload                                 read the control item again (after editing it): autoload keys, rules, scripts
  opgate enroll [--name NAME]                   register a passkey (prints the entry for 1Password)
  opgate bootstrap REF                          store the service account token (owner, at the Mac)
  opgate handover                               get the keychain store from the running opgate after the owner's
                                                approval on the phone (install.sh, before installing a new build)
  opgate handover --final                       get it once more without asking, right before the restart (install.sh);
                                                the running opgate then stops
  opgate keychain-check [--fresh]               can this build read its keychain item (install.sh, before installing;
                                                --fresh: again from a new process, without waiting for a prompt)
  opgate serve                                  run the service (the launch agent)

The reason defaults to $OPGATE_REASON; without one, read, run, ssh-add and store are refused. Say what you are
about to do and why; it is what the owner sees.

read, run, ssh-add and store wait for the owner's decision up to --wait (default $OPGATE_WAIT, else max_wait: 2h
unless config.json sets it; a longer --wait is cut to max_wait).

Options of read, ssh-add and store may also follow the REF; those of run come before CMD.
`

// clientWait is how long this command's requests ask to wait for a decision (--wait or $OPGATE_WAIT; 0: max_wait).
var clientWait time.Duration

// envWait reads $OPGATE_WAIT ("30m", "2h"); unset or not a duration: 0, the service's max_wait.
func envWait() time.Duration {
	d, _ := time.ParseDuration(os.Getenv("OPGATE_WAIT"))
	return d
}

type envFlags []string

func (e *envFlags) String() string     { return strings.Join(*e, ",") }
func (e *envFlags) Set(v string) error { *e = append(*e, v); return nil }

// optionsAnywhere are the commands whose options may also follow the references. Not run: what follows its command
// belongs to that command.
var optionsAnywhere = map[string]bool{"read": true, "ssh-add": true, "store": true}

// parseArgs parses the options of the command fs is named after and leaves the rest in fs.Args(). Go's flag package
// stops at the first word that isn't an option; for optionsAnywhere parsing goes on after it, up to a "--".
func parseArgs(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if !optionsAnywhere[fs.Name()] {
		return err
	}
	var refs []string
	for err == nil && fs.NArg() > 0 {
		if n := len(args) - fs.NArg(); n > 0 && args[n-1] == "--" {
			refs = append(refs, fs.Args()...)
			break
		}
		refs, args = append(refs, fs.Arg(0)), fs.Args()[1:]
		err = fs.Parse(args)
	}
	if err != nil {
		return err
	}
	return fs.Parse(append([]string{"--"}, refs...))
}

func main() {
	if filepath.Base(os.Args[0]) == "op" { // ~/.local/opgate/bin/op -> opgate: the transparent op wrapper
		cfg := loadConfig()
		clientWait = envWait()
		os.Exit(opShim(cfg, os.Args[1:]))
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "creds" { // own flags and subcommands (creds.go)
		os.Exit(credsMain(args))
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	reason := fs.String("reason", os.Getenv("OPGATE_REASON"), "what for and why")
	ttl := fs.Duration("ttl", 0, "ssh-add: how long the key should stay loaded (default 15m; the owner can change it)")
	wait := fs.Duration("wait", envWait(), "read, run, ssh-add, store: how long to wait for the owner's decision (default $OPGATE_WAIT, else max_wait, 2h)")
	name := fs.String("name", "phone", "enroll: passkey name")
	fresh := fs.Bool("fresh", false, "keychain-check: from a new process, without waiting for a prompt")
	final := fs.Bool("final", false, "handover: the last copy, right before the restart (no approval)")
	proxied := fs.Bool("proxy", false, "run: keep the values in opgate and add them to requests to --host (proxy.go)")
	var envs, hosts, headers envFlags
	fs.Var(&envs, "env", "run: VAR=op://... or VAR=local://... (repeatable)")
	fs.Var(&hosts, "host", "ssh-add: the only host the key may sign for (ssh config name; its keys from known_hosts); "+
		"run --proxy: a host the values may go to (repeatable; *.example.com for subdomains; port 443 unless written, host:8443)")
	fs.Var(&headers, "header", "run --proxy: a request header the value goes in (repeatable; default Authorization)")
	_ = parseArgs(fs, args) // ExitOnError: a bad flag exits inside Parse
	clientWait = *wait
	cwd, _ := os.Getwd()

	var err error
	if cmd == "read" || cmd == "run" || cmd == "ssh-add" || cmd == "store" {
		if err = needReason(*reason, `--reason "<action and target>" or OPGATE_REASON`); err != nil {
			fmt.Fprintln(os.Stderr, "opgate:", err)
			os.Exit(1)
		}
	}
	switch cmd {
	case "serve":
		err = serve()
	case "read":
		var vals map[string]string
		cfg := loadConfig()
		if fs.NArg() == 0 {
			err = errors.New("usage: opgate read --reason TEXT op://<vault>/<item>/<field> | local://<vault>/<item>/<field> [more references]")
			break
		}
		vals, err = resolve(cfg, fs.Args(), *reason, "", cwd)
		for _, ref := range fs.Args() { // check all first: print nothing rather than half
			if err == nil && fs.NArg() > 1 && strings.Contains(vals[ref], "\n") {
				err = fmt.Errorf("%s has several lines: read it on its own", ref)
			}
		}
		if err == nil {
			for _, ref := range fs.Args() {
				fmt.Println(vals[ref])
			}
		}
	case "run":
		if !*proxied && (len(hosts) > 0 || len(headers) > 0) {
			err = errors.New("--host and --header need --proxy")
			break
		}
		if *proxied {
			var code int
			if code, err = runProxied(envs, &ProxySpec{Hosts: hosts, Headers: headers}, fs.Args(), *reason, cwd); err == nil {
				os.Exit(code)
			}
			break
		}
		err = run(envs, fs.Args(), *reason, cwd)
	case "ssh-add":
		if fs.NArg() != 1 || len(hosts) > 1 {
			err = errors.New("usage: opgate ssh-add [--ttl 1h] [--host NAME] --reason TEXT op://<vault>/<item>/<field> | local://<vault>/<item>/<field>")
			break
		}
		if _, err = request(RequestIn{Kind: KindSSH, Refs: fs.Args(), TTL: *ttl, Host: strings.Join(hosts, ""), Reason: *reason, Cwd: cwd}, ""); err == nil {
			fmt.Fprintf(os.Stderr, "opgate: %s loaded (opgate status shows until when)\n", friendlyItem(fs.Arg(0)))
		}
	case "store":
		if fs.NArg() != 1 {
			err = errors.New("usage: <command that prints the value> | opgate store --reason TEXT op://<vault>/<item>/<field>")
			break
		}
		var value string
		if value, err = readStoreValue(os.Stdin); err != nil {
			break
		}
		if _, err = request(RequestIn{Kind: KindStore, Refs: fs.Args(), Value: value, Reason: *reason, Cwd: cwd}, ""); err == nil {
			fmt.Fprintf(os.Stderr, "opgate: saved as a new item: %s\n", fs.Arg(0))
		}
	case "enroll":
		var res *Result
		if res, err = request(RequestIn{Kind: KindEnroll, Name: *name, Reason: "register passkey " + *name, Cwd: cwd}, ""); err == nil {
			fmt.Println(string(res.Payload))
			fmt.Fprintln(os.Stderr, "opgate: add this object to the JSON list in the \"passkeys\" field of 1Password item "+controlItem)
		}
	case "guide":
		fmt.Print(guideText())
		printStanding(os.Stdout)
	case "mode":
		if fs.NArg() > 1 {
			err = errors.New("usage: opgate mode [auto|phone|touchid]")
			break
		}
		if fs.NArg() == 1 {
			err = setMode(fs.Arg(0))
		}
		if err == nil {
			fmt.Println(currentMode())
		}
	case "status":
		err = status("status")
	case "reload":
		err = status("reload")
	default:
		var ok bool
		if ok, err = platformCommand(cmd, fs, *fresh, *final, cwd); !ok {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "opgate:", err)
		os.Exit(1)
	}
}

func dial() (net.Conn, error) {
	c, err := dialRequests(loadConfig().Socket)
	if err != nil {
		return nil, fmt.Errorf("opgate service not reachable (%w): %s", err, serviceHint())
	}
	return c, nil
}

// request sends one request and waits for the decision, telling the caller (the agent) what is going on. note, if
// any, is printed once the broker has taken the request.
func request(in RequestIn, note string) (*Result, error) {
	c, err := dial()
	if err != nil {
		return nil, err
	}
	res, c, err := requestAgain(c, in, note)
	c.Close()
	return res, err
}

// requestOn is request on an open connection (run --proxy keeps it open while the command runs).
func requestOn(c net.Conn, in RequestIn, note string) (*Result, error) {
	if in.Wait == 0 {
		in.Wait = clientWait
	}
	b, _ := json.Marshal(in)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		var m clientMsg
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			return nil, err
		}
		switch m.Event {
		case "pending":
			if note != "" {
				fmt.Fprintf(os.Stderr, "opgate: %s\n", note)
			}
			fmt.Fprintf(os.Stderr, "opgate: waiting for the owner's approval on the phone until %s: %s (%s)\n", m.Until, m.Summary, m.URL)
			if m.Warning != "" {
				fmt.Fprintf(os.Stderr, "opgate: warning: %s; still waiting (the owner can open it from the history page)\n", m.Warning)
			}
		case "result":
			if m.Result.Status != "approved" {
				err := fmt.Errorf("%s: %s", m.Result.Status, m.Result.Error)
				if m.Result.Again > 0 {
					return nil, askAgain{m.Result.Again, err.Error()}
				}
				return nil, err
			}
			return m.Result, nil
		}
	}
	return nil, errors.New("opgate service closed the connection")
}

func run(envs []string, argv []string, reason, cwd string) error {
	if len(argv) == 0 || len(envs) == 0 {
		return errors.New("usage: opgate run --reason TEXT --env VAR=op://... -- CMD [ARGS]")
	}
	environ := os.Environ()
	for _, e := range envs {
		if k, v, ok := strings.Cut(e, "="); !ok || k == "" || !secretRef(v) {
			return fmt.Errorf("bad --env %q (want NAME=op://... or NAME=local://...)", e)
		}
		environ = append(environ, e)
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	cfg := loadConfig()
	env, err := runEnv(environ, nil, func(refs []string) (map[string]string, error) {
		return resolve(cfg, refs, reason, short(strings.Join(argv, " "), 200), cwd)
	})
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, env)
}

func status(kind string) error {
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write([]byte(`{"kind":"` + kind + `"}` + "\n")); err != nil {
		return err
	}
	var m clientMsg
	if err := json.NewDecoder(c).Decode(&m); err != nil {
		return err
	}
	out, _ := json.MarshalIndent(m.Status, "", "  ")
	fmt.Println(string(out))
	return nil
}
