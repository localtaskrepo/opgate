package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// This Mac's and its owner's values, set at build time: install.sh reads them from ~/.config/opgate/install.env
// and passes them as -ldflags -X (README.md, "Configure"). They live in the signed binary, not in a file opgate reads
// at run time, so an agent that edits install.env changes nothing until a rebuild, and a rebuild has to be allowed
// at the Mac before it can read the token. The defaults work on the Mac alone (approval page on localhost).
var (
	appID       = "local.opgate"          // launch agent label, keychain service and code signing identifier
	ownerName   = ""                      // named in `opgate guide`
	publicURL   = "http://localhost:8742" // the approval page as the phone opens it
	rpID        = "localhost"             // WebAuthn relying party ID: the page's host name
	allowFrom   = ""                      // comma-separated addresses besides localhost that may reach the page (the reverse proxy)
	controlItem = "op://Agents/opgate"    // 1Password item with the approving passkeys and the autoload keys
	credsReg    = ""                      // opgate creds: the credential registry (~/ allowed; none: opgate creds is off)
	// the owner's roots, comma-separated: folders (ending in /) or executables, full paths; only a process chain
	// through one of them gets the 1Password agent's ssh keys (agent.go fromAgent, identity.go ownerRoot)
	ownerRoots = "/System/Applications/Utilities/Terminal.app/,/Applications/iTerm.app/,/Applications/Warp.app/," +
		"/Applications/Ghostty.app/,/usr/libexec/sshd-session,/usr/sbin/sshd"
)

// Config holds opgate's non-secret settings (every field has a default; ~/.config/opgate/config.json can set only op_timeout,
// away_idle and max_wait, see loadConfig).
// What may be released without an approval and which passkeys may approve is NOT configured here (a file agents
// can edit) but in the 1Password item ControlItem, which only the owner can change.
type Config struct {
	Socket        string   `json:"socket"`         // request API (unix socket, 0600)
	AgentSocket   string   `json:"agent_socket"`   // ssh agent (opgate's keys + the 1Password agent behind them)
	UpstreamAgent string   `json:"upstream_agent"` // the 1Password ssh agent
	Listen        string   `json:"listen"`         // approval page (HTTP; TLS is the reverse proxy's)
	AllowFrom     []string `json:"allow_from"`     // remote addresses allowed to reach the page (the reverse proxy, localhost)
	PublicURL     string   `json:"public_url"`     // the approval page as the phone opens it
	RPID          string   `json:"rp_id"`          // WebAuthn relying party ID
	ControlItem   string   `json:"control_item"`
	AuditLog      string   `json:"audit_log"`
	VaultFile     string   `json:"vault_file"` // the local vault (local:// references), sealed; its key is in the secret box
	MaxWait       Duration `json:"max_wait"`   // how long a request may wait for a decision (also the default)
	MaxSSHTTL     Duration `json:"max_ssh_ttl"`
	MaxPerHour    int      `json:"max_per_hour"`
	RealOp        string   `json:"real_op"`    // the 1Password CLI (Homebrew cask 1password-cli), never the wrapper
	OpTimeout     Duration `json:"op_timeout"` // mode auto: how long 1Password gets before the phone is asked
	AwayIdle      Duration `json:"away_idle"`  // mode auto: no input for this long (or a locked screen) = away
}

// Duration is a time.Duration that reads "10m" from JSON.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	d.Duration = v
	return err
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func home(p string) string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, p)
}

// listenAddr: without a reverse proxy only localhost may reach the page, so opgate listens on localhost alone.
func listenAddr(allowFrom string) string {
	if strings.TrimSpace(allowFrom) == "" {
		return "127.0.0.1:8742"
	}
	return ":8742"
}

func defaultConfig() Config {
	return Config{
		Socket:        home(".config/opgate/opgate.sock"),
		AgentSocket:   home(".ssh/opgate-agent.sock"),
		UpstreamAgent: defaultUpstreamAgent(),
		Listen:        listenAddr(allowFrom),
		AllowFrom:     append(strings.FieldsFunc(allowFrom, func(r rune) bool { return r == ',' || r == ' ' }), "127.0.0.1", "::1"),
		PublicURL:     publicURL,
		RPID:          rpID,
		ControlItem:   controlItem,
		AuditLog:      defaultAuditLog(),
		VaultFile:     home(".config/opgate/vault.sealed"),
		MaxWait:       Duration{2 * time.Hour},
		MaxSSHTTL:     Duration{4 * time.Hour},
		MaxPerHour:    30,
		RealOp:        defaultRealOp,
		OpTimeout:     Duration{30 * time.Second},
		AwayIdle:      Duration{2 * time.Minute},
	}
}

func loadConfig() Config {
	// The file can only tune timing: everything that decides who may approve, which op runs or
	// how long keys live is compiled in (agents can write this file; the build values above: install.env).
	c := defaultConfig()
	c.loadTiming()
	if s := os.Getenv("OPGATE_SOCKET"); s != "" { // tests
		c.Socket = s
	}
	return c
}

// loadTiming applies config.json. What it can't use is told and keeps its default: a typo must not take opgate down.
func (c *Config) loadTiming() {
	const file = "~/.config/opgate/config.json"
	b, err := os.ReadFile(home(".config/opgate/config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var f struct {
		OpTimeout *Duration `json:"op_timeout"`
		AwayIdle  *Duration `json:"away_idle"`
		MaxWait   *Duration `json:"max_wait"`
	}
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		warnOnce("%s ignored: %v", file, err)
		return
	}
	for _, s := range []struct {
		name     string
		value    *Duration
		setting  *Duration
		min, max time.Duration
		within   string
	}{
		{"op_timeout", f.OpTimeout, &c.OpTimeout, 5 * time.Second, 5 * time.Minute, "5s to 5m"},
		{"away_idle", f.AwayIdle, &c.AwayIdle, 30 * time.Second, time.Hour, "30s to 1h"},
		{"max_wait", f.MaxWait, &c.MaxWait, time.Minute, 24 * time.Hour, "1m to 24h"},
	} {
		switch {
		case s.value == nil:
		case s.value.Duration < s.min || s.value.Duration > s.max:
			warnOnce("%s: %s %s is not within %s; using %s", file, s.name, s.value, s.within, s.setting)
		default:
			*s.setting = *s.value
		}
	}
}

var warned sync.Map // messages warnOnce has logged

// warnOnce logs a message about a setting once per process: a command reads its settings several times, the service
// reads the mode on every page view.
func warnOnce(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if _, told := warned.LoadOrStore(msg, true); !told {
		log.Print("opgate: " + msg)
	}
}

// serveConfig is loadConfig for the service: $OPGATE_SOCKET only points clients (tests) elsewhere, so an agent that
// sets it for the launch agent can't move the service off the socket clients use and listen there itself.
func serveConfig() Config {
	c := loadConfig()
	c.Socket = defaultConfig().Socket
	return c
}

// vault is the 1Password vault of the control item, the one agents read from.
func vault() string {
	v, _, _ := strings.Cut(strings.TrimPrefix(controlItem, "op://"), "/")
	return v
}
