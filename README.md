# opgate

opgate gives agents on a Mac (it recognises Claude Code, Codex, Kilo and Antigravity) access to a 1Password vault and to
ssh keys, but only after the owner approves each request on the phone with a passkey. It runs as a launch agent, holds a
1Password service account token in the login keychain, and wraps `op` so ordinary commands keep working.
What it protects and how approval is authenticated: [SECURITY.md](SECURITY.md).

## How it works

- **Asking.** An agent runs `opgate read --reason "…" op://<vault>/<item>/<field>` (values on stdout),
  `opgate run --reason "…" --env VAR=op://… -- cmd args` (values in cmd's environment) or
  `opgate ssh-add --reason "…" [--ttl 1h] [--host router] op://…/private key` (the key in opgate's ssh agent for
  1 min to 4 h, default 15 min; with `--host`, only for that host, see Host limits below). A request without a reason (`--reason` or `$OPGATE_REASON`), or for a vault or item that doesn't exist, is refused
  before anyone is asked. The call blocks until the owner decides, at most `--wait` (default `$OPGATE_WAIT`, else `max_wait`: 2 hours),
  and ends the request when the caller exits. `opgate guide` prints the
  instructions for agents.
- **Approving.** The owner gets a push with what, why and who asked (the asking process chain, read from the
  kernel), opens the approval page and approves with a passkey, once or as "same again" for 15 minutes to an hour
  (the same references from the same script or command, folder and agent or terminal session). Deny needs no passkey.
- **Limits.** One request names at most 8 references. opgate takes at most 30 new requests in any 60 minutes, for all
  callers together and however they end; the next one is refused before anyone is asked ("more than 30 requests in the
  last hour"). A request that a running "same again" approval covers asks nobody: it doesn't count toward the 30 and
  still works when they are used up. Both limits are compiled in.
- **"Same again" for scheduled jobs.** A job launchd starts has neither session, so each of its runs asks, unless the
  owner lists the script that calls opgate in the control item's `same-again` field. Its approval page then offers the same
  choice, and the grant covers the same references from the same script (path and content), subcommand and folder,
  whichever process runs it (what that gives up: [SECURITY.md](SECURITY.md)). The script is the nearest one above the
  `opgate` or `op` call: when a script replaces itself with the call (`exec op run …`), it is the one that started
  it. A first argument that is a flag makes all the arguments part of the subcommand, so a job started with a commit
  ID there asks again for each commit. Agents and terminals keep their own sessions, also for a listed script.
- **The `op` wrapper.** `~/.local/opgate/bin/op` routes `op read`, `op run`, `op document get` and
  `op item get … --fields … --reveal` through opgate and passes every other command, also these
  with a flag opgate doesn't know, unchanged to `/opt/homebrew/bin/op` (`op item create` and `op item edit` need Touch
  ID at the Mac). Two cases are refused with exit 1 instead. In modes `auto` and `phone` while nobody is at the Mac,
  every command it would pass on, except `--version`, `--help`, `help` and `completion`: `op` would wait for a Touch
  ID nobody gives (`OPGATE_WAIT_FOR_TOUCHID=1` passes it on anyway). And in every mode, an `op run` whose env files or
  environment hold a `local://` reference (Local vault, below) with a flag other than `--env-file`, `--account` and
  `--no-masking`: the real `op` can't read the local vault.
- **Saving a new secret** (`<command that prints it> | opgate store --reason "…" op://<vault>/<item>/<field>`): once
  approved on the phone, the value from stdin becomes a new 1Password item with that one field. Existing items are
  never changed: a name that is taken (also in other case or punctuation) is refused before anyone is asked, and
  again if it was taken while the request waited. So are the control item's name, `local://` references, names with
  characters 1Password's references don't allow, values that are empty, over 64 KB or not text, and a value that also
  stands in the reason or a command line of the caller, which the page and the audit log show. The page, the push and
  the audit log name the reference, never the value. A denied or expired request, or one whose command stopped
  before the decision, stores nothing. It always goes to the phone, each value on its own (no "same again"), and
  needs a service account that can write (Requirements).
- **Env files** (`op run --env-file`) follow 1Password's
  [syntax rules](https://www.1password.dev/cli/secrets-environment-variables/): `NAME=VALUE` lines (also with
  `export`), quoted values over several lines, `#` comments, `\` escapes, and `$VAR`, `${VAR}` and `${VAR:-default}`
  except in single quotes. An env file beats the shell's environment, and the last file wins; `$VAR` is the value set
  so far (earlier in the file, in an earlier file, else the shell's). A `#` after a value starts a comment only after a
  space or tab. opgate refuses, with the file and line but never the text, before anyone is asked or the command
  starts: a `$VAR` that isn't set, a `\` before anything but `$ " ' \ #` (in single quotes it is an ordinary
  character), text after a closing quote, a template (`{{ op://… }}`) or a reference inside a longer value (the
  reference must be the whole value), and text that isn't UTF-8. An env file must be a regular file, not a pipe such
  as `<(…)`. In mode `touchid` the real `op` reads the files itself, unless they may hold a `local://` reference.
- **Modes** (`opgate mode`): `auto` (default) tries 1Password's own Touch ID prompt when someone is at the Mac (the phone
  if it isn't answered in `op_timeout`) and the phone straight away when nobody is; `phone`; `touchid` (1Password only).
- **Keys that never reach the agent** (`opgate run --proxy --host api.example.com [--header x-api-key] --env
  VAR=op://… -- cmd`): the value stays in opgate. cmd gets a placeholder in `VAR`, `HTTPS_PROXY` pointing at a
  listener of its own (127.0.0.1, a random port and token) and a trust bundle (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`,
  `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`; the system roots plus the run's CA). For the approved
  hosts the listener terminates TLS with that CA, replaces the placeholder in the approved headers (default
  `Authorization`; only headers, never the URL or body) and sends the request on to the host the command connected to;
  every such request is in the audit log (`proxied`). Basic auth works too (the placeholder as password or user name),
  with `curl -u "user:$VAR"` or git over https (`git -c credential.helper= fetch "https://user:$VAR@…"`; without the
  empty helper git may save the placeholder in the keychain). Each host is on port 443 unless written (`--host
  api.example.com:8443`); a wildcard (`*.example.com`) covers only hosts of that registrable domain, and one over a
  public suffix (`*.co.uk`) is refused. WebSockets (`wss://`) to an approved host work: the handshake's approved
  headers get the value, the messages pass through unchanged (a placeholder in one stays a placeholder), and the
  connection closes with the listener. Other hosts get a plain tunnel and only ever see the placeholder; plain HTTP is
  refused. cmd's `NO_PROXY` and `no_proxy` are always `localhost,127.0.0.1,::1`, replacing the caller's: local
  addresses are reached directly, HTTPS to every other host goes through the listener. The CA is made per run, is
  name-constrained to the approved hosts and its key is only in opgate's memory; the listener closes when cmd exits,
  when the owner revokes it (the overview lists it with its requests; a notice at most once a minute) or after the
  duration picked on the page ("Once": 1 h). The approval page and push show the hosts with their ports, and a "same
  again" grant covers only the same hosts and headers. Always asks on the phone (1Password's prompt would hand the
  value to the client). Doesn't work for tools that ignore those variables (Go-built CLIs on macOS, which use the
  system keychain's trust) or pin certificates; HTTP/1.1 between cmd and opgate.
- **ssh agent** at `~/.ssh/opgate-agent.sock`: opgate's keys first, then the 1Password agent's keys for the
  owner's own sessions (a process chain through a terminal app or sshd, `OPGATE_OWNER_ROOTS`); recognised agents and
  detached processes only get opgate's keys (an agent opgate doesn't recognise, started in a terminal, counts as the
  owner's session, see [SECURITY.md](SECURITY.md)). Keys listed in the control item's `autoload` field load at
  start without approval (for example a key for git signing, `ssh-sign` is the `gpg.ssh.program` for it); one that
  can't be read then is tried again, at most 10 minutes apart, until it loads.
- **Host limits.** `ssh-add --host <name>` resolves the host like ssh (`ssh -G`: alias, `HostKeyAlias`, port) and
  takes its keys from known_hosts; a host that isn't there is refused before anyone is asked. The push and the page
  show the host and its key fingerprints. ssh (OpenSSH 8.9+) tells the agent which host key each connection
  belongs to (`session-bind@openssh.com`, signed by the host); the approved key then signs only a login on a
  connection bound to one of those keys, not on one bound to another host or over a forwarded agent, also not
  on a later hop (`ssh -A hop`, then `ssh <host>` on the hop): refused, logged as `key-refused` in the audit log
  and shown in the history. A connection without a binding (older clients, other ssh libraries) still signs; its
  use is logged as unbound. Autoloaded keys have no host limit.
- **Several approvals of one key.** Each approved `ssh-add` keeps its own end and host, also when the key is loaded
  already: 4 h for `a` and 15 min for `b` sign on both, then on `a` only. `opgate status` and the overview list each
  one; the key is unloaded when the last one ends. A use counts for the approval that fits the connection (its host,
  or none on an unbound one), and of several such for the one that ends last.
- **Ends count while the Mac sleeps.** A key approval, "same again", a proxied command's session, an open request and
  the overview's unlock end at the time shown, also when the Mac slept in between (what is still open closes within
  10 s of waking). Setting the clock back doesn't extend them: each also ends once the Mac was awake for the approved
  time.
- **Standing rules** (the control item's `standing` field): the owner approves once that opgate itself runs one
  script on a schedule with named secrets, for example a job that runs while the owner sleeps. At the rule's time (or
  up to 2 h later, when the Mac was asleep; an hourly rule runs its latest missed hour once) the service checks the file against the rule's SHA-256 and passes the
  checked bytes through a pipe to the interpreter its `#!` line names, which must be in `/bin` or `/usr/bin` (at most
  one argument, e.g. `#!/bin/bash` or `#!/usr/bin/env python3`), so no file agents can write is run. The run gets no
  arguments, only `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LANG` and an empty temporary folder as `HOME`, `TMPDIR` and
  working folder, and the values on stdin, one line each in the rule's order (`IFS= read -r token`). The outcome
  (`scheduled`, `exit`, `error`) goes to `~/Library/Logs/opgate/standing/<name>.json`. Only a run that worked (exit
  0, no error) writes its stdout to `<name>.out` next to it; any other run removes the `.out`. A day without a run
  (revoked, or the Mac asleep past the catch-up) leaves the last `.out`, so readers check that the `.json` names
  today's `scheduled` time (this hour's for an hourly rule, yesterday's after midnight for one late in the evening) with exit 0 and no `error` before they read it (as `opgate guide` says). Any process of the user can
  write that folder, so the files are for agents and tools; when a rule last ran is kept in opgate's secret box, so a
  planted `.json` doesn't skip a run, and the owner's record of a run is its notice and page. Output above 8 MB is an error, and so is a run longer than 15 min. Stderr is
  discarded, so a diagnostic can't carry a value into a file agents read. No request ever matches a rule, so agents
  can't start a run or get its secrets. An edited script has another hash and isn't run; a rule's name can't hold
  `;`. Each run is in the audit log (by `standing`: `granted` when the values reached the script, its detail ending in
  `; failed: …` when the script then failed; `error` with `; not run: …` when they didn't) and in the history as a
  scheduled run (the overview lists a failed or refused run under "Needs attention" with its cause), and updates one
  notice per rule, day and outcome (used the values, failed after getting them, or didn't start; category "Standing
  rules", every run by default). Revoke on that notice or its page stops a run in progress (Revoke returns only
  after it ended) and pauses the rule, also across restarts, until the owner changes it in the control item (kept in
  opgate's secret box; if saving fails, the page and `opgate status` say it holds only until opgate restarts, offer
  Revoke again and opgate keeps trying to save it), and both say so; delete it from the control item to end it for
  good (added again later, it runs). While the secret box can't be read, no rule runs and `opgate status` says so.
  When opgate restarts (every install does) during a run, it ends the script and its process group. A run that had the
  values is reported as failed ("opgate restarted during the run": outcome, audit line, notice, no `.out`) and not
  repeated, as it may have done half its work. One that hadn't got them runs again after the restart, within the 2 h
  (hourly: until the next run's time); if it can't, it is reported as not run. After a crash or power cut the next
  start reports the run as failed; after a crash the script may have run on to its end. No run starts for 5 min after
  a new build got the keychain store, or until the restart.
  `opgate status`, `opgate guide` and `opgate creds` list the rules.
- **Local vault** (`local://<vault>/<item>/<field>`): secrets that aren't in 1Password, asked for exactly like
  `op://` references (`read`, `run --env`, `run --proxy`, `ssh-add`, env files in `op run`) and approved the same
  way; they always go to the phone, as only the service has them (an `op run` whose env files or environment hold
  one goes through opgate in every mode, `touchid` included). The owner enters values on the page's **Local
  vault** (`/vault`) after the passkey unlock, never through the CLI or a file; the page lists names and change
  dates only, never a value, and each store, replace and delete is in the audit log by reference. The values are
  one file, `~/.config/opgate/vault.sealed`, sealed with AES-256-GCM under a random key in the
  build's keychain item, which also holds the file's version: a file that doesn't authenticate, an older copy or a
  missing file is refused as damaged until it is restored, which stops `local://` requests only. Names are exact
  (case included), up to 100 characters, without `/`; values up to 64 KB of text. A request for a value that isn't
  stored is refused before anyone is asked.
- **Activity and revoking.** Every use of a grant or key updates one notice. Revoke on the notice or page ends a
  grant, one approval of a key (the last one unloads it) or a `run --proxy` listener; the overview page lists open
  requests, live grants, proxied commands and loaded keys, and, after the passkey unlock, the history. A revoked
  autoloaded key stays off, also across restarts, until the owner loads it again from the overview with the passkey
  (then it also loads at the next start) or takes its reference out of `autoload` (added again later, it loads). The
  revoke is kept in opgate's secret box: until opgate has read that after a start, it loads no autoloaded key and
  tries again. If saving a revoke fails, the pages say it holds only until opgate restarts and offer Revoke again;
  opgate keeps trying to save it.
- **Credential map** (optional, `opgate creds`): checks a registry of credentials (where stored, who uses them,
  expiry, last use; no values) and shows it on the overview (below).
- **Project names** on the page and in notices: the repository's lotar `ui.name` and icon (`.tasks/config.yml`)
  when it has one, else the folder below `~/Development`, else the folder name.

## Requirements

- macOS on Apple silicon, Xcode Command Line Tools (`codesign`, cgo), Go (version in `go.mod`), Homebrew's
  `1password-cli` at `/opt/homebrew/bin/op` (the path is fixed), and the 1Password desktop app with
  Settings > Developer > **Integrate with 1Password CLI** on (`opgate bootstrap` reads the token through it, with
  Touch ID).
- In 1Password:
  - A vault for the agents' secrets (the default is called `Agents`; any name works with `OPGATE_CONTROL_ITEM`).
  - A [service account](https://developer.1password.com/docs/service-accounts/) with access to that vault
    only: read items, and for `opgate store` also write items (`op service-account create opgate --vault
    "Agents:read_items,write_items"`). Without write access, `store` fails after the approval and everything else
    works. A service account's access can't be changed later: to add writing, create a new one, run `opgate bootstrap`
    with its token, then delete the old one. Save the token (`ops_…`) in an item of a vault the service account
    can't read, for example a field `credential` in your private vault.
  - The control item in the agents' vault (default `op://Agents/opgate`), with two text fields and two optional
    ones. Only the owner can edit it: it decides which passkeys may approve, which ssh keys load without approval,
    which scripts read secrets without asking and which may get "same again" without a session.
    - `passkeys`: a JSON list, one element per `opgate enroll` (install step 6). Start with `[]`.
    - `autoload`: one `op://` reference to an ssh key per line, `#` comments; may be empty. For example
      `op://Agents/git signing key/private key`.
    - `standing` (optional): a JSON list of standing rules, for example `[{"name": "Ops review", "script":
      "/Users/me/ops/review.sh", "sha256": "<shasum -a 256 of the script>", "refs": ["op://Agents/Ops
      token/credential"], "at": "Mon-Fri 07:45"}]`. `at` is the days and the time in the Mac's local time (only a
      time: every day); `:MM` runs at minute MM of every hour (`":15"`, `"Mon-Fri :15"`; `"hourly"` is `":00"`).
      The name gives the output's file name (letters and digits, `-` for the rest). A rule that doesn't check out is
      left out and listed by `opgate status`; read again within 10 minutes of an edit, or at once with
      `opgate reload`. While 1Password can't be read, no rule runs, `opgate status` and the log say why, and opgate
      tries again after a minute.
    - `same-again` (optional): the scripts whose scheduled runs may get "same again", one absolute path per line
      (no `..`, no spaces), `#` comments. For example `/Users/me/ops/deploy.sh`. `opgate status` lists them and the lines left out;
      read again like `standing`. A script taken off the list asks again, also while its grant runs.
- For approvals away from the Mac: an HTTPS name for the approval page and a reverse proxy for it (below). Without
  one, the page is only on `http://localhost:8742`.

## Configure

This Mac's and its owner's values go in `~/.config/opgate/install.env` (mode 600, outside the repo; one
`KEY=value` per line, no quotes, `#` comments). `install.sh` compiles them into the binary (`-ldflags -X`) and prints
them before it builds. A missing key keeps its default; an unknown key stops the install.

| Key | Default | What |
|---|---|---|
| `OPGATE_ID` | `local.opgate` | launch agent label (the credential check: `<id>-creds`), keychain service and signing identifier. Changing it is a new app to macOS: new keychain item (`opgate bootstrap` again), Local Network again |
| `OPGATE_OWNER` | none | the owner's name in `opgate guide` |
| `OPGATE_PUBLIC_URL` | `http://localhost:8742` | the approval page as the phone opens it (links in notifications, passkey origin) |
| `OPGATE_RP_ID` | `localhost` | passkey relying party ID: the page's host name. Enrolled passkeys only work for the ID they were made for |
| `OPGATE_ALLOW_FROM` | none | addresses besides localhost that may reach the page (the reverse proxy), comma-separated |
| `OPGATE_CONTROL_ITEM` | `op://Agents/opgate` | the control item; its vault is the one agents are told to use |
| `OPGATE_OWNER_ROOTS` | Terminal, iTerm, Warp, Ghostty (their apps in `/System/Applications/Utilities` and `/Applications`), `/usr/libexec/sshd-session`, `/usr/sbin/sshd` | full paths, comma-separated: an app folder ending in `/` (`/Applications/iTerm.app/`) or an executable. Only an ssh client whose process chain passes one of them gets the 1Password agent's keys. Replaces the default list |
| `OPGATE_SIGNING_IDENTITY` | `opgate local signing` | the code-signing identity (`make-signing-cert.sh` reads it too) |
| `OPGATE_CREDS_REGISTRY` | none | the credential registry `opgate creds` checks (`~/` allowed). None: `opgate creds` is off (or `--file REGISTRY`) and no daily check is installed |
| `OPGATE_CREDS_PUSH` | none | `opgate creds --push` target of the daily credential check (none: no push) |
| `OPGATE_CREDS_LIFECYCLE` | none | `opgate creds --lifecycle` file of the daily check (`~/` allowed; none: no comparison) |

Why compiled in and not read at run time: agents run as the same user and can edit any file opgate reads. Values in
the signed binary change only with a rebuild, and a rebuild is a new app to the keychain, so it gets the token only
after the owner approves its handover on the phone or allows it at the Mac. `~/.config/opgate/config.json` (read at
run time) only tunes timing: `op_timeout` (mode auto: how long 1Password's prompt gets before the phone is asked, 5 s
to 5 min) `away_idle` (no input for this long counts as away, 30 s to 1 h) and `max_wait` (how long a request waits for the
owner's decision, the default and the most a `--wait` gets, 1 min to 24 h, default 2 h), as Go durations (`"30s"`).
A mode or timing value opgate can't use is skipped with a message on stderr (the service: its log) that names the value
used instead; it never stops opgate or a command.

## Approval page behind HTTPS

Passkeys need HTTPS (or localhost), so a phone reaches the page through a TLS reverse proxy you run (Caddy, nginx)
on a name like `opgate.example.net`, reachable from the phone at home or over a VPN.

**Never make the page reachable from the internet** (no public tunnel or port forward) unless the proxy itself
authenticates visitors. Approving needs a passkey, and so do the history, the past uses of what ended and the
credential details (one check opens them for 10 minutes in that browser). The rest doesn't: anyone who reaches the
page sees pending requests and what is allowed right now, with reasons, command lines, folders and item names, the
names of scheduled rules, the credentials' titles and dates and the 30-day totals, and can deny requests and revoke
grants and keys. All of that arrives from the proxy's address, so opgate can't tell visitors apart.


- The proxy forwards to port 8742 on the Mac and keeps the `Host` header: opgate answers only its own host name and
  localhost (no DNS rebinding) and refuses POSTs from other origins. A POST without an `Origin` header passes only
  when `Sec-Fetch-Site` is `same-origin`, so the proxy passes both headers through unchanged.
- Set `OPGATE_PUBLIC_URL=https://opgate.example.net`, `OPGATE_RP_ID=opgate.example.net` and
  `OPGATE_ALLOW_FROM=<the proxy's address>`: opgate then listens on all interfaces but answers only localhost and
  these addresses. Without `OPGATE_ALLOW_FROM` it listens on `127.0.0.1` only.
- The proxy passes `text/event-stream` through unbuffered (the page's live updates).
- Enroll passkeys after the RP ID is set: a passkey only works for the ID it was made for.

## Install

At the Mac, signed in as the user opgate runs for:

1. **Configure:** write `~/.config/opgate/install.env` (above), or skip it to try opgate on the Mac alone.
2. **Create the signing identity, once:** `./make-signing-cert.sh`. It creates the self-signed code-signing
   certificate "opgate local signing" (or `OPGATE_SIGNING_IDENTITY`) in the login keychain. macOS asks for your login
   password to trust it for code signing: enter it. If the identity already exists, the script says so and stops.
3. **Build and install:** `./install.sh`. It runs the tests, builds `~/.local/bin/opgate` with the values from
   `install.env`, signs it with that identity, installs the `op` wrapper (`~/.local/opgate/bin`, put it first on
   `PATH`) and the launch agents `<OPGATE_ID>` and, with a registry, `<OPGATE_ID>-creds` (from the templates `opgate.plist` and
   `opgate-creds.plist`), and starts opgate. Run it again for every upgrade. Requests that wait for approval when
   opgate restarts end with an outcome in the audit log ("opgate restarted before a decision"), and their commands
   ask the new build again by themselves, for the rest of their wait: you get a new push.

   Before installing, the new build gets a keychain item of its own: `opgate handover` asks the running opgate for its keychain store, the
   owner approves that with the passkey on the phone, and the new build writes it into its own item, which it
   reads without a prompt. With no running opgate that can hand over, it reads the running build's item instead
   (`opgate keychain-check`, prompt below) and keeps a copy. Either way it then reads its own item from a new
   process without a prompt (`keychain-check --fresh`). If any of that fails (handover denied or expired, prompt
   unanswered, the Mac asleep: -25320), the install stops and the running opgate keeps its keys: restarting would
   leave opgate without its token and no agent could sign.

   Right before the restart, the new build gets the store once more, without a second approval
   (`opgate handover --final`), so a Revoke or a setting you changed since the approval also holds in the new build.
   From then until the restart the running opgate saves nothing: a Revoke in those seconds works at once, but the
   page says that it holds only until opgate restarts; revoke again after the restart. If the install fails there, the
   running opgate ends after 30 seconds and launchd starts it again. A new build can't run with a copy from an install
   that didn't finish; run `./install.sh` again and it gets a new one, with a new push if opgate restarted since. If
   you put such a build in place by hand after the old one saved something, it ends at the start with "copy from an
   unfinished install" in the log: run `./install.sh` at the Mac, which copies the old build's store after a prompt. A
   copy made at the Mac, or from an opgate without `--final`, can't be updated: if the store changed since, the
   install stops, and you run `./install.sh` again.

   For unattended upgrades, `./install.sh --phone-only` asks only on the phone and never opens the keychain prompt at
   the Mac: when no running opgate can hand over, it stops. When the new build can't get or read its keychain item,
   the last line on stderr is `not installed: <why>; opgate keeps running the old build` (exit 1), with or without the
   option; failing tests or a failed build stop the install without that line.
4. **Answer the prompts:**
   - codesign asks to sign with the key "opgate local signing" (first signing only): enter your login password and
     click **Always Allow**. That lets codesign, and only codesign, use the key without asking from then on.
   - The handover (every new build, during `install.sh`): a push "New opgate build" on the phone; approve it with the
     passkey. It expires like any request; then the build isn't installed.
   - opgate asks to use the confidential information in its keychain item `<OPGATE_ID>` (only without a handover:
     the first install): enter your login password and click **Allow** or **Always Allow**. Without an answer within 2 minutes the build isn't installed.
   - With `OPGATE_ALLOW_FROM` set, the macOS firewall asks whether opgate may accept incoming network connections
     (first start): **Allow**.
   - Only if the credential check probes services on your LAN: System Settings > Privacy & Security >
     **Local Network**, switch opgate on. This stays on across upgrades.
5. **Store the token, once:** `opgate bootstrap "op://<vault>/<token item>/credential"`. opgate checks the
   signature of `/opt/homebrew/bin/op`, reads the token through it (1Password asks for Touch ID) and stores it in
   its keychain item.
6. **Enroll the phone, once:** `opgate enroll --name <phone>`, open the printed link on the phone, create the
   passkey, and add the printed JSON object as an element of the control item's `passkeys` list
   (`[{…}]`). A passkey synced by a password manager (1Password, iCloud Keychain) needs this one enrollment only: it
   works on every device it syncs to. A passkey that stays on one device needs an enrollment and an element per
   device (`[{…}, {…}]`).
7. **Turn on notifications:** on the phone open the approval page and install it as an app (Android, Chrome:
   ⋮ > Install app; opgate is tested with Chrome. On an iPhone, web push needs the page added from Safari with
   Share > Add to Home Screen, iOS 16.4 or later). Open Notifications, unlock with the passkey and turn
   notifications on (a test push follows). The same in a
   desktop browser for notices on the Mac. A Mac gets requests as banners, not sticky alerts (Vivaldi's alerts
   lose clicks and removals): set the browser to Persistent in System Settings > Notifications so they stay on
   screen. Without a device nobody is notified and asking agents get a warning.
8. **Point ssh and git at opgate (optional):** `IdentityAgent ~/.ssh/opgate-agent.sock` in the ssh config; for
   commit signing with an autoloaded key, `git config --global gpg.ssh.program ~/.local/bin/opgate-ssh-sign`.
   For the `op` wrapper, put `~/.local/opgate/bin` ahead of Homebrew on `PATH`, in zsh:
   `echo 'export PATH="$HOME/.local/opgate/bin:$PATH"' >> ~/.zshrc`.
9. **Check:** `opgate status` shows the service, the keychain state and the loaded keys.

Without the signing identity, `install.sh` signs ad hoc. Then every build is a new app to macOS: you answer the
keychain prompt again (or run `opgate bootstrap` again) and switch Local Network off and on for opgate.

## Lost phone

First lock or erase the phone with Apple's or Google's tools, and remove it from the VPN if it reaches the approval
page through one: reading open requests, Deny and Revoke need no passkey. Then it depends on where the passkey is.

**Synced by a password manager:** the passkey isn't lost. Approve from another device it syncs to, on the page at
`OPGATE_PUBLIC_URL`.

1. Shut the phone out of the password manager's account. In 1Password, on 1Password.com: regenerate the Secret Key,
   then deauthorize the phone ([1Password's steps](https://support.1password.com/lost-device/)).
2. If someone may be able to unlock the password manager on the phone, replace the passkey too, as below. opgate
   can't tell which device used a synced passkey, and step 1 may not delete the copy on the phone. Removing the
   entry blocks that passkey on all your devices.
3. On the approval page, open Notifications, unlock and remove the phone.

**Only on the phone:** replace the passkey.

1. In 1Password, delete the phone's element from the control item's `passkeys` list. opgate refuses that passkey
   within a minute; `opgate reload` doesn't speed this up. A page the phone unlocked before stays unlocked for up to
   10 minutes.
2. On the Mac, run `opgate enroll --name <device>`, open the printed link on the new device, create the passkey and
   add the printed object to the list (install step 6). Until then nothing can be approved, unless the list has
   another passkey.
3. On the approval page, open Notifications, unlock with the new passkey, remove the lost phone and turn
   notifications on for the new one (install step 7).

In both cases, look at the overview: revoke grants and keys you didn't approve.

## Why it is signed this way

opgate's secret is the 1Password token in the login keychain. macOS gives a keychain item only to the apps on the
item's access list, and with no Apple team ID it lists each build by its code hash. The signing decides what
"the same app" means to macOS.

- **A local, self-signed identity, not an Apple Developer ID.** A Developer ID carries a team ID, and the keychain
  then trusts *any* binary signed by that team, so anything signed with that certificate could pass as opgate and
  read the token. That certificate also signs other software and sits in a CI system's secrets. The local
  identity signs opgate only. If agents sign other local builds with your Developer ID, the keychain would trust
  those as opgate too. The cost of the local identity is one approval per build (the handover on the phone, or
  the keychain prompt at the Mac without one); the other grants survive new builds.
- **Its key never leaves the Mac.** `make-signing-cert.sh` creates it in the login keychain and deletes the
  temporary files. The private key trusts `/usr/bin/codesign` only: codesign signs without asking, while
  `security export` and every other use ask for the login password, so nothing can copy the key off the Mac
  silently. (`security import` without `-T` would trust `security` itself and allow a silent export.)
- **The fixed identifier keeps the grants.** Every build is signed as `<OPGATE_ID>` with the same
  certificate, so it has the same designated requirement. The Local Network permission and opgate's place on its
  keychain item's access list survive upgrades.
- **The per-build approval is the guard.** Since codesign signs without asking, any process of the user could
  sign a modified opgate with this key. Such a build still has a new code hash, so it gets the token only through a
  handover the owner approves with the passkey on the phone, or the prompt at the Mac. A rebuild you didn't start
  is a request you deny. The running opgate hands over only to a running process signed like itself whose
  executable is the build named in the request (`handover_darwin.go`); the approval page shows the process chain.
- **One keychain item per build.** An item a build created itself it reads without a prompt, so each build keeps
  its store in its own item, account `store-<build>` (the first 24 hex digits of the executable's SHA-256). The
  serving build deletes the items of older builds (`security delete-generic-password`: the keychain API refuses even
  the creator).
- **Hardened runtime.** Other processes of the user can't attach to opgate or inject code into it. The
  entitlements (`entitlements.plist`) only allow the executable memory the 1Password SDK's WebAssembly runtime
  needs.

opgate guards against agents' mistakes and overreach, not against a hostile process running as the owner
([SECURITY.md](SECURITY.md)).

To check the key's access list: `security dump-keychain -a ~/Library/Keychains/login.keychain-db`, the class
0x00000010 entry for "opgate local signing": the entry with `sign export_clear` lists `applications (1):
/usr/bin/codesign`. `TestSigningKeyImportTrustsOnlyCodesign` (`go test`) runs the script's import against a throwaway
keychain and checks the same list.

## Files

- `~/Library/Logs/opgate/opgate.log`: the service log; `audit.jsonl` next to it: every request, decision and key use
  (no values). Key uses (`key-used`) are removed after 90 days, except each key's newest, when the service starts and
  then daily; every other line stays forever. While `audit.jsonl` can't be written (full disk, wrong permissions),
  requests are answered as before and the overview shows the cause and how many events were lost; the next event that
  can be written puts the gap into the log and the history. A restart before that forgets the gap. `creds.jsonl` in
  the same folder: every change of a credential's status or expiry the credential check found.
- `~/.config/opgate/`: `install.env` (build values), `config.json` (timing), `mode`, `creds-latest.json` (the last
  credential check), `creds-state.json` (what the next check compares with to find changes), `vault.sealed` (the local
  vault; back it up: without it, and the keychain item with its key, the values are gone).
- Uninstall: point `IdentityAgent` and `gpg.ssh.program` back to what they were and take `~/.local/opgate/bin` off
  `PATH`, then:

  ```sh
  launchctl bootout gui/$(id -u)/<OPGATE_ID>; launchctl bootout gui/$(id -u)/<OPGATE_ID>-creds
  rm ~/Library/LaunchAgents/<OPGATE_ID>.plist ~/Library/LaunchAgents/<OPGATE_ID>-creds.plist
  rm -r ~/.local/opgate ~/.local/bin/opgate ~/.local/bin/opgate-ssh-sign
  ```

  The keychain items (Keychain Access, service `<OPGATE_ID>`), the signing identity ("opgate local signing") and
  `~/.config/opgate` and `~/Library/Logs/opgate` stay until you delete them.

## Credential check (optional)

`opgate creds` checks a registry of credentials, a JSON file (`OPGATE_CREDS_REGISTRY`) that holds no secret values:

```json
{"credentials": [
  {"id": "dns-token", "title": "DNS API token", "tier": "A", "store": "op://Agents/DNS token/credential",
   "used_by": ["dns script"], "expires": "2027-06-01"},
  {"id": "site-cert", "title": "Site certificate", "tier": "B", "store": "~/.config/site", "used_by": ["web"],
   "probe": {"type": "tls", "address": "example.net:443", "server_name": "example.net"}}
]}
```

Tier A is a credential in 1Password (read only through opgate, never by a probe), tier B a narrowly scoped token in
a file. Probe types: `http`, `tls`, `rdap`, `grafana_sa`, `metric` (a Prometheus-style query against its
`url`) and `command`; their fields are in `creds.go` (`Probe`). `opgate creds --help` lists the flags.
With a registry, `install.sh` installs a daily check (`<OPGATE_ID>-creds`); the overview shows its last result.
Without one, the overview says the check is off and shows no earlier result.
`opgate creds --file FILE` checks another file without saving the result: the overview, `creds-state.json`
and `creds.jsonl` stay as the last check of the registry left them.
The registry is a report only and never feeds approvals.

## Develop

- Tests: `go test ./...` (macOS; a software passkey checks that a wrong request, an unknown passkey and missing user
  verification all fail).
- Lint: `golangci-lint run ./...` (config `.golangci.yml`); `golangci-lint fmt` fixes formatting.
- CI: `.github/workflows/ci.yml` builds, tests and lints on a macOS runner.
- Platforms: only macOS builds today. What a port to Linux or Windows has to provide is behind small seams in
  `_darwin.go` (and `_unix.go`) files, listed in `platform.go`: the caller's process details, the secret box (the
  keychain item), presence at the computer, the service manager, the request socket, the paths of `op` and the
  logs, the macOS-only commands and the handover check. `GOOS=linux go build -gcflags=-e .` lists what is missing.
- Sample pages to look at: `OPGATE_DUMP=<path prefix> go test -run TestDump .` writes the approval, activity,
  standing, overview (locked and unlocked), settings and vault (locked, open, request, history) pages as
  `<path prefix>-<name>.html`.

## License

MIT ([LICENSE](LICENSE)).
