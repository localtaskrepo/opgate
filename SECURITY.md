# Security

## What opgate protects against

opgate stands between agents and a 1Password vault: an agent gets a secret or an ssh key only after the owner has
seen what it wants, why and who asks, and approved with a passkey. It guards against agents' **mistakes and
overreach**: reading secrets they weren't given, using a key for longer or for something else than approved, or
asking without saying why.

It does **not** guard against a hostile process running as the same macOS user. Such a process could re-sign the real
binary with the local signing key (codesign uses it without asking) and wait for the owner to approve its handover,
or simply wait for a secret it was given. Run agents as the owner only as far as you trust them
with that.

## Trust anchors

Agents run as the same user and can edit any file opgate reads, so what decides access lives where they can't write:

- **The control item** in 1Password (`OPGATE_CONTROL_ITEM`), editable only by the owner: `passkeys` (which passkeys
  may approve), `autoload` (which ssh keys load without approval), `standing` (which scripts opgate runs on a
  schedule with which references) and `same-again` (which scripts may get "same again" without a session). opgate
  never writes to it (next point).
- **What the service account may do**: with read access only, 1Password itself keeps opgate from changing anything.
  `opgate store` needs write access, and 1Password has no right to create only: that token could also change and
  delete items in the vault, the control item included. That opgate only creates items, each after a passkey approval,
  and never one whose name is taken or is the control item's, is opgate's own rule, in its signed binary. Leave the
  service account read-only if you don't use `opgate store`.
- **The service account token** in a login keychain item of each build's own (account `store-<build>`), which only
  the build that created it reads without a prompt; any other build or program gets a dialog at the Mac. How signing
  keeps the access list stable and why it uses a local identity, not a Developer ID: README, "Why it is signed this
  way".
- **A new build gets the token only through a handover** (`opgate handover`, run by `install.sh`): the running
  opgate asks the owner with a push "New opgate build", and hands its store over only after a passkey approval of
  that request, and only to a running process signed like itself whose executable is the build named in the request.
  The approval page shows the process chain, so a rebuild nobody started is a request to deny. Without a running
  opgate that can hand over (the first install), the new build reads the old item through the dialog at the Mac.
- **A Revoke between the handover and the restart holds in the new build.** The approved store comes with a random
  key, kept only in the new build's keychain item and in the running opgate's memory. Right before the restart the new
  build shows the key and gets the store as it is then; a request without the key is refused. After that copy
  the running opgate saves nothing and ends within about 30 seconds: a Revoke in that time takes the access away, but
  the page says that it holds only until opgate restarts. Until the last copy, the new build's item is marked
  unfinished and opgate refuses to run with it, so a copy left by an install that failed before then can't bring back
  what was revoked since. All of this is in keychain items and memory, in no file agents can write.
- **A copy left by an install that failed after the last copy** doesn't undo a later Revoke either: the old build
  starts again and saves the Revoke in its own item, and at its first start the new build compares the items' change
  times and refuses to run if another build's item is newer than its copy. Without a key (a copy made at the Mac, or
  from an opgate without the last copy) the install makes the same comparison and stops. The times catch every
  ordinary change that is a second or more later, but aren't proof against a program that alters them.
- **Build values** (public URL, passkey RP ID, allowed proxy addresses, control item) are compiled into the signed
  binary. Changing them is a rebuild, and a rebuild needs that approval.
- **Notification settings and the Web Push key** are in the same keychain item, so agents can't read or silence
  notices.
- **The local vault's key and version** are in that keychain item too. The values (`local://` references) are a
  file sealed with AES-256-GCM under that key, its version in the additional data: agents can't read the file or
  change a value in it, and opgate refuses a file that doesn't authenticate, that is older than the version the
  keychain item remembers, or that is missing once something was stored. Values are entered only on the page after
  the passkey unlock; no command or file takes one in, and the page never shows one again.

## How an approval is authenticated

- Approve is a WebAuthn assertion with **user verification required**, checked against the passkeys in the control
  item for the RP ID compiled in, and bound to that one request. A wrong request, an unknown passkey or missing user
  verification fails (`go test` covers each).
- **Enrolling** a passkey needs the key in the link `opgate enroll` prints; a process that sees the enrollment ID
  can't register its own passkey. The new passkey only counts once the owner adds it to the control item.
- **Pushes carry only links** (end-to-end encrypted Web Push, RFC 8291). Anyone who could send one still can't
  approve. On a desktop, the passkey prompt starts by itself only with the one-time token from opgate's own push.
- **The page** answers only its own host name and localhost, from localhost or the configured proxy addresses,
  refuses POSTs from any origin but its own pages and sends a strict Content-Security-Policy. A POST without an
  `Origin` header passes only when `Sec-Fetch-Site` is `same-origin`; when both are sent, `Origin` decides, so a
  foreign one is refused whatever `Sec-Fetch-Site` says.
- **Unlocking** the history, the past uses of what ended and the credential details (also needed to dismiss a past
  failure), changing notification settings and storing, replacing or deleting local vault values use the same
  passkeys (10 minutes, an HttpOnly, Secure, SameSite=Strict cookie held in memory) and are audited.
- **Deny and Revoke need no passkey**: they only take access away.

## What needs no approval

- **Autoloaded ssh keys** (the control item's `autoload`) sign for any process of the user, agents included, without
  asking. Every use is in the audit log (for 90 days) and in a daily notice. List only keys whose use you accept
  unattended (for example git signing). Revoke unloads the key and keeps it off, also across restarts, until the
  owner loads it again with the passkey or takes its reference out of `autoload` (only after the field was read: a
  failed read keeps the revoke); a changed reference counts as a new one. The revoke is kept in the secret box, so no
  file agents can write brings the key back; until opgate has read the box after a start, it loads no autoloaded key.
  If saving the revoke fails, the pages say it holds only until opgate restarts and offer Revoke again; opgate retries
  the save every 30 seconds. If saving a key's return fails, the key works now but is off after a restart until that
  save works.
- **Proxied requests** (`run --proxy`): once approved, every HTTPS request the command sends to an approved host
  and port (443 unless the host names one) gets the value in the approved headers, without asking again; other hosts
  and ports get a tunnel and see only the placeholder. When the command exits, the owner revokes it or the duration
  picked on the page ends (at most 1 h), whichever comes first, opgate closes the proxy and its open connections.
  Each request is in the audit log.
- **Standing rules** (the control item's `standing`): at the rule's time (daily or hourly), opgate itself runs the rule's script, if it
  still has the content hash the owner wrote down, with the rule's references on stdin. The interpreter its `#!` line
  names must be in `/bin` or `/usr/bin` and reads the checked bytes from a pipe, so no file agents can write is run. No
  request is ever approved by a rule: agents get the script's output, not the values, and can't start a run. Every
  run is in the audit log and a notice. Revoke sets the rule's flag and stops its run in progress under the same
  lock a run takes before it reads the values, and returns only after that run ended: no run gets the values after
  Revoke returns. The revoke lasts, also across restarts, until the owner changes the rule in the control item
  after it (once the run stopped, Revoke reads the rule, so it also pauses a change that hasn't run yet; only a read
  of the field after that ends the revoke, not rules cached from before);
  deleting the rule ends it for good, and its revoke with it (only after the field was read: a failed read keeps it).
  It is kept in the secret box, like which scheduled time each rule last ran for, so no file in the standing folder
  can skip or resume a run; opgate reads the box before each run, and while it can't, no rule runs. If saving the
  revoke fails, the page and `opgate status` say it holds only until opgate restarts and offer Revoke again; opgate
  retries the save every tick, and both then say it holds.
  A restart ends a run in progress: no run starts once opgate is stopping, the script's process group is killed, and
  a run whose script got the values is reported as failed and never repeated; one that hadn't got them runs again.
  Runs without an audit line yet are kept in the secret box too, so a crash is reported at the next start. The script
  isn't stopped by a crash: it keeps the values it got until it ends. A child that left the script's process group
  outlives any stop. The next start takes a run whose ID is in the audit log as reported; the ID is random and only
  in the secret box until that line is written, so no process can plant one to hide a run.
  That folder's `.json` and `.out` are files of the user, which any process of the user can replace: the owner's
  record of a run is its notice and page.
- **"Same again"** grants, for the time the owner picked, cover the same references from the same script (path and
  content hash) and subcommand, or the same full command, in the same folder and agent session. Without an agent, the
  session is the terminal's (a tab's login, a tmux pane, an ssh connection): the kernel session with a controlling
  terminal, its leader in the process chain and not started by launchd. A caller without one (an app or helper running
  jobs without a terminal, a failed or cut-short process walk) gets no reuse and no "same again" choice on the page,
  unless the owner listed its script (next point). Each reuse updates a notice.
- **"Same again" without a session**, for the scripts in the control item's `same-again` (scheduled jobs): nothing ties
  that grant to the job that asked. While it lasts (at most 1 h), any process of the user without an agent or terminal
  session, an agent's detached one included, can run the same script with the same subcommand in the same folder, and
  that run gets the values. The hash covers that script only, not the files and programs it runs, nor its
  environment, its interpreter's options or further arguments; agents can write or choose those. List only scripts
  you accept that for, and prefer ones that run nothing from folders agents write.
  Each reuse is in the audit log and updates the notice, Revoke ends the grant, and a script taken off the list gets no
  more reuse (within 10 min, or at once with `opgate reload`).
- **Passkey counters**: opgate keeps each passkey's highest signature counter (`signcounts.json` beside the socket)
  and logs a warning when a hardware key's goes back, a sign of a cloned key. Synced passkeys always report 0. Agents can
  edit that file, so it is a hint, not a check.
- **Touch ID** (modes `auto` and `touchid`) leaves the decision to 1Password's own prompt at the Mac.

## Known limits

- A secret, once delivered, is the agent's: opgate can revoke a grant or unload a key, not take a value back. With
  `opgate run --proxy` the value isn't delivered: the command holds a placeholder, and opgate adds the value only
  to HTTPS requests to the approved hosts on their approved ports (443 unless written), in the approved headers;
  other hosts and ports get a tunnel and see only the placeholder. The command can still use the key against
  those hosts while it runs (anything the API allows; when it exits, when the owner revokes it on the phone, or
  after the duration picked on the page, at most 1 h, opgate closes the proxy and its open connections and forgets
  the value), and a host that echoes request headers back would show it
  the value. The proxy's token is in the command's environment, readable by any process of the user, like the
  rest of that environment.
- Who asked comes from the kernel (executable paths, start times, working folders); command lines are shown but
  can be faked. The script a "same again" grant is tied to comes from the interpreter's command line (the
  interpreter itself from the kernel), so a process that means to can pretend to be that script.
- A standing rule's run is a process of the user: another process of the user sees its command lines (the
  script's own commands included, so it must not put a value in an argument), and the run uses tools agents could
  replace if the script calls them from folders they can write (Homebrew's). Its `PATH` holds only system folders
  and its `HOME` is empty for that reason; approve scripts that call system tools by name, and read what a script
  prints on stdout: that output is the agents'. Its stderr is discarded, so a careless diagnostic doesn't land in a
  file agents read.
- `opgate bootstrap` checks the signature of Homebrew's `op` (with `/usr/bin/codesign`), then runs it by path: a
  process of the user that swaps the file between the two gets the token. Run it when no agent runs.
- The audit log and history are informational: any process of the user can write to them.
- The local vault file is the user's: another process of the user can delete or damage it, or put an older copy
  back. opgate then refuses every `local://` request until the owner restores the newest copy (a denial of service,
  not a leak); `op://` requests are not affected. Losing both the file and the keychain item loses the values.
  Values stored before a damage are only as safe as the place the owner keeps backups of the file.
- The credential registry (`opgate creds`) is a report only; it never feeds approvals.
- A request waits for the owner up to `max_wait` (2 h by default, at most 24 h; `config.json`, which agents can
  write, so they can lengthen it, never approve it). The waiting process holds the request: when it exits, the
  request ends. Approving late releases what the request asked for then: approve only what you still expect.
- A host limit (`ssh-add --host`) holds only on connections ssh binds to a host (`session-bind@openssh.com`): a
  client that doesn't send the binding still gets signatures (logged as unbound), and the host's keys are only as
  right as known_hosts, which agents can edit. While another approval of the same key without a host limit runs, the
  key signs for any host. It stops a key approved for one host from being used for another by mistake, not by a
  process that means to.
- **The approval page has no login for reading.** Anyone who reaches it sees pending requests and what is
  allowed right now (reasons, command lines, folders, item names), the names of scheduled rules, credential titles
  and dates and the 30-day totals, and can deny requests and revoke grants and keys. Approving, the history and the
  credential details need a passkey. The lock covers the page only: the audit log file stays readable to the user's
  processes. Behind a reverse proxy every visitor has the proxy's address. Keep the page
  on localhost, the home network or a VPN, or put authentication in the proxy.
- **Agents are recognised by name** from the process chain: Claude Code, Codex, Kilo and Antigravity
  (`identity.go`). Any other agent counts as the owner's own session when it runs under one of the owner's roots,
  and is offered the 1Password agent's ssh keys (1Password's own prompt still applies). Its requests through
  `opgate read`/`run` and the `op` wrapper are gated as for any caller.
- **The 1Password agent's ssh keys need an owner's root** in the process chain (`OPGATE_OWNER_ROOTS`: by default
  Terminal, iTerm, Warp, Ghostty and sshd). A process an agent detaches (double fork, `nohup`, `setsid`,
  `tmux new-session -d`) is reparented to launchd and gets only opgate's keys; so do the owner's own tmux sessions
  and GUI apps that aren't roots, and a root more than eight processes up the chain. An agent that drives a root app
  (`osascript` telling Terminal to run a command, `open -a Terminal`) or logs in over ssh gets a chain the
  process check can't tell from the owner's; 1Password's prompt is then the only gate. Roots match full paths
  from the start, so a copy elsewhere (`/tmp/Terminal.app/…`) is no root; a root in `/Applications` is only as safe
  as that folder, which an admin user can write to.
- The approval duration the owner picks on the page isn't part of the signed passkey assertion; a proxy on the path
  could lengthen it, up to the caps (1 h for secrets, 4 h for ssh keys).

## Reporting a vulnerability

Please don't open a public issue. Report it privately through a GitHub security advisory on this repository, with
what you found, how to reproduce it and the impact you expect. Responses are best-effort.
