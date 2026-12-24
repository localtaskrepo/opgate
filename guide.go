package main

import (
	"fmt"
	"strings"
)

// reasonRules is what a request without a reason prints instead of asking the owner: the guide's request rules.
const reasonRules = `the reason is one concrete sentence the owner reads on the phone: the action and the target, no
  secret, e.g. "Create the DNS record www.example.com -> Cloudflare Pages"
- ask for exactly the fields you need in one call (several references are fine), right before you use them
- on "denied", "expired" or "error": stop and tell the user; don't ask again or try another way to get the secret
- don't guess item names: use the ones the user or the repo's docs give
- never print, log or store the values: use them inside $(...) or through opgate run / op run
More: opgate guide`

// needReason refuses a request without a reason before it reaches the owner; how says where the reason goes.
func needReason(reason, how string) error {
	if strings.TrimSpace(reason) != "" {
		return nil
	}
	return fmt.Errorf("refused, nobody was asked: no reason given (%s). Rules:\n- %s", how, reasonRules)
}

// guide is what `opgate guide` prints: the instructions for agents (any repo, any agent app). guideText fills in the
// build values: {owner} and the vault {vault}.
const guide = `opgate: getting 1Password secrets and ssh keys on this Mac{owner}

Secrets live in the 1Password vault "{vault}". 1Password's own prompts (Touch ID) only work while the owner sits at
the Mac. opgate asks the owner on the phone instead and shows them what you want and why. The owner picks the route
with "opgate mode": auto (Touch ID first, the phone after 30 s; default), phone, or touchid.

Plain "op read", "op run" and "op document get --vault ..." go the same route ("op" is a wrapper around 1Password's
CLI on this Mac); set OPGATE_REASON=... for them. A request without a reason is refused before anyone is asked.
Prefer opgate for several values at once: one approval instead of one per value.

  opgate read --reason "<what you are about to do and why>" "op://{vault}/<item>/<field>" [...]
      prints the values, one per line; use it inside $(...) instead of "op read"
  opgate run --reason "..." --env NAME=op://{vault}/<item>/<field> [--env ...] -- <command> [args]
      runs the command with the values in its environment; use instead of "op run"
  opgate run --proxy --host <api host> [--header <name>] --reason "..." --env NAME=op://{vault}/<item>/<field> -- <command>
      for an API key sent in a header (default Authorization; x-api-key ...): the command gets a placeholder in NAME
      and HTTPS_PROXY, and opgate puts the value into that header of HTTPS requests to those hosts only, so it never
      reaches you. Prefer it for API keys when the command is curl, Python or Node (not Go-built CLIs like gh).
      Basic auth works too: -- sh -c 'curl -u "user:$NAME" https://...', or git over https:
      -- sh -c 'git -c credential.helper= fetch "https://user:$NAME@<host>/..."' (the empty helper keeps git from
      saving the placeholder)
  opgate ssh-add --reason "..." [--ttl 1h] --host <ssh host> "op://{vault}/<key item>/private key"
      loads an ssh key for a while (default 15 min, max 4 h; the owner may change it when approving); then ssh
      with it works. Ask for what the task needs, not the maximum. --host (the name you pass to ssh, which must
      be in known_hosts) limits the key to that host and shows it to the owner; give it whenever you know the host
  opgate read --reason "..." "op://{vault}/<item>?document" > file
      a Document item's file (e.g. an oauth2.txt); write it only to a private temp dir and delete it afterwards
  opgate status      pending requests, loaded keys and standing rules

References that start with local:// (local://<vault>/<item>/<field>) are in opgate's local vault, not in 1Password;
use them exactly as given, with the same commands. They always go to the owner's phone. Only the owner stores
values there, on opgate's page: if one is missing, the request is refused; tell the user.

Rules:
- The reason is what the owner reads on a small screen: one sentence, concrete (the action and the target), e.g.
  "Create the DNS record www.example.com -> Cloudflare Pages". No secrets in the reason.
- The call waits until the owner decides, up to 2 h (it prints until when). The owner may be away for a while. Don't
  shorten that (no "timeout" around it, no short --wait or OPGATE_WAIT) unless the secret is useless later.
  If your tool call is killed sooner (a shell time limit), run the command that uses the secret in the background, as
  your app allows, and go on when it ends; a killed call ends the request. If your job can't end while a request is
  open, keep waiting, don't withdraw it. Where the app itself stops background commands after 2 h (Claude Code does),
  use --wait 115m: then you read "expired" instead of finding a killed command.
- If it fails with "denied", "expired" or "error", tell the user and stop; do not ask again in a loop, with other
  item names, or try another way to get the secret.
- "more than 30 requests in the last hour": opgate takes 30 new requests an hour, from all agents and scripts
  together, and refused yours before anyone was asked. Tell the user and stop; don't retry in a loop. What the owner
  approved as "same again" still works.
- Ask for exactly the fields you need, in one call (several refs are fine), right before you use them. Never print,
  log or store the values (no files, no .env, no exports beyond the one command).
- Not needing opgate: git commits (signed automatically), git push and ssh with the keys the owner
  autoloads work without approval.
- The owner's own 1Password ssh keys are not offered to agents: a host that needs another key (and scripts that
  use it) needs "opgate ssh-add" for that key first. "agent refused operation" or "Permission denied (publickey)"
  from ssh means that key isn't loaded.
- Standing rules (listed at the end): the owner approved a script once, and opgate itself runs it on the rule's
  schedule with its secrets. Each run writes its outcome to the rule's .json, and its report to the .out only when
  it worked. Read the .json first: use the .out only when "scheduled" is today's run time (this hour's for a rule
  that runs every hour, yesterday's after midnight for one late in the evening), "exit" is 0 and there is no "error". Otherwise that run failed, didn't start or hasn't
  happened (an older .out may still be there): say so and don't use the report. You can't start a run or get those secrets; asking for them still goes to the phone.
- If opgate's service isn't running, it falls back to 1Password (Touch ID) by itself and says so on stderr.
- A locked screen is no reason to wait for the owner or to ask them to unlock the Mac: ask opgate, the owner
  approves on the phone. If opgate says it is waiting for keychain access or can't read the keychain, an opgate
  build waits for a prompt at the Mac: tell the user once, don't restart opgate, and go on with what doesn't need
  it. Don't read secrets from the keychain yourself; if opgate doesn't serve one yet, tell the user.
- Item names: never guess them; ask the user, or check the repo's docs ("opgate creds" lists the known
  credentials); "op item list --vault {vault}" needs Touch ID. A reference to an item that isn't there is refused
  before anyone is asked, with the items whose names look alike. Write names as
  they are, odd characters included ("op://{vault}/Backup bucket (S3)/access key id"): opgate looks up names
  1Password's references can't take (case and punctuation don't matter; an ambiguous name is refused).
- Scripts that need several secrets read them all in one call: "op run --env-file=<file with VAR=op://...>" or
  "opgate read" with several references (one approval; up to 8). "op item get <item> --vault {vault} --fields
  label=<a>,label=<b> --reveal" also goes through opgate; other op commands need Touch ID at the Mac and fail at once
  when nobody is there.
- A secret you create (an API token, a password, a key): save it with
  <command that prints it> | opgate store --reason "..." "op://{vault}/<new item name>/<field>"
  The owner approves on the phone; the value becomes a new item. An existing item is never changed: a name that is
  taken is refused, so choose the name before you create the secret. "op item create" and "op item edit" need Touch
  ID at the Mac. Never write the value into a file, the reason or a command line (opgate refuses a value it
  sees there).
  Keep the value (in a shell variable of the same command) until opgate says "saved". If it says "error", run the same
  store once more with the same value; on "denied", "expired" or a second error tell the user, and offer to revoke
  the unsaved secret. Don't create or roll it again for a retry.
`

func guideText() string {
	owner := ""
	if ownerName != "" {
		owner = " (owner: " + ownerName + ")"
	}
	return strings.NewReplacer("{owner}", owner, "{vault}", vault()).Replace(guide)
}
