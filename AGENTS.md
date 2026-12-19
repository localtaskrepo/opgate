# opgate: agent instructions

opgate is the approval gate for agents' 1Password and ssh access on macOS: the owner approves each request on the
phone with a passkey. How it works, install and configuration: [README.md](README.md); threat model:
[SECURITY.md](SECURITY.md).

## Commands
- Setup once per clone: Go (version in `go.mod`) and the Xcode Command Line Tools (cgo, `codesign`); macOS only.
- Check (what CI runs, `.github/workflows/ci.yml`): `go build ./... && go test -count=1 ./... && golangci-lint run`.
  One test: `go test -count=1 -run TestName ./...`.
- Install or upgrade on the Mac: `./install.sh` (runs the tests, builds, signs, restarts the launch agent). Every new
  build needs the owner's passkey approval of its handover on the phone, so run it only when the owner asks.

## Differences from the global standards
- Commits: commit only when asked. Public repo: the owner reviews every change before it is pushed.
- Hooks: none tracked (a public repo can't depend on paths on the owner's Mac); the owner's shared gate pre-commit and
  pre-push sit untracked in .git/hooks and run gate.json's commands: golangci-lint and jscpd (duplication, threshold
  in .jscpd.json: today's percentage, only lowered) on commit, `go test -race ./...` on push. CI on GitHub is the full
  check.

## Rules
- Build values (owner, URLs, control item, signing identity) are compiled into the signed binary from
  `~/.config/opgate/install.env`, never read at run time: agents run as the same user and can edit any file opgate
  reads (README, "Configure"). Don't add run-time config that changes who may approve or what is released.
- Never print or log secret values, tokens or passkey material; the audit log and pages show names and reasons only.
- Keep the repo self-contained: no references to the owner's machine, names or other repos in code, tests or docs.
