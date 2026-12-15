package main

import (
	"context"
	"fmt"
	"os/exec"
)

// opPath seam (platform.go), macOS: where 1Password's CLI and ssh agent and opgate's logs are.

// defaultRealOp is the 1Password CLI `read`/`run` use in modes auto and touchid (Homebrew cask 1password-cli);
// $OPGATE_REAL_OP overrides it (realOp).
const defaultRealOp = "/opt/homebrew/bin/op"

// bootstrapOp is always 1Password's own CLI, checked by checkBootstrapOp: a wrapper there (or $OPGATE_REAL_OP)
// would see the token.
const bootstrapOp = "/opt/homebrew/bin/op"

func checkBootstrapOp(ctx context.Context, op string) error {
	if err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "-R=anchor apple generic and certificate leaf[subject.OU] = \"2BUA8C4S2C\"", op).Run(); err != nil {
		return fmt.Errorf("%s is not 1Password's signed op: %w", op, err)
	}
	return nil
}

// defaultUpstreamAgent is the 1Password ssh agent's socket.
func defaultUpstreamAgent() string {
	return home("Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")
}

// defaultAuditLog is where the audit log, the standing rules' output and the service's log go.
func defaultAuditLog() string { return home("Library/Logs/opgate/audit.jsonl") }
