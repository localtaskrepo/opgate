package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// bootstrap reads the service account token with the owner's own 1Password (Touch ID) and stores it.
func bootstrap(ctx context.Context, ref string) error {
	if !strings.HasPrefix(ref, "op://") {
		return errors.New("usage: opgate bootstrap op://<vault>/<item>/<field>")
	}
	op := bootstrapOp
	if err := checkBootstrapOp(ctx, op); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, op, "read", "--no-newline", ref)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("op read: %w", err)
	}
	tok := strings.TrimSpace(string(out))
	if !strings.HasPrefix(tok, "ops_") {
		return errors.New("that is not a service account token (expected ops_...)")
	}
	if err := storeToken(tok); err != nil {
		return err
	}
	// check it works before saying so
	s := &opStore{}
	if _, err := s.client(context.Background()); err != nil {
		return fmt.Errorf("stored, but the token doesn't work: %w", err)
	}
	return nil
}
