package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	onepassword "github.com/1password/onepassword-sdk-go"
)

// The service account token lives in the login keychain, in the item created by opgate itself (keychainstore_darwin.go), so macOS lets only
// this binary read it without asking: anything else (an agent's `security find-generic-password`) gets a password
// dialog, which nobody answers while the owner is away. A rebuilt binary is a different app to the keychain's
// partition list: its first read asks at the Mac ("Always Allow"; keychainwait_darwin.go keeps opgate serving meanwhile).
// The keychain service is appID (config.go).
const keychainAccount = "service-account-token"

func loadToken() (string, error) {
	b, err := newSecretBox().Load(keychainAccount)
	if err != nil {
		return "", fmt.Errorf("keychain: %w", err)
	}
	if len(b) == 0 {
		return "", errors.New("no service account token in the keychain: run `opgate bootstrap <op ref>` at the Mac")
	}
	return string(b), nil
}

func storeToken(token string) error { return newSecretBox().Save(keychainAccount, []byte(token)) }

// opStore resolves references with the service account (1Password SDK, token never leaves this process).
type opStore struct {
	mu sync.Mutex
	c  *onepassword.Client
}

func (s *opStore) client(ctx context.Context) (*onepassword.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c != nil {
		return s.c, nil
	}
	tok, err := loadToken()
	if err != nil {
		return nil, err
	}
	c, err := onepassword.NewClient(ctx, onepassword.WithServiceAccountToken(tok), onepassword.WithIntegrationInfo("opgate", version))
	if err != nil {
		return nil, err // not cached: the next call reads the keychain again
	}
	s.c = c
	return c, nil
}

// Resolve reads a reference; "op://<vault>/<item>?document" reads a Document item's file.
func (s *opStore) Resolve(ctx context.Context, ref string) (string, error) {
	c, err := s.client(ctx)
	if err != nil {
		return "", err
	}
	var v string
	if base, ok := strings.CutSuffix(ref, "?document"); ok {
		v, err = readDocument(ctx, c, base)
	} else {
		v, err = readWithFallback(ctx, sdkDirectory{c}, ref, func(r string) (string, error) { return c.Secrets().Resolve(ctx, r) })
	}
	s.dropRefused(c, err)
	return v, err
}

// Check finds the reference's vault and item (checkItem). An error, also when 1Password can't be asked, refuses the
// request before the owner is asked: reading it after approval would fail the same way.
func (s *opStore) Check(ctx context.Context, ref string) error {
	c, err := s.client(ctx)
	if err != nil {
		return err
	}
	err = checkItem(ctx, sdkDirectory{c}, ref)
	s.dropRefused(c, err)
	return err
}

// dropRefused forgets c when err says 1Password refused it: the next read signs in again with the token then in the
// keychain (a rotated one from `opgate bootstrap`), without a restart. A client made since c is kept.
func (s *opStore) dropRefused(c *onepassword.Client, err error) {
	if err == nil || !authError(err) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c == c {
		s.c = nil
	}
}

// authErrorTexts are the SDK core's messages for a refused token or session. The SDK (0.5.0) has an error type only for
// an expired session (AuthExpiredError), and its core doesn't seem to send it yet; the core renews sessions itself, so
// any call on an existing client can return one.
var authErrorTexts = []string{
	"bad service account token",
	"invalid service account token",
	"service account token's throttle token is invalid",
	"session expired",
	"session seems expired",
	"you are not authenticated",
	"bad credentials",
	"authentication error",
	"cannot reauthorize this device",
	"unauthorized", // HTTP 401
}

// authError: 1Password refused the service account token or its session (rotated, revoked or expired). Of a wrapped
// error only the innermost ones count: the text around them can hold vault and item names.
func authError(err error) bool {
	switch e := err.(type) { //nolint:errorlint // walks the wrapped errors itself, one at a time
	case noMatch, unknownRef, *onepassword.RateLimitExceededError:
		return false
	case *onepassword.AuthExpiredError:
		return true
	case interface{ Unwrap() []error }:
		return slices.ContainsFunc(e.Unwrap(), authError)
	case interface{ Unwrap() error }:
		return authError(e.Unwrap())
	}
	text := strings.ToLower(err.Error())
	return !strings.Contains(text, "rate limit exceeded") &&
		slices.ContainsFunc(authErrorTexts, func(t string) bool { return strings.Contains(text, t) })
}

// readDocument finds vault and item by name (refs.go rules; the SDK reads files by ID) and returns the content.
func readDocument(ctx context.Context, c *onepassword.Client, ref string) (string, error) {
	vaultName, itemName, ok := strings.Cut(strings.TrimPrefix(ref, "op://"), "/")
	if !ok || itemName == "" || strings.Contains(itemName, "/") {
		return "", fmt.Errorf("document references look like op://<vault>/<item>?document, not %q", ref)
	}
	dir := sdkDirectory{c}
	vaults, err := dir.Vaults(ctx)
	if err != nil {
		return "", err
	}
	v, err := pick("vault", vaultName, "", vaults)
	if err != nil {
		return "", err
	}
	items, err := dir.Items(ctx, v.ID)
	if err != nil {
		return "", err
	}
	it, err := pick("item", itemName, " in "+v.Title, items)
	if err != nil {
		return "", err
	}
	vaultID, itemID := v.ID, it.ID
	item, err := c.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return "", err
	}
	if item.Document == nil {
		return "", fmt.Errorf("%q is not a Document item", itemName)
	}
	b, err := c.Items().Files().Read(ctx, vaultID, itemID, *item.Document)
	return string(b), err
}
