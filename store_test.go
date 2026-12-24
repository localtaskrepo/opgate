package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	onepassword "github.com/1password/onepassword-sdk-go"
)

// The messages are the ones in the SDK's core (onepassword-sdk-go 0.5.0, internal/wasm/core.wasm).
func TestAuthError(t *testing.T) {
	refused := errors.New("bad service account token, please rotate it: details")
	notFound := errors.New("error resolving secret reference: no item matched the secret reference query")
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"token refused", refused, true},
		{"token invalid", errors.New("invalid service account token, please make sure you provide a valid service account token as parameter: details"), true},
		{"session expired", errors.New("session expired"), true},
		{"session expired after retries", errors.New("session seems expired even after retrying"), true},
		{"not authenticated", errors.New("you are not authenticated"), true},
		{"bad credentials", errors.New("bad credentials, please retry: details"), true},
		{"authentication", errors.New("authentication error: details"), true},
		{"throttle token", errors.New("service account token's throttle token is invalid. please create a new service account token: details"), true},
		{"HTTP 401", errors.New("401 Unauthorized"), true},
		{"device deleted", errors.New("cannot reauthorize this device because it was deleted in the meantime. re-try authentication"), true},
		{"auth expired, typed", &onepassword.AuthExpiredError{}, true},
		{"auth expired, typed and wrapped", fmt.Errorf("reading: %w", &onepassword.AuthExpiredError{}), true},
		{"direct read refused, lookup failed otherwise", fmt.Errorf("%w (lookup: %w)", refused, notFound), true},
		{"direct read failed otherwise, lookup refused", fmt.Errorf("%w (lookup: %w)", notFound, refused), true},

		{"not found", notFound, false},
		{"not found, named like a refusal", noMatch(`no item "session expired" in Agents`), false},
		{"missing field, named like a refusal", noField{noMatch(`no field "session expired" in opgate`)}, false},
		{"unknown reference, named like a refusal", unknownRef(`no item "expired token" in Agents`), false},
		{"wrapped reference named like a refusal", fmt.Errorf(`reading "session expired": %w`, notFound), false},
		{"permission", errors.New("you don't have the right permissions to access this resource"), false},
		{"action permission", errors.New("you do not have the right permissions to perform this action: details"), false},
		{"rate limit", errors.New("rate limit exceeded"), false},
		{"rate limit, typed", &onepassword.RateLimitExceededError{}, false},
		{"rate limit while signing in", errors.New("authentication error: rate limit exceeded"), false},
		{"timeout", errors.New("request timeout"), false},
		{"cancelled", context.Canceled, false},
	} {
		if got := authError(c.err); got != c.want {
			t.Errorf("%s: authError(%q) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}

// fakeSDK answers the SDK calls opStore makes; the call named failAt returns err. Other calls panic (nil interfaces).
type fakeSDK struct {
	failAt string
	err    error
}

func (f fakeSDK) fail(call string) error {
	if call == f.failAt {
		return f.err
	}
	return nil
}

func (f fakeSDK) client() *onepassword.Client {
	return &onepassword.Client{SecretsAPI: fakeSecrets{fakeSDK: f}, VaultsAPI: fakeVaults{fakeSDK: f}, ItemsAPI: fakeItems{fakeSDK: f}}
}

type fakeSecrets struct {
	onepassword.SecretsAPI
	fakeSDK
}

func (f fakeSecrets) Resolve(context.Context, string) (string, error) {
	return "field value", f.fail("resolve")
}

type fakeVaults struct {
	onepassword.VaultsAPI
	fakeSDK
}

func (f fakeVaults) List(context.Context, ...onepassword.VaultListParams) ([]onepassword.VaultOverview, error) {
	return []onepassword.VaultOverview{{ID: "v1", Title: "Agents"}}, f.fail("vaults")
}

type fakeItems struct {
	onepassword.ItemsAPI
	fakeSDK
}

func (f fakeItems) List(context.Context, string, ...onepassword.ItemListFilter) ([]onepassword.ItemOverview, error) {
	return []onepassword.ItemOverview{{ID: "i1", Title: "Deploy key"}}, f.fail("items")
}

func (f fakeItems) Get(context.Context, string, string) (onepassword.Item, error) {
	return onepassword.Item{ID: "i1", Document: &onepassword.FileAttributes{ID: "d1"}}, f.fail("get")
}

func (f fakeItems) Files() onepassword.ItemsFilesAPI { return fakeFiles{fakeSDK: f.fakeSDK} }

type fakeFiles struct {
	onepassword.ItemsFilesAPI
	fakeSDK
}

func (f fakeFiles) Read(context.Context, string, string, onepassword.FileAttributes) ([]byte, error) {
	return []byte("document content"), f.fail("file")
}

// A refused client is dropped, so the next read signs in again with the token then in the keychain; other errors
// keep it.
func TestStoreDropsRefusedClient(t *testing.T) {
	const field, document = "op://Agents/Deploy key/credential", "op://Agents/Deploy key?document"
	resolve := func(s *opStore, ref string) error { _, err := s.Resolve(context.Background(), ref); return err }
	check := func(s *opStore, ref string) error { return s.Check(context.Background(), ref) }
	for _, c := range []struct {
		name, ref, failAt string
		call              func(*opStore, string) error
	}{
		{"field", field, "resolve", resolve},
		{"document, vaults", document, "vaults", resolve},
		{"document, items", document, "items", resolve},
		{"document, item", document, "get", resolve},
		{"document, file", document, "file", resolve},
		{"check, vaults", field, "vaults", check},
		{"check, items", field, "items", check},
	} {
		for _, e := range []struct {
			err  error
			drop bool
		}{
			{errors.New("session expired"), true},
			{errors.New("bad service account token, please rotate it: details"), true},
			{errors.New("resource not found"), false},
			{errors.New("you don't have the right permissions to access this resource"), false},
			{&onepassword.RateLimitExceededError{}, false},
		} {
			s := &opStore{c: fakeSDK{failAt: c.failAt, err: e.err}.client()}
			if err := c.call(s, c.ref); !errors.Is(err, e.err) {
				t.Errorf("%s: got error %v, want %v", c.name, err, e.err)
			}
			if dropped := s.c == nil; dropped != e.drop {
				t.Errorf("%s, %q: client dropped = %v, want %v", c.name, e.err, dropped, e.drop)
			}
		}
	}
}

func TestStoreReads(t *testing.T) {
	c := fakeSDK{}.client()
	s := &opStore{c: c}
	for ref, want := range map[string]string{
		"op://Agents/Deploy key/credential": "field value",
		"op://Agents/Deploy key?document":   "document content",
	} {
		if got, err := s.Resolve(context.Background(), ref); err != nil || got != want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", ref, got, err, want)
		}
	}
	if err := s.Check(context.Background(), "op://Agents/Deploy key/credential"); err != nil {
		t.Errorf("Check: %v", err)
	}
	if s.c != c {
		t.Error("a successful read replaced the client")
	}
}

// A read that fails late on the old client keeps the one another read has made since.
func TestStoreDropKeepsNewerClient(t *testing.T) {
	old, newer := fakeSDK{}.client(), fakeSDK{}.client()
	s := &opStore{c: newer}
	s.dropRefused(old, errors.New("session expired"))
	if s.c != newer {
		t.Error("the newer client was dropped")
	}
}
