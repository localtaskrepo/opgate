package main

// opgate store: an agent saves a secret it created as a new 1Password item, after the owner's approval. 1Password has
// no create-only right (a service account that may create items may also change and delete them), so "new items only"
// is this file's rule: opgate calls nothing but Create, and only for a name no item in the vault has.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	onepassword "github.com/1password/onepassword-sdk-go"
)

// maxStoreValue fits ssh keys and service account files.
const maxStoreValue = 64 << 10

// checkStoreValue refuses values a 1Password text field can't hold. Its errors never quote the value.
func checkStoreValue(v string) error {
	switch {
	case v == "":
		return errors.New("the value is empty: pipe it in on stdin")
	case len(v) > maxStoreValue:
		return fmt.Errorf("the value is longer than %d KB", maxStoreValue>>10)
	case !utf8.ValidString(v):
		return errors.New("the value is not text (UTF-8)")
	}
	return nil
}

// readStoreValue reads the value from in (stdin), without the newline most commands end their output with.
func readStoreValue(in *os.File) (string, error) {
	if st, err := in.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		return "", checkStoreValue("") // a terminal: nothing is piped in
	}
	b, err := io.ReadAll(io.LimitReader(in, maxStoreValue+3)) // enough to see that it is too long
	if err != nil {
		return "", fmt.Errorf("reading the value from stdin: %w", err)
	}
	v := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	return v, checkStoreValue(v)
}

// parseStoreRef splits the reference of a new item: op://<vault>/<item>/<field> in the characters 1Password's
// references allow, so it can be read back as written. controlItem's name is refused in every vault.
func parseStoreRef(ref, controlItem string) (refParts, error) {
	if isLocalRef(ref) {
		return refParts{}, errors.New("only the owner stores local vault values, on opgate's page: give an op:// reference")
	}
	p, err := splitRef(ref)
	switch {
	case err != nil:
		return p, err
	case p.Section != "" || strings.Contains(ref, "?"):
		return p, fmt.Errorf("a new item has one field and no section: op://<vault>/<item>/<field>, not %q", ref)
	case refUnsupported(ref):
		return p, fmt.Errorf("names of a new item can have letters, digits, spaces and - _ . only: %q", ref)
	}
	for _, name := range []string{p.Vault, p.Item, p.Field} {
		if refName(name) == "" || strings.TrimSpace(name) != name {
			return p, fmt.Errorf("a name needs a letter or digit and no space at its ends: %q", ref)
		}
	}
	if _, control, _ := strings.Cut(refBody(controlItem), "/"); refName(p.Item) == refName(control) {
		return p, errors.New("that is the name of opgate's control item, which only the owner writes")
	}
	return p, nil
}

// valueShown: the value is in what the page, the push and the audit log show of the request. Command lines from ps
// have \012 for a newline.
func valueShown(value string, in RequestIn, caller []string) bool {
	for _, s := range append([]string{in.Reason, in.Cwd, strings.Join(in.Refs, " ")}, caller...) {
		if strings.Contains(s, value) || strings.Contains(psUnescape(s), value) {
			return true
		}
	}
	return false
}

// itemVault is what creating an item needs of 1Password.
type itemVault interface {
	refDirectory
	Create(ctx context.Context, vaultID, title, field, value string) error
}

// itemCreator creates items. open connects anew each time, so a service account with write access that the owner just
// stored (opgate bootstrap) is used at once, also while reads still work with the earlier one.
type itemCreator struct {
	open func(ctx context.Context) (itemVault, error)
	mu   sync.Mutex // from the name check to the end of the create: two requests can't both take a name
}

func newItemCreator() *itemCreator {
	return &itemCreator{open: func(ctx context.Context) (itemVault, error) {
		c, err := (&opStore{}).client(ctx)
		if err != nil {
			return nil, err
		}
		return sdkDirectory{c}, nil
	}}
}

// free finds the reference's vault and makes sure no item there has the new item's name (pick's rules: also not in
// another case or punctuation, and not as its ID).
func free(ctx context.Context, dir refDirectory, p refParts) (named, error) {
	vaults, err := dir.Vaults(ctx)
	if err != nil {
		return named{}, err
	}
	v, err := pick("vault", p.Vault, "", vaults)
	if err != nil {
		return named{}, unknownRef(err.Error())
	}
	items, err := dir.Items(ctx, v.ID)
	if err != nil {
		return named{}, err
	}
	it, err := pick("item", p.Item, " in "+v.Title, items)
	var none noMatch
	switch {
	case errors.As(err, &none):
		return v, nil
	case err != nil:
		return named{}, unknownRef(fmt.Sprintf("items named like %q exist already in %s", p.Item, v.Title))
	}
	return named{}, unknownRef(fmt.Sprintf("%q exists already in %s; opgate only creates new items", it.Title, v.Title))
}

// Check refuses a reference that can't become a new item.
func (c *itemCreator) Check(ctx context.Context, p refParts) error {
	d, err := c.open(ctx)
	if err != nil {
		return err
	}
	_, err = free(ctx, d, p)
	return err
}

// Create checks the name again (the request may have waited for hours) and creates the item.
func (c *itemCreator) Create(ctx context.Context, p refParts, value string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.open(ctx)
	if err != nil {
		return err
	}
	v, err := free(ctx, d, p)
	if err != nil {
		return err
	}
	if err := d.Create(ctx, v.ID, p.Item, p.Field, value); err != nil {
		return fmt.Errorf("1Password didn't confirm the new item: %w (opgate's service account needs write access to "+
			"the vault; the README says how to set it up)", err)
	}
	return nil
}

// Create makes an API Credential item with one concealed field.
func (d sdkDirectory) Create(ctx context.Context, vaultID, title, field, value string) error {
	id := "opgate_value"
	if refName(field) == "credential" { // the category's own field
		id = "credential"
	}
	_, err := d.c.Items().Create(ctx, onepassword.ItemCreateParams{Category: onepassword.ItemCategoryAPICredentials, VaultID: vaultID, Title: title,
		Fields: []onepassword.ItemField{{ID: id, Title: field, FieldType: onepassword.ItemFieldTypeConcealed, Value: value}}})
	return err
}

// checkStore refuses, before the owner is asked, a store request that would show its value or can't create its item.
func (b *Broker) checkStore(in RequestIn, value string, caller []string) error {
	if valueShown(value, in, caller) {
		return errors.New("refused, nobody was asked: the value is also in the reason, the reference, the folder or a " +
			"command line of the caller, which the approval page and the audit log show: pipe it from the command that makes it")
	}
	if b.creator == nil {
		return errors.New("this opgate can't store values")
	}
	p, err := parseStoreRef(in.Refs[0], b.cfg.ControlItem)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	err = b.creator.Check(ctx, p)
	var u unknownRef
	switch {
	case errors.As(err, &u):
		return fmt.Errorf("refused, nobody was asked, nothing stored: %w", err)
	case err != nil:
		return fmt.Errorf("refused, nobody was asked, nothing stored: checking %s in 1Password failed: %w; tell the user", in.Refs[0], err)
	}
	return nil
}

// createItem saves an approved request's value. The error never quotes it.
func (b *Broker) createItem(ctx context.Context, r *Request) error {
	p, err := parseStoreRef(r.Refs[0], b.cfg.ControlItem)
	if err == nil {
		err = b.creator.Create(ctx, p, r.value)
	}
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), r.value, "…"))
	}
	return nil
}
