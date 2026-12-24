package main

// The local vault: secrets without 1Password, as local://<vault>/<item>/<field> references. They go through the
// same requests, approval page, "same again" grants, audit log and proxy mode as op:// references; only where the
// value comes from differs. Values are entered only on the page /vault after the passkey unlock (vaultpage.go),
// never through the CLI or a file.
//
// At rest the values are one file (Config.VaultFile), sealed with AES-256-GCM under a random vault key that lives
// in the secret box (the build's keychain item on the Mac), next to the file's version number. Agents run as the
// same user and can write the file, so its permissions protect nothing: without the key they can neither read it
// nor change a value in it (opgate refuses a file that doesn't authenticate). What they can still do is delete or
// damage it, or put an older copy back. An older copy has a lower version than the secret box and is refused; a
// missing file while the secret box has a version above 0 is refused as damaged too. Both refuse every local://
// request until the owner restores the file: a denial of service, not a leak. op:// requests are not affected.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	localScheme     = "local://"
	vaultKeyName    = "vault-key"     // secret box: the 32-byte AES key
	vaultVerName    = "vault-version" // secret box: the version of the last file written, decimal
	vaultFileFormat = 1
	maxVaultValue   = 64 << 10 // ssh keys and small files fit
	maxVaultName    = 100
	maxVaultEntries = 500
)

// isLocalRef: a local vault reference (the scheme only; parseLocalRef checks the rest).
func isLocalRef(ref string) bool { return strings.HasPrefix(ref, localScheme) }

// secretRef: a reference opgate can be asked for (1Password or the local vault).
func secretRef(ref string) bool { return strings.HasPrefix(ref, "op://") || isLocalRef(ref) }

// parseLocalRef splits local://<vault>/<item>/<field>: exactly three names, each non-empty, at most 100
// characters, no control characters and not "." or "..". Names match exactly (case included).
func parseLocalRef(ref string) (vault, item, field string, err error) {
	body, ok := strings.CutPrefix(ref, localScheme)
	parts := strings.Split(body, "/")
	if !ok || len(parts) != 3 {
		return "", "", "", fmt.Errorf("local references look like local://<vault>/<item>/<field>, not %q", short(ref, 200))
	}
	for _, p := range parts {
		switch {
		case strings.TrimSpace(p) == "" || p == "." || p == "..":
			return "", "", "", fmt.Errorf("empty or dot name in %q", short(ref, 200))
		case utf8.RuneCountInString(p) > maxVaultName:
			return "", "", "", fmt.Errorf("a name in %q is longer than %d characters", short(ref, 200), maxVaultName)
		case !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) || strings.ContainsAny(p, "?#"):
			return "", "", "", fmt.Errorf("odd characters in %q", short(ref, 200))
		}
	}
	return parts[0], parts[1], parts[2], nil
}

// errVaultDamaged: the vault file can't be trusted; local:// is off until the owner restores it.
var errVaultDamaged = errors.New("the local vault is damaged")

// errVersionUnsaved: the change took effect (the file is written), but its folder couldn't be synced or the secret box
// couldn't save the new version. Until both work, at the next read or change, the rollback check still compares with the version before.
var errVersionUnsaved = errors.New("the vault is saved, but not its new version")

type vaultEntry struct {
	Value   string    `json:"value"`
	Changed time.Time `json:"changed"`
}

// vaultFile is the file on disk. Version is also in the cipher's additional data, so changing it breaks the seal.
type vaultFile struct {
	Format  int    `json:"format"`
	Version uint64 `json:"version"`
	Nonce   []byte `json:"nonce"`
	Sealed  []byte `json:"sealed"`
}

// localStore is the SecretStore for local:// references.
type localStore struct {
	mu     sync.Mutex
	path   string
	box    blobStore
	now    func() time.Time
	create func(path string) (trimFile, error) // the new file
}

func newLocalStore(path string, box blobStore) *localStore {
	return &localStore{path: path, box: box, now: time.Now, create: createTrimFile}
}

func vaultAAD(version uint64) []byte {
	return []byte("opgate local vault " + strconv.Itoa(vaultFileFormat) + "/" + strconv.FormatUint(version, 10))
}

func vaultCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: the vault key in the secret box has %d bytes, not 32", errVaultDamaged, len(key))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// boxVersion is the version the secret box remembers (0: none yet).
func (s *localStore) boxVersion() (uint64, error) {
	raw, err := s.box.Load(vaultVerName)
	if err != nil || raw == nil {
		return 0, err
	}
	v, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: the version in the secret box is unreadable", errVaultDamaged)
	}
	return v, nil
}

// load reads and opens the vault (s.mu held): its entries, key (nil before the first save) and version. A file a
// crash left one write ahead of the secret box (written, version not yet saved) is accepted, as only the key's
// holder can seal it, and the secret box catches up.
func (s *localStore) load() (map[string]vaultEntry, []byte, uint64, error) {
	want, err := s.boxVersion()
	if err != nil {
		return nil, nil, 0, err
	}
	key, err := s.box.Load(vaultKeyName)
	if err != nil {
		return nil, nil, 0, err
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		if want > 0 {
			return nil, nil, 0, fmt.Errorf("%w: %s is missing (version %d expected); restore it from a backup", errVaultDamaged, s.path, want)
		}
		return map[string]vaultEntry{}, key, 0, nil
	}
	if err != nil {
		return nil, nil, 0, err
	}
	if key == nil {
		return nil, nil, 0, fmt.Errorf("%w: %s is there, but the secret box has no vault key for it", errVaultDamaged, s.path)
	}
	var f vaultFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Format != vaultFileFormat {
		return nil, nil, 0, fmt.Errorf("%w: %s is not a vault file", errVaultDamaged, s.path)
	}
	if f.Version < want {
		return nil, nil, 0, fmt.Errorf("%w: %s is an older copy (version %d, expected %d); restore the newest one", errVaultDamaged, s.path, f.Version, want)
	}
	aead, err := vaultCipher(key)
	if err != nil {
		return nil, nil, 0, err
	}
	if len(f.Nonce) != aead.NonceSize() {
		return nil, nil, 0, fmt.Errorf("%w: %s doesn't authenticate", errVaultDamaged, s.path)
	}
	plain, err := aead.Open(nil, f.Nonce, f.Sealed, vaultAAD(f.Version))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %s doesn't authenticate (changed, or sealed with another key)", errVaultDamaged, s.path)
	}
	m := map[string]vaultEntry{}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %s is unreadable inside", errVaultDamaged, s.path)
	}
	if f.Version > want {
		if err := s.noteVersion(f.Version); err != nil {
			log.Printf("local vault: noting version %d: %v", f.Version, err) // still usable; the next write tries again
		}
	}
	return m, key, f.Version, nil
}

// save seals m as version+1 (s.mu held): the file first, then the version in the secret box. The first save
// creates the vault key. Any error but errVersionUnsaved means that the file wasn't replaced.
func (s *localStore) save(m map[string]vaultEntry, key []byte, version uint64) error {
	if key == nil {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		if err := s.box.Save(vaultKeyName, key); err != nil {
			return fmt.Errorf("storing the vault key: %w", err)
		}
	}
	aead, err := vaultCipher(key)
	if err != nil {
		return err
	}
	plain, _ := json.Marshal(m) // strings and times always encode
	next := version + 1
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	raw, _ := json.Marshal(vaultFile{Format: vaultFileFormat, Version: next, Nonce: nonce, Sealed: aead.Seal(nil, nonce, plain, vaultAAD(next))})
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := s.replace(raw); err != nil {
		return err
	}
	if err := s.noteVersion(next); err != nil {
		return fmt.Errorf("%w: %w", errVersionUnsaved, err)
	}
	return nil
}

// replace puts raw in place of the vault file, which stays as it is until the new one is complete on disk.
func (s *localStore) replace(raw []byte) error {
	tmp := s.path + ".new"
	f, err := s.create(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // gone already once it is the vault
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// noteVersion saves the version of the file in place in the secret box. The folder is synced first: a power cut must
// not bring back the older file once its version is refused.
func (s *localStore) noteVersion(version uint64) error {
	if err := syncDir(filepath.Dir(s.path)); err != nil {
		return err
	}
	return s.box.Save(vaultVerName, []byte(strconv.FormatUint(version, 10)))
}

func localKey(vault, item, field string) string {
	return localScheme + vault + "/" + item + "/" + field
}

// Resolve returns a stored value.
func (s *localStore) Resolve(_ context.Context, ref string) (string, error) {
	v, i, f, err := parseLocalRef(ref)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _, _, err := s.load()
	if err != nil {
		return "", err
	}
	e, ok := m[localKey(v, i, f)]
	if !ok {
		return "", unknownRef(fmt.Sprintf("the local vault has no %s", ref))
	}
	return e.Value, nil
}

// Check says whether the value is stored, without returning it. A missing one is an unknownRef: refused before the
// owner is asked, as approving it would deliver nothing.
func (s *localStore) Check(_ context.Context, ref string) error {
	v, i, f, err := parseLocalRef(ref)
	if err != nil {
		return unknownRef(err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _, _, err := s.load()
	if err != nil {
		return err
	}
	if _, ok := m[localKey(v, i, f)]; !ok {
		return unknownRef(fmt.Sprintf("the local vault has no %s; only the owner stores values, on opgate's page "+
			"(Local vault)", ref))
	}
	return nil
}

// vaultItem is one stored value as the page lists it: names and date, never the value.
type vaultItem struct {
	Ref, Vault, Item, Field string
	Changed                 time.Time
}

// List is the stored references, sorted.
func (s *localStore) List() ([]vaultItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _, _, err := s.load()
	if err != nil {
		return nil, err
	}
	out := make([]vaultItem, 0, len(m))
	for ref, e := range m {
		v, i, f, err := parseLocalRef(ref)
		if err != nil {
			continue
		}
		out = append(out, vaultItem{Ref: ref, Vault: v, Item: i, Field: f, Changed: e.Changed})
	}
	slices.SortFunc(out, func(a, b vaultItem) int { return strings.Compare(a.Ref, b.Ref) })
	return out, nil
}

// Put stores or replaces a value; replaced tells which. A damaged vault is never overwritten. With
// errVersionUnsaved the value is stored all the same.
func (s *localStore) Put(ref, value string) (replaced bool, err error) {
	v, i, f, err := parseLocalRef(ref)
	if err != nil {
		return false, err
	}
	switch {
	case value == "":
		return false, errors.New("the value is empty")
	case len(value) > maxVaultValue:
		return false, fmt.Errorf("the value is longer than %d KB", maxVaultValue>>10)
	case !utf8.ValidString(value):
		return false, errors.New("the value is not text (UTF-8)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, key, ver, err := s.load()
	if err != nil {
		return false, err
	}
	k := localKey(v, i, f)
	_, replaced = m[k]
	if !replaced && len(m) >= maxVaultEntries {
		return false, fmt.Errorf("the local vault holds %d values already", maxVaultEntries)
	}
	m[k] = vaultEntry{Value: value, Changed: s.now()}
	return replaced, s.save(m, key, ver)
}

// Delete removes a value. With errVersionUnsaved it is gone all the same.
func (s *localStore) Delete(ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, key, ver, err := s.load()
	if err != nil {
		return err
	}
	if _, ok := m[ref]; !ok {
		return fmt.Errorf("the local vault has no %s", ref)
	}
	delete(m, ref)
	return s.save(m, key, ver)
}

// schemeStores sends each reference to the store of its scheme (op:// 1Password, local:// the local vault).
type schemeStores map[string]SecretStore

func (s schemeStores) pick(ref string) (SecretStore, error) {
	for scheme, st := range s {
		if strings.HasPrefix(ref, scheme) {
			return st, nil
		}
	}
	return nil, unknownRef(fmt.Sprintf("no store for %q", short(ref, 200)))
}

func (s schemeStores) Resolve(ctx context.Context, ref string) (string, error) {
	st, err := s.pick(ref)
	if err != nil {
		return "", err
	}
	return st.Resolve(ctx, ref)
}

func (s schemeStores) Check(ctx context.Context, ref string) error {
	st, err := s.pick(ref)
	if err != nil {
		return err
	}
	return st.Check(ctx, ref)
}

// storeName is where a reference's value comes from, for messages.
func storeName(ref string) string {
	if isLocalRef(ref) {
		return "the local vault"
	}
	return "1Password"
}
