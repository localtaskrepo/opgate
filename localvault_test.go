package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const vaultSecret = "s3cr3t-VALUE-marker\nsecond line"

func testVault(t *testing.T) (*localStore, *memBlobs) {
	box := &memBlobs{}
	return newLocalStore(filepath.Join(t.TempDir(), "vault.sealed"), box), box
}

func mustPut(t *testing.T, s *localStore, ref, v string) {
	t.Helper()
	if _, err := s.Put(ref, v); err != nil {
		t.Fatal(err)
	}
}

func TestLocalVaultRoundTrip(t *testing.T) {
	s, box := testVault(t)
	ref := "local://home/Backup bucket/token"
	if err := s.Check(context.Background(), ref); !isUnknownRef(err) {
		t.Fatalf("empty vault: %v", err)
	}
	if replaced, err := s.Put(ref, vaultSecret); err != nil || replaced {
		t.Fatalf("put: %v %v", replaced, err)
	}
	if got, err := s.Resolve(context.Background(), ref); err != nil || got != vaultSecret {
		t.Fatalf("resolve: %q %v", got, err)
	}
	if err := s.Check(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if replaced, _ := s.Put(ref, "new"); !replaced {
		t.Fatal("second put should replace")
	}
	raw, _ := os.ReadFile(s.path)
	if strings.Contains(string(raw), "new") || strings.Contains(string(raw), "Backup bucket") {
		t.Fatal("the file holds plain text")
	}
	if fi, _ := os.Stat(s.path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if len(box.m[vaultKeyName]) != 32 || string(box.m[vaultVerName]) != "2" {
		t.Fatalf("secret box: key %d bytes, version %q", len(box.m[vaultKeyName]), box.m[vaultVerName])
	}
	items, err := s.List()
	if err != nil || len(items) != 1 || items[0].Item != "Backup bucket" || items[0].Field != "token" {
		t.Fatalf("list: %+v %v", items, err)
	}
	if err := s.Delete(ref); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resolve(context.Background(), ref); !isUnknownRef(err) {
		t.Fatalf("deleted value: %v", err)
	}
}

func isUnknownRef(err error) bool {
	var u unknownRef
	return errors.As(err, &u)
}

func TestLocalVaultRefusesDamage(t *testing.T) {
	ref := "local://home/a/b"
	cases := map[string]func(t *testing.T, s *localStore, box *memBlobs){
		"tampered": func(t *testing.T, s *localStore, _ *memBlobs) {
			raw, _ := os.ReadFile(s.path)
			var f vaultFile
			json.Unmarshal(raw, &f)
			f.Sealed[0] ^= 1
			raw, _ = json.Marshal(f)
			os.WriteFile(s.path, raw, 0o600)
		},
		"version raised in the file": func(t *testing.T, s *localStore, _ *memBlobs) {
			raw, _ := os.ReadFile(s.path)
			var f vaultFile
			json.Unmarshal(raw, &f)
			f.Version += 5
			raw, _ = json.Marshal(f)
			os.WriteFile(s.path, raw, 0o600)
		},
		"older copy": func(t *testing.T, s *localStore, _ *memBlobs) {
			old, _ := os.ReadFile(s.path)
			mustPut(t, s, ref, "v2")
			os.WriteFile(s.path, old, 0o600)
		},
		"missing file": func(t *testing.T, s *localStore, _ *memBlobs) { os.Remove(s.path) },
		"key missing":  func(t *testing.T, _ *localStore, box *memBlobs) { delete(box.m, vaultKeyName) },
		"other key": func(t *testing.T, _ *localStore, box *memBlobs) {
			box.m[vaultKeyName] = make([]byte, 32)
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			s, box := testVault(t)
			mustPut(t, s, ref, vaultSecret)
			damage(t, s, box)
			key := append([]byte{}, box.m[vaultKeyName]...)
			for what, err := range map[string]error{
				"resolve": func() error { _, err := s.Resolve(context.Background(), ref); return err }(),
				"check":   s.Check(context.Background(), ref),
				"put":     func() error { _, err := s.Put("local://home/c/d", "x"); return err }(),
			} {
				if !errors.Is(err, errVaultDamaged) {
					t.Errorf("%s: %v, want damaged", what, err)
				}
				if err != nil && strings.Contains(err.Error(), "s3cr3t") {
					t.Errorf("%s error shows the value", what)
				}
			}
			if string(box.m[vaultKeyName]) != string(key) {
				t.Error("a damaged vault got a new key")
			}
		})
	}
}

// A crash between writing the file and noting its version leaves the file one ahead: accepted, the box catches up.
func TestLocalVaultVersionCatchesUp(t *testing.T) {
	s, box := testVault(t)
	mustPut(t, s, "local://home/a/b", "one")
	box.m[vaultVerName] = []byte("0")
	if got, err := s.Resolve(context.Background(), "local://home/a/b"); err != nil || got != "one" {
		t.Fatalf("resolve: %q %v", got, err)
	}
	if string(box.m[vaultVerName]) != "1" {
		t.Fatalf("version not caught up: %q", box.m[vaultVerName])
	}
}

func TestLocalRefGrammar(t *testing.T) {
	good := []string{"local://home/Backup bucket (S3)/access key id", "local://v/i/f"}
	bad := []string{"local://v/i", "local://v/i/f/g", "local:///i/f", "local://v/../f", "local://v/./f",
		"local://v/i/f?x", "local://v/i\n/f", "op://v/i/f", "local://v/" + strings.Repeat("x", 101) + "/f", "local://v/ /f"}
	for _, r := range good {
		if _, _, _, err := parseLocalRef(r); err != nil {
			t.Errorf("%q: %v", r, err)
		}
	}
	for _, r := range bad {
		if _, _, _, err := parseLocalRef(r); err == nil {
			t.Errorf("%q accepted", r)
		}
	}
	s, _ := testVault(t)
	for _, v := range []string{"", strings.Repeat("x", maxVaultValue+1), "\xff"} {
		if _, err := s.Put("local://v/i/f", v); err == nil {
			t.Errorf("value of %d bytes accepted", len(v))
		}
	}
}

func TestValidateAcceptsOnlyKnownSchemes(t *testing.T) {
	e := newEnv(t)
	for ref, ok := range map[string]bool{"op://Agents/x/y": true, "local://home/x/y": true, "file:///etc/passwd": false, "local:/x": false} {
		in := RequestIn{Kind: KindSecrets, Refs: []string{ref}, Reason: "check the reference schemes"}
		if err := e.b.validate(&in); (err == nil) != ok {
			t.Errorf("%s: %v", ref, err)
		}
	}
}

// vaultEnv: the test broker with a local vault next to the fake 1Password.
func vaultEnv(t *testing.T) (*env, *localStore) {
	e := overviewEnv(t)
	s, _ := testVault(t)
	e.b.store = schemeStores{"op://": e.store, localScheme: s}
	e.b.vault = s
	return e, s
}

func TestLocalRefThroughApprovalAndGrant(t *testing.T) {
	e, s := vaultEnv(t)
	a := newAuthenticator("approve.example")
	e.enroll(a)
	ref := "local://home/Backup bucket/token"
	in := RequestIn{Kind: KindSecrets, Refs: []string{ref, "op://Agents/Cloudflare/credential"}, Reason: "copy the backup to the bucket"}
	if _, err := e.b.Submit(in, nil); err == nil || !strings.Contains(err.Error(), "nobody was asked") {
		t.Fatalf("a missing local value must be refused before asking: %v", err)
	}
	mustPut(t, s, ref, vaultSecret)
	r := e.ask(in)
	if code, body := e.approve(a, r, "30m", 0x05); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	res := e.b.Wait(context.Background(), r)
	if res.Status != "approved" || res.Secrets[ref] != vaultSecret || res.Secrets["op://Agents/Cloudflare/credential"] != "cf-secret" {
		t.Fatalf("result %+v", res.Status)
	}
	again := e.ask(in)
	if res := e.b.Wait(context.Background(), again); res.Status != "approved" || res.Secrets[ref] != vaultSecret {
		t.Fatalf("grant not applied: %s", res.Status)
	}
}

func TestResolveSendsLocalRefsToTheService(t *testing.T) {
	cfg := defaultConfig()
	cfg.Socket = filepath.Join(t.TempDir(), "none.sock")
	_, err := resolve(cfg, []string{"local://home/a/b"}, "test the routing", "", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "need the opgate service") {
		t.Fatalf("want the service error, got %v", err)
	}
}

// postCookies posts a JSON body as text.
func postCookies(e *env, path, body string, cookies []*http.Cookie) (int, string) {
	return e.postWith(path, json.RawMessage(body), cookies)
}

func TestVaultPage(t *testing.T) {
	e, s := vaultEnv(t)
	a := newAuthenticator("approve.example")
	e.enroll(a)
	ref := "local://home/Backup bucket/token"
	put, _ := json.Marshal(map[string]string{"ref": ref, "value": vaultSecret})
	if code, body := postCookies(e, "/vault/put", string(put), nil); code != http.StatusForbidden {
		t.Fatalf("locked put: %d %s", code, body)
	}
	if code, page := e.getPage("/vault"); code != 200 || !strings.Contains(page, "Unlock with passkey") {
		t.Fatalf("locked page: %d", code)
	}
	code, body, cookies := e.unlock(a, 0x05)
	if code != 200 {
		t.Fatalf("unlock: %d %s", code, body)
	}
	if code, body := postCookies(e, "/vault/put", string(put), cookies); code != 200 || !strings.Contains(body, "stored") {
		t.Fatalf("put: %d %s", code, body)
	}
	if got, _ := s.Resolve(context.Background(), ref); got != vaultSecret {
		t.Fatal("not stored")
	}
	code, page := e.getPage("/vault", cookies...)
	if code != 200 || !strings.Contains(page, "Backup bucket") || strings.Contains(page, "s3cr3t") {
		t.Fatalf("page: %d, lists the item: %v, shows the value: %v", code, strings.Contains(page, "Backup bucket"), strings.Contains(page, "s3cr3t"))
	}
	del, _ := json.Marshal(map[string]string{"ref": ref})
	if code, body := postCookies(e, "/vault/delete", string(del), cookies); code != 200 {
		t.Fatalf("delete: %d %s", code, body)
	}
	log, _ := os.ReadFile(e.b.cfg.AuditLog)
	if strings.Contains(string(log), "s3cr3t") {
		t.Fatal("the audit log has the value")
	}
	for _, want := range []string{`"event":"vault-changed"`, `"reason":"stored"`, `"reason":"deleted"`, "Backup bucket"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
}

// verFailBox can't save the vault's version; everything else works.
type verFailBox struct{ *memBlobs }

func (b verFailBox) Save(name string, data []byte) error {
	if name == vaultVerName {
		return errors.New("keychain says no")
	}
	return b.memBlobs.Save(name, data)
}

// A change whose file was written took effect, even when the secret box can't save the new version: the page says so
// with a note, and the history has it. One whose file wasn't written fails and leaves no line.
func TestVaultChangeWithoutItsVersion(t *testing.T) {
	e, s := vaultEnv(t)
	a := newAuthenticator("approve.example")
	e.enroll(a)
	_, _, cookies := e.unlock(a, 0x05)
	ref := "local://home/New/token"
	changes := func() int {
		raw, _ := os.ReadFile(e.b.cfg.AuditLog)
		return strings.Count(string(raw), `"event":"vault-changed"`)
	}
	steps := []struct{ path, value, status string }{
		{"/vault/put", "one", "stored"}, {"/vault/put", "two", "replaced"}, {"/vault/delete", "", "deleted"},
	}
	post := func(path, value string) (int, map[string]string) {
		in, _ := json.Marshal(map[string]string{"ref": ref, "value": value})
		code, body := postCookies(e, path, string(in), cookies)
		var out map[string]string
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("%s: %q: %v", path, body, err)
		}
		return code, out
	}

	good := s.box
	s.box = verFailBox{good.(*memBlobs)}
	for i, c := range steps {
		before := changes()
		code, out := post(c.path, c.value)
		if code != http.StatusOK || out["status"] != c.status || !strings.Contains(out["note"], "version") {
			t.Errorf("step %d, %s: %d %v", i, c.status, code, out)
		}
		if got, err := s.Resolve(context.Background(), ref); got != c.value || (c.value == "") != isUnknownRef(err) {
			t.Errorf("step %d, %s: resolves to %q, %v", i, c.status, got, err)
		}
		if n := changes() - before; n != 1 {
			t.Errorf("step %d, %s: %d lines in the history, want 1", i, c.status, n)
		}
	}

	s.box = good
	if code, out := post("/vault/put", "three"); code != http.StatusOK || out["note"] != "" {
		t.Fatalf("put with a working box: %d %v", code, out)
	}
	if err := os.Mkdir(s.path+".new", 0o700); err != nil { // the file can't be written
		t.Fatal(err)
	}
	before := changes()
	for _, c := range steps[1:] {
		if code, out := post(c.path, c.value); code != http.StatusBadRequest || out["error"] == "" {
			t.Errorf("unwritten, %s: %d %v", c.path, code, out)
		}
	}
	if got, _ := s.Resolve(context.Background(), ref); got != "three" || changes() != before {
		t.Errorf("an unwritten change: value %q, %d new lines", got, changes()-before)
	}
}

// A power cut must find either the old vault or the new one complete on disk, so the new file is synced before it
// replaces the old one. One that can't be written or synced changes nothing.
func TestVaultFileSyncedBeforeItReplaces(t *testing.T) {
	ref := "local://home/a/b"
	s, box := testVault(t)
	mustPut(t, s, ref, "one")
	resolves := func(want string) {
		t.Helper()
		// a store of its own: s is locked during a change
		if got, err := newLocalStore(s.path, box).Resolve(context.Background(), ref); err != nil || got != want {
			t.Errorf("resolves to %q, %v; want %q", got, err, want)
		}
	}
	var steps []string
	failing := ""
	s.create = hooked(func(step string) error {
		steps = append(steps, step)
		if step == "sync" {
			resolves("one") // still the old file
		}
		if step == failing {
			return errors.New("disk says no")
		}
		return nil
	})
	for _, failing = range []string{"write", "sync"} {
		_, putErr := s.Put(ref, "two")
		for what, err := range map[string]error{"put": putErr, "delete": s.Delete(ref)} {
			if err == nil || errors.Is(err, errVersionUnsaved) {
				t.Errorf("%s with a failed %s: %v", what, failing, err)
			}
		}
		resolves("one")
		if v := string(box.m[vaultVerName]); v != "1" {
			t.Errorf("failed %s: version %s in the secret box, want 1", failing, v)
		}
		if _, err := os.Stat(s.path + ".new"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("failed %s: the new file is left: %v", failing, err)
		}
	}
	failing, steps = "", nil
	mustPut(t, s, ref, "two")
	resolves("two")
	if strings.Join(steps, " ") != "write sync" {
		t.Errorf("steps %v, want write, then sync", steps)
	}
}

// While the vault's folder can't be synced, a power cut can bring the older file back: the change counts as done, but
// the secret box keeps the version before, until a read finds the folder synced.
func TestVaultFolderSyncedBeforeItsVersion(t *testing.T) {
	ref := "local://home/a/b"
	s, box := testVault(t)
	mustPut(t, s, ref, "one")
	dir := filepath.Dir(s.path)
	if err := os.Chmod(dir, 0o300); err != nil { // files can be replaced, but the folder can't be opened to sync it
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := s.Put(ref, "two"); !errors.Is(err, errVersionUnsaved) {
		t.Errorf("put: %v, want errVersionUnsaved", err)
	}
	for _, c := range []struct {
		mode    os.FileMode
		version string
	}{{0o300, "1"}, {0o700, "2"}} {
		if err := os.Chmod(dir, c.mode); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Resolve(context.Background(), ref); err != nil || got != "two" {
			t.Errorf("folder mode %o: resolves to %q, %v", c.mode, got, err)
		}
		if v := string(box.m[vaultVerName]); v != c.version {
			t.Errorf("folder mode %o: version %s in the secret box, want %s", c.mode, v, c.version)
		}
	}
}

func TestVaultPageWithoutVault(t *testing.T) {
	e := newEnv(t)
	if code, _ := e.getPage("/vault"); code != http.StatusNotFound {
		t.Fatalf("no vault: %d", code)
	}
}

func TestEnvAcceptsLocalRefs(t *testing.T) {
	vars, refs, err := parseEnvRefs([]string{"A=local://home/a/b", "B=op://Agents/x/y", "C=local://home/a/b"})
	if err != nil || len(refs) != 2 || vars["C"] != "local://home/a/b" {
		t.Fatalf("%v %v %v", vars, refs, err)
	}
	if _, _, err := parseEnvRefs([]string{"A=plain"}); err == nil {
		t.Fatal("a plain value was accepted")
	}
}

// The op wrapper: an op run with a local:// value never goes to the real op, in any mode (the real op would hand the
// command the reference string as its secret).
func TestOpRunWithLocalRefSkipsRealOp(t *testing.T) {
	dir := t.TempDir()
	local, op := filepath.Join(dir, "local.env"), filepath.Join(dir, "op.env")
	os.WriteFile(local, []byte("TOKEN=local://home/a/b\n"), 0o600)
	os.WriteFile(op, []byte("TOKEN=op://Agents/a/b\n"), 0o600)
	for _, c := range []struct {
		args    []string
		environ []string
		mode    string
		real    bool
	}{
		{[]string{"run", "--env-file", local, "--", "env"}, nil, ModeTouchID, false},
		{[]string{"run", "--env-file=" + local, "--", "env"}, nil, ModeAuto, false},
		{[]string{"run", "--cache", "--env-file", local, "--", "env"}, nil, ModeTouchID, false}, // unsupported flag: refused, not passed on
		{[]string{"run", "--", "env"}, []string{"TOKEN=local://home/a/b"}, ModeTouchID, false},
		{[]string{"run", "--env-file", op, "--", "env"}, nil, ModeTouchID, true},
		{[]string{"read", "op://Agents/a/b"}, nil, ModeTouchID, true},
		{[]string{"run", "--env-file", op, "--", "env"}, nil, ModeAuto, false},
		{nil, nil, ModeAuto, true},
	} {
		if got := toRealOp(c.args, c.environ, c.mode); got != c.real {
			t.Errorf("%v %v in %s: real op %v, want %v", c.args, c.environ, c.mode, got, c.real)
		}
	}
}
