package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	storeRef   = "op://Agents/New API token/credential"
	storeValue = "tok-4f9a1c77"
)

// fakeVault is the vault "Agents" with item titles, and the values Create saved.
type fakeVault struct {
	mu     sync.Mutex
	items  []named
	saved  map[string]string // reference -> value
	list   error             // listing fails
	create error             // Create fails
}

// newFakeVault lets e's broker create items in a vault that has the control item and "Cloudflare (DNS)".
func newFakeVault(e *env) *fakeVault {
	f := &fakeVault{items: []named{{"id-control", "opgate"}, {"id-cf", "Cloudflare (DNS)"}}, saved: map[string]string{}}
	e.b.creator = &itemCreator{open: func(context.Context) (itemVault, error) { return f, nil }}
	return f
}

func (f *fakeVault) Vaults(context.Context) ([]named, error) {
	return []named{{"vault-1", "Agents"}}, f.list
}

func (f *fakeVault) Items(context.Context, string) ([]named, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]named(nil), f.items...), nil
}

func (f *fakeVault) Fields(context.Context, string, string) ([]namedField, []named, error) {
	return nil, nil, errors.New("not needed")
}

func (f *fakeVault) Create(_ context.Context, vaultID, title, field, value string) error {
	if f.create != nil {
		return f.create
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items = append(f.items, named{fmt.Sprintf("id-%d", len(f.items)), title})
	f.saved[vaultID+"/"+title+"/"+field] = value
	return nil
}

func storeReq() RequestIn {
	return RequestIn{Kind: KindStore, Refs: []string{storeRef}, Value: storeValue, Reason: "save the new API token for the importer"}
}

func storeEnv(t *testing.T) (*env, *fakeVault, *authenticator) {
	e := newEnv(t)
	e.b.audit = &Audit{path: filepath.Join(t.TempDir(), "audit.jsonl")}
	e.b.cfg.AuditLog = e.b.audit.path
	a := newAuthenticator("approve.example")
	e.enroll(a)
	return e, newFakeVault(e), a
}

func TestStoreCreatesItemAfterApproval(t *testing.T) {
	e, f, a := storeEnv(t)
	r := e.ask(storeReq())
	if len(f.saved) != 0 {
		t.Fatal("saved before the approval")
	}
	_, page := e.getPage("/r/" + r.ID)
	for _, want := range []string{"New 1Password item", "Save New API token", "credential", "in the vault <b>Agents</b>"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, `name="dur"`) {
		t.Error("the page offers a duration")
	}
	pending, _ := json.Marshal(r)
	seen := page + string(pending) + summary(r) + headline(r)
	if code, body := e.approve(a, r, "1h", 0x05); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	res := e.b.Wait(context.Background(), r)
	if res.Status != "approved" || f.saved["vault-1/New API token/credential"] != storeValue {
		t.Fatalf("result %+v, saved %v", res, f.saved)
	}
	if r.value != "" {
		t.Error("the value is kept after the decision")
	}
	if len(e.b.grants) != 0 {
		t.Error("a store left a same-again grant")
	}
	out, _ := json.Marshal(res)
	log, _ := os.ReadFile(e.b.audit.path)
	_, overview := e.getPage("/", e.unlocked())
	if !strings.Contains(string(log), `"approved"`) || !strings.Contains(overview, "Save New API token") {
		t.Errorf("not in the log or the history: %s", log)
	}
	if strings.Contains(seen+string(out)+string(log)+overview, storeValue) {
		t.Error("the value is shown or logged")
	}
}

func TestStoreRefusedBeforeAsking(t *testing.T) {
	e, f, _ := storeEnv(t)
	asked := len(e.note.asked)
	with := func(change func(*RequestIn)) RequestIn { in := storeReq(); change(&in); return in }
	ref := func(s string) RequestIn { return with(func(in *RequestIn) { in.Refs = []string{s} }) }
	for name, c := range map[string]struct {
		in   RequestIn
		want string
	}{
		"existing item":        {ref("op://Agents/Cloudflare (DNS)/token"), "letters, digits"},
		"existing, alike name": {ref("op://Agents/cloudflare dns/token"), "exists already"},
		"existing item's ID":   {ref("op://Agents/id-cf/token"), "exists already"},
		"control item":         {ref("op://Agents/opgate/passkeys"), "control item"},
		"control item, alike":  {ref("op://Other/OpGate./x"), "control item"},
		"unknown vault":        {ref("op://Nowhere/New/x"), `no vault "Nowhere"`},
		"local vault":          {ref("local://home/New/x"), "only the owner stores"},
		"section":              {ref("op://Agents/New/section/x"), "no section"},
		"query":                {ref("op://Agents/New/x?document"), "no section"},
		"no field":             {ref("op://Agents/New"), "references look like"},
		"no letters":           {ref("op://Agents/--/x"), "a letter or digit"},
		"space at the end":     {ref("op://Agents/New /x"), "no space at its ends"},
		"two references":       {with(func(in *RequestIn) { in.Refs = append(in.Refs, "op://Agents/B/x") }), "one value at a time"},
		"no reason":            {with(func(in *RequestIn) { in.Reason = "" }), "give a reason"},
		"empty":                {with(func(in *RequestIn) { in.Value = "" }), "empty"},
		"too long":             {with(func(in *RequestIn) { in.Value = strings.Repeat("x", maxStoreValue+1) }), "longer than 64 KB"},
		"not text":             {with(func(in *RequestIn) { in.Value = "a\xffb" }), "not text"},
		"value in the reason":  {with(func(in *RequestIn) { in.Reason = "save the token " + storeValue }), "the value is also in"},
	} {
		if _, err := e.b.Submit(c.in, []string{"opgate store", "claude"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		} else if strings.Contains(err.Error(), storeValue) {
			t.Errorf("%s: the error quotes the value", name)
		}
	}
	multi := with(func(in *RequestIn) { in.Value = "line one\nline two" })
	for _, c := range []struct {
		in  RequestIn
		cmd string
	}{{storeReq(), "bash -c printf " + storeValue + " | opgate store"}, {multi, `bash -c printf 'line one\012line two' | opgate store`}} {
		if _, err := e.b.Submit(c.in, []string{"opgate store", c.cmd}); err == nil || !strings.Contains(err.Error(), "the value is also in") {
			t.Errorf("value in the command line %q: %v", c.cmd, err)
		}
	}
	f.list = errors.New("no network")
	if _, err := e.b.Submit(storeReq(), nil); err == nil || !strings.Contains(err.Error(), "no network") {
		t.Errorf("1Password unreachable: %v", err)
	}
	e.b.creator = nil
	if _, err := e.b.Submit(storeReq(), nil); err == nil {
		t.Error("asked without a way to store")
	}
	log, _ := os.ReadFile(e.b.audit.path)
	if len(e.note.asked) != asked || len(e.b.Pending()) != 0 || len(f.saved) != 0 || strings.Contains(string(log), KindStore) {
		t.Errorf("asked %v, pending %d, saved %v, log %s", e.note.asked[asked:], len(e.b.Pending()), f.saved, log)
	}
}

func TestStoreNotApprovedSavesNothing(t *testing.T) {
	e, f, _ := storeEnv(t)
	denied := e.ask(storeReq())
	e.post("/r/"+denied.ID+"/deny", nil)
	in := storeReq()
	in.Wait = 20 * time.Millisecond
	expired := e.ask(in)
	gone := e.ask(storeReq())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.b.Wait(ctx, gone)
	for want, r := range map[string]*Request{"denied": denied, "expired": expired, "error": gone} {
		if res := e.b.Wait(context.Background(), r); res.Status != want || r.value != "" {
			t.Errorf("want %s, got %+v (value kept: %v)", want, res, r.value != "")
		}
	}
	if len(f.saved) != 0 {
		t.Errorf("saved %v", f.saved)
	}
}

// Two requests for one name wait at the same time: only the first approved one is saved.
func TestStoreNameTakenWhileWaiting(t *testing.T) {
	e, f, _ := storeEnv(t)
	other := storeReq()
	other.Value = "tok-second"
	rs := []*Request{e.ask(storeReq()), e.ask(other)}
	var wg sync.WaitGroup
	for _, r := range rs {
		wg.Go(func() { e.b.decide(r, Result{Status: "approved", By: "test"}) })
	}
	wg.Wait()
	count := map[string]int{}
	for _, r := range rs {
		res := e.b.Wait(context.Background(), r)
		count[res.Status]++
		if res.Status == "error" && !strings.Contains(explainError(res.Error), "created while the request waited") {
			t.Errorf("error %q", res.Error)
		}
	}
	if count["approved"] != 1 || count["error"] != 1 || len(f.items) != 3 {
		t.Fatalf("%v, items %v", count, f.items)
	}
}

func TestStoreFailureIsAnErrorWithoutTheValue(t *testing.T) {
	e, f, a := storeEnv(t)
	f.create = errors.New("forbidden: field " + storeValue)
	r := e.ask(storeReq())
	code, body := e.approve(a, r, "", 0x05)
	res := e.b.Wait(context.Background(), r)
	if code == 200 || res.Status != "error" || !strings.Contains(res.Error, "write access") {
		t.Fatalf("%d %+v", code, res)
	}
	log, _ := os.ReadFile(e.b.audit.path) // the one approval in it: enrolling the passkey
	_, overview := e.getPage("/", e.unlocked())
	if strings.Count(string(log), `"event":"approved"`) != 1 || !strings.Contains(overview, "Approved, but not saved") {
		t.Errorf("log %s", log)
	}
	if strings.Contains(body+res.Error+string(log)+overview, storeValue) {
		t.Error("the value is shown or logged")
	}
}

// The command line: `opgate store` reads stdin and reaches the service over its socket.
func TestCLIStore(t *testing.T) {
	if ref := os.Getenv("OPGATE_TEST_STORE_REF"); ref != "" { // the child: run the real command line
		os.Args = []string{"opgate", "store", "--reason", "save the new API token", ref}
		main()
		return
	}
	e, sock, _, _ := proxyEnvTest(t)
	f := newFakeVault(e)
	store := func(ref, stdin string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIStore$")
		cmd.Env = append(os.Environ(), "OPGATE_TEST_STORE_REF="+ref, "OPGATE_SOCKET="+sock, "HOME="+t.TempDir())
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	big := strings.Repeat("\x01", maxStoreValue) // the longest JSON a value can take
	for ref, value := range map[string]string{storeRef: storeValue, "op://Agents/Big/value": big} {
		approveWhenAsked(t, e.b)
		out, err := store(ref, value+"\n")
		if p, _ := splitRef(ref); err != nil || !strings.Contains(out, "saved as a new item") || f.saved["vault-1/"+p.Item+"/"+p.Field] != value {
			t.Errorf("%s: %v: %s", ref, err, short(out, 300))
		}
	}
	for stdin, want := range map[string]string{"": "empty", "\n": "empty", big + "xx\n": "longer than", storeValue: "exists already"} {
		if out, err := store(storeRef, stdin); err == nil || !strings.Contains(out, want) {
			t.Errorf("stdin %.10q: want %q, got %v: %s", stdin, want, err, out)
		}
	}
	if _, err := net.Dial("unix", sock); err != nil {
		t.Errorf("the service stopped: %v", err)
	}
}
