package main

// The local vault's page (/vault): the stored local:// references by name and date, never a value. Storing,
// replacing and deleting a value needs the passkey unlock of the overview page (10 minutes); values come in only
// here, from the owner's browser, and never leave the page again: only approved requests get them (localvault.go).

import (
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net/http"
)

type vaultRow struct {
	Ref, Vault, Item, Field, Changed string
}

type vaultData struct {
	Version       string
	Unlocked      bool
	UnlockedUntil string
	Err           string
	Items         []vaultRow
}

func (b *Broker) vaultPage(req *http.Request) vaultData {
	d := vaultData{Version: version}
	if until := b.unlockedUntil(req); !until.IsZero() {
		d.Unlocked, d.UnlockedUntil = true, until.Local().Format("15:04")
	}
	items, err := b.vault.List()
	if err != nil {
		d.Err = err.Error()
	}
	for _, it := range items {
		d.Items = append(d.Items, vaultRow{Ref: it.Ref, Vault: it.Vault, Item: it.Item, Field: it.Field,
			Changed: it.Changed.Local().Format("2 Jan 2006 15:04")})
	}
	return d
}

// logVault records a change by reference; the value is never logged.
func (b *Broker) logVault(ref, what string) {
	b.audit.Log(&Request{RequestIn: RequestIn{Kind: "vault", Refs: []string{ref}, Reason: what}, ID: randomID(6)},
		"vault-changed", "", "")
}

// vaultChanged records a change that took effect and is the page's answer to it. err is what Put or Delete returned:
// any but errVersionUnsaved is a change that didn't happen.
func (b *Broker) vaultChanged(ref, what string, err error) (any, error) {
	out := map[string]string{"status": what}
	if errors.Is(err, errVersionUnsaved) {
		log.Printf("local vault: %s %s: %v", what, ref, err)
		out["note"] = "The vault's new version couldn't be saved in the keychain yet; opgate tries again each time it reads the vault."
	} else if err != nil {
		return nil, err
	}
	b.logVault(ref, what)
	return out, nil
}

func (b *Broker) vaultRoutes(mux *http.ServeMux) {
	page := template.Must(template.ParseFS(web, "web/vault.html"))
	mux.HandleFunc("GET /vault", func(w http.ResponseWriter, req *http.Request) {
		if b.vault == nil {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := page.Execute(w, b.vaultPage(req)); err != nil {
			log.Printf("vault page: %v", err)
		}
	})
	change := func(path string, f func(ref, value string) (any, error)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, req *http.Request) {
			if b.vault == nil {
				http.NotFound(w, req)
				return
			}
			if b.unlockedUntil(req).IsZero() {
				writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": "locked: unlock with your passkey first"})
				return
			}
			var in struct{ Ref, Value string }
			body, _ := io.ReadAll(io.LimitReader(req.Body, 2*maxVaultValue))
			if err := json.Unmarshal(body, &in); err != nil {
				writeJSON(w, nil, errors.New("bad request"))
				return
			}
			v, err := f(in.Ref, in.Value)
			writeJSON(w, v, err)
		})
	}
	change("/vault/put", func(ref, value string) (any, error) {
		replaced, err := b.vault.Put(ref, value)
		what := "stored"
		if replaced {
			what = "replaced"
		}
		return b.vaultChanged(ref, what, err)
	})
	change("/vault/delete", func(ref, _ string) (any, error) {
		return b.vaultChanged(ref, "deleted", b.vault.Delete(ref))
	})
}
