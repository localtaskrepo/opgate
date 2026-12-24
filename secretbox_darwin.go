package main

// secretBox seam (platform.go), macOS: opgate's small private values (service account token, Web Push key,
// notification settings, the local vault's key and version) live in the build's own keychain item
// (keychainstore_darwin.go), which only this build reads without a prompt at the Mac.

import (
	"errors"
	"fmt"

	"github.com/keybase/go-keychain"
)

// newSecretBox is the platform's blobStore.
func newSecretBox() blobStore { return keychainBlobs{} }

// secretBoxWaiting: a keychain read waits for the owner's answer at the Mac (requests would hang meanwhile).
func secretBoxWaiting() error {
	if item, since, ok := kcWait.waiting(); ok {
		return waitErr(item, since)
	}
	return nil
}

// secretBoxLocked: the keychain can't be read now (the Mac sleeps or is locked); nil when it can.
func secretBoxLocked() error { return kcLocked.locked() }

// secretBoxLockedErr: err is the locked keychain, which kcLocked already logged once.
func secretBoxLockedErr(err error) bool { return errors.Is(err, errKeychainLocked) }

// secretBoxStart is the service's check before it runs; an error, or refused later, means it must not (an install's
// copy that is out of date).
func secretBoxStart(refused func(error)) error { return kcStore.start(refused) }

// secretBoxSnapshot is the whole store, for a handover to a new build.
func secretBoxSnapshot() (map[string][]byte, error) { return kcStore.snapshot() }

// secretBoxLast is the whole store for the build that replaces this one now; nothing can be saved here after it.
func secretBoxLast() (map[string][]byte, error) { return kcStore.last() }

// secretBoxOf says whether build (buildID) is this one, so the store is its own already.
func secretBoxOf(build string) bool { return kcStore.isOwn(build) }

// secretBoxTidy deletes older builds' items once this build has its own (serve).
func secretBoxTidy() { kcStore.prune() }

// keychainBlobs stores them as generic passwords created by opgate (only this binary reads them without a dialog).
type keychainBlobs struct{}

func (keychainBlobs) Load(name string) ([]byte, error) { return kcStore.load(name) }

func (keychainBlobs) Save(name string, b []byte) error { return kcStore.save(name, b) }

func keychainLoad(name string) ([]byte, error) {
	q := keychain.NewItem()
	q.SetSecClass(keychain.SecClassGenericPassword)
	q.SetService(appID)
	q.SetAccount(name)
	q.SetMatchLimit(keychain.MatchLimitOne)
	q.SetReturnData(true)
	res, err := keychain.QueryItem(q)
	if err != nil {
		return nil, fmt.Errorf("keychain: %w", err)
	}
	if len(res) == 0 {
		return nil, nil
	}
	return res[0].Data, nil
}

func keychainSave(name string, b []byte) error {
	it := keychain.NewGenericPassword(appID, name, "opgate "+name, b, "")
	it.SetSynchronizable(keychain.SynchronizableNo)
	it.SetAccessible(keychain.AccessibleAfterFirstUnlockThisDeviceOnly)
	err := keychain.AddItem(it)
	if errors.Is(err, keychain.ErrorDuplicateItem) {
		q := keychain.NewItem()
		q.SetSecClass(keychain.SecClassGenericPassword)
		q.SetService(appID)
		q.SetAccount(name)
		u := keychain.NewItem()
		u.SetData(b)
		err = keychain.UpdateItem(q, u)
	}
	if err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	return nil
}
