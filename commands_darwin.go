package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"
)

// platformCommand runs the commands only macOS has: the token's bootstrap through 1Password's app, and a new
// build's keychain handover and check (install.sh). ok is false for a command it doesn't know.
func platformCommand(cmd string, fs *flag.FlagSet, fresh, final bool, cwd string) (ok bool, err error) {
	switch cmd {
	case "bootstrap":
		if fs.NArg() != 1 {
			err = errors.New("usage: opgate bootstrap op://<vault>/<item>/<field>")
			break
		}
		if err = bootstrap(context.Background(), fs.Arg(0)); err == nil {
			fmt.Println("opgate: service account token stored in the keychain and working")
		}
	case "handover":
		if final {
			if err = finishHandover(kcStore, cwd, askService); err == nil {
				fmt.Println("opgate: this build has everything the running one saved")
			}
			break
		}
		if err = handover(kcStore, cwd, askService); errors.Is(err, errNoHandover) {
			fmt.Fprintln(os.Stderr, "opgate:", err)
			os.Exit(3) // install.sh asks at the Mac instead, or stops with --phone-only
		}
		if err == nil {
			fmt.Println("opgate: this build has its own keychain item")
		}
	case "keychain-check":
		kcWait.timeout = 2 * time.Minute // at the Mac: time to answer the prompt
		if fresh {
			kcWait.timeout = 5 * time.Second // allowed for good: no prompt, the read takes milliseconds
		}
		if err = keychainCheck(kcStore, fresh); err == nil {
			fmt.Println("opgate: this build reads its keychain item")
		}
	default:
		return false, nil
	}
	return true, err
}
