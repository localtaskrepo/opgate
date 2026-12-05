package main

import "fmt"

// serviceManager seam (platform.go), macOS: opgate serve runs as a launchd user agent (opgate.plist, labelled
// appID), which install.sh loads and restarts.

// serviceHint tells a client that can't reach the service how to check and start it.
func serviceHint() string {
	return fmt.Sprintf("if `launchctl print gui/$(id -u)/%s` says running, see ~/Library/Logs/opgate/opgate.log; "+
		"otherwise launchctl kickstart gui/$(id -u)/%s", appID, appID)
}
