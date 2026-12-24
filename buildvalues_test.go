package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The build values (install.sh -ldflags -X from install.env) reach the config, the guide and the vault check.
func TestBuildValues(t *testing.T) {
	saved := []string{ownerName, allowFrom, controlItem}
	t.Cleanup(func() { ownerName, allowFrom, controlItem = saved[0], saved[1], saved[2] })

	if g := guideText(); strings.Contains(g, "(owner:") || !strings.Contains(g, `vault "Agents"`) || strings.Contains(g, "{") {
		t.Fatalf("default guide: %q", g[:200])
	}
	ownerName, allowFrom, controlItem = "Sam", "192.0.2.7, 192.0.2.8", "op://Ops/gate"
	if c := defaultConfig(); !slices.Equal(c.AllowFrom, []string{"192.0.2.7", "192.0.2.8", "127.0.0.1", "::1"}) || c.ControlItem != "op://Ops/gate" {
		t.Fatalf("config: %v %q", c.AllowFrom, c.ControlItem)
	}
	g := guideText()
	if !strings.Contains(g, "on this Mac (owner: Sam)") || !strings.Contains(g, `op://Ops/<item>/<field>`) || strings.Contains(g, "Agents") {
		t.Fatalf("guide: %q", g)
	}
	if v := groupRefs([]string{"op://Ops/a/b", "op://Other/c/d"}, true); v[0].Item != "a" || v[1].Item != "Other / c" {
		t.Fatalf("groupRefs: %+v", v)
	}
}

// The guide tells agents how to save a secret they create, and what to do when that fails.
func TestGuideSaysHowToStoreSecrets(t *testing.T) {
	g := guideText()
	for _, want := range []string{"| opgate store --reason", `op://Agents/<new item name>/<field>`, "choose the name before you create the secret", "Don't create or roll it again for a retry"} {
		if !strings.Contains(g, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
}

// The guide tells agents not to cut the owner's time to answer short, and how to end before an app's own 2 h limit.
func TestGuideKeepsFullWait(t *testing.T) {
	g := strings.Join(strings.Fields(guideText()), " ")
	for _, want := range []string{"Don't shorten that", `no "timeout"`, "unless the secret is useless later",
		"keep waiting, don't withdraw it", "stops background commands after 2 h", "--wait 115m"} {
		if !strings.Contains(g, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
}

// The guide names the hourly limit as compiled in, and tells agents to stop when it refuses a request.
func TestGuideSaysWhatToDoAtTheHourlyLimit(t *testing.T) {
	g := strings.Join(strings.Fields(guideText()), " ")
	for _, want := range []string{fmt.Sprintf(`"more than %d requests in the last hour"`, defaultConfig().MaxPerHour),
		"Tell the user and stop; don't retry in a loop"} {
		if !strings.Contains(g, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
}
