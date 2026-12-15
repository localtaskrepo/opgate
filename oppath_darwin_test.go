package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A fake codesign that passes everything, first on PATH, doesn't make an unsigned op pass (OPGA-6).
func TestCheckBootstrapOpIgnoresPATH(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "codesign"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	op := filepath.Join(t.TempDir(), "op")
	if err := os.WriteFile(op, []byte("#!/bin/sh\nprintf ops_fake\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkBootstrapOp(context.Background(), op); err == nil {
		t.Fatal("an unsigned op passed the check")
	}
}

// $OPGATE_SOCKET moves clients (tests), never the service.
func TestServeConfigIgnoresSocketEnv(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("OPGATE_SOCKET", filepath.Join(t.TempDir(), "elsewhere.sock"))
	c, err := serveConfig()
	if err != nil {
		t.Fatal(err)
	}
	if want := defaultConfig().Socket; c.Socket != want {
		t.Fatalf("serve listens on %s, want %s", c.Socket, want)
	}
	if c, _ := loadConfig(); c.Socket == defaultConfig().Socket {
		t.Fatal("clients no longer follow $OPGATE_SOCKET")
	}
}
