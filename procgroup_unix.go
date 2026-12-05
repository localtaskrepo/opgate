//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// killGroupOnCancel starts cmd in a process group of its own and makes its cancel kill the whole group, so a child
// that still holds a pipe can't keep the caller waiting (procGroup seam, platform.go).
func killGroupOnCancel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// stopProcess asks a process to end (SIGTERM): Stop on an activity page.
func stopProcess(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }
