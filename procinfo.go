package main

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// proc is one process of a caller chain. Exe, Name, Start and Cwd come from the kernel; Args (for showing) from ps, which
// the process itself controls.
type proc struct {
	PID   int
	Exe   string
	Name  string // the kernel's process name (pbi_name, else pbi_comm): stands in for Exe when the executable was deleted
	Args  string
	Cwd   string
	Start int64  // µs since the epoch; with PID it identifies the process (PIDs get reused)
	Sid   int    // the kernel's session: PID of its leader (0: unknown)
	Tty   uint32 // the session's controlling terminal (device number; 0: none or unknown)
}

const maxChain = 64

// procAlive reports whether pid is still the process that started at start.
func procAlive(pid int, start int64) bool {
	p, _, ok := procInfo(pid)
	return ok && start != 0 && p.Start == start
}

// procChain walks from pid up to the process launchd started (a signed commit: ssh-keygen, signing helper, git, shell,
// agent, editor, app), at most maxChain processes, and fills in their command lines with one ps call.
func procChain(pid int) []proc {
	var ps []proc
	for i := 0; i < maxChain && pid > 1; i++ {
		p, ppid, ok := procInfo(pid)
		if !ok {
			break
		}
		ps = append(ps, p)
		pid = ppid
	}
	if len(ps) == 0 {
		return nil
	}
	var pids []string
	for _, p := range ps {
		pids = append(pids, strconv.Itoa(p.PID))
	}
	// a hanging ps must not hold the request: without its output each process shows its executable
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/bin/ps", "-o", "pid=,command=", "-p", strings.Join(pids, ",")).Output()
	args := map[int]string{}
	for _, line := range strings.Split(string(out), "\n") {
		pidS, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		if pid, err := strconv.Atoi(pidS); err == nil {
			// ps writes newlines (multi-line commands, commit messages) as \012 and tabs as \011: keep them, so the
			// pages can show a script line by line
			cmd := psUnescape(strings.TrimSpace(rest))
			if len(cmd) > 8000 {
				cmd = cmd[:8000] + "…"
			}
			args[pid] = cmd
		}
	}
	for i := range ps {
		ps[i].Args = args[ps[i].PID]
		if ps[i].Args == "" {
			ps[i].Args = ps[i].Exe
		}
	}
	return ps
}

// peerProcs is the process chain of the client at the other end of a unix socket.
func peerProcs(c net.Conn) []proc { return procChain(peerPID(c)) }

func argsOf(ps []proc) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Args
	}
	return out
}

// psUnescape turns ps's \012 and \011 back into a newline and a tab (older audit lines have them too).
func psUnescape(s string) string {
	return strings.NewReplacer(`\012`, "\n", `\011`, "\t").Replace(s)
}
