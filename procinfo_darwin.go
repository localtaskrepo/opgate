package main

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <string.h>

// What the kernel knows about a process: executable path (can't be faked with exec -a, unlike argv or ps's comm),
// parent, start time, working directory and controlling terminal. name is the kernel's process name (from the executed file's name, not
// argv): proc_pidpath returns nothing once the executable was deleted, e.g. by a Homebrew upgrade of a running agent.
static int pinfo(int pid, char *exe, int exelen, char *name, int namelen, char *cwd, int cwdlen, int *ppid, long long *start, unsigned *tty) {
	struct proc_bsdinfo bi;
	if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != sizeof bi) return -1;
	*ppid = (int)bi.pbi_ppid;
	*tty = (bi.pbi_flags & PROC_FLAG_CONTROLT) && bi.e_tdev != (uint32_t)NODEV ? bi.e_tdev : 0;
	*start = (long long)bi.pbi_start_tvsec * 1000000LL + (long long)bi.pbi_start_tvusec;
	strlcpy(name, bi.pbi_name[0] ? bi.pbi_name : bi.pbi_comm, namelen);
	exe[0] = 0;
	proc_pidpath(pid, exe, exelen);
	cwd[0] = 0;
	struct proc_vnodepathinfo vi;
	if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vi, sizeof vi) == sizeof vi) {
		strlcpy(cwd, vi.pvi_cdir.vip_path, cwdlen);
	}
	return 0;
}
*/
import "C"

import (
	"net"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// procInfo seam (platform.go), macOS: libproc.

func procInfo(pid int) (p proc, ppid int, ok bool) {
	exe := make([]byte, 4096)
	name := make([]byte, 2*C.MAXCOMLEN+1)
	cwd := make([]byte, 1024)
	var cppid C.int
	var start C.longlong
	var tty C.unsigned
	if C.pinfo(C.int(pid), (*C.char)(unsafe.Pointer(&exe[0])), 4096, (*C.char)(unsafe.Pointer(&name[0])), C.int(len(name)), (*C.char)(unsafe.Pointer(&cwd[0])), 1024, &cppid, &start, &tty) != 0 {
		return proc{}, 0, false
	}
	cstr := func(b []byte) string {
		if i := strings.IndexByte(string(b), 0); i >= 0 {
			return string(b[:i])
		}
		return string(b)
	}
	sid, _ := unix.Getsid(pid)
	return proc{PID: pid, Exe: cstr(exe), Name: cstr(name), Cwd: cstr(cwd), Start: int64(start), Sid: sid, Tty: uint32(tty)}, int(cppid), true
}

// peerPID is the pid of the client at the other end of a unix socket (LOCAL_PEERPID).
func peerPID(c net.Conn) int {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0
	}
	pid := 0
	if err := raw.Control(func(fd uintptr) { pid, _ = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID) }); err != nil {
		return 0
	}
	return pid
}
