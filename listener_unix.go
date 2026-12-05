//go:build unix

package main

import (
	"net"
	"os"
	"path/filepath"
)

// listener seam (platform.go), Unix: the request API is a unix socket only its user can open (mode 0600 in a
// 0700 folder). The client's process comes from the socket (peerPID).

func listenRequests(path string) (net.Listener, error) {
	os.Remove(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func dialRequests(path string) (net.Conn, error) {
	return net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
}

// requestsUp: the service's socket is there (mode auto and the op wrapper ask 1Password otherwise).
func requestsUp(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode()&os.ModeSocket != 0
}
