package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// A stop of the service (every install restarts it) while requests wait: they are only in memory, so the service ends
// each one with an audit line and tells its client how much of its wait is left; the client asks the restarted
// service again. That is a new request with a new push, so an approval still covers exactly the request it was for.

// restartedDetail is the audit log's outcome of a request that waited when the service stopped.
const restartedDetail = "opgate restarted before a decision"

// stopWait bounds stop: install.sh starts the new build 10 s after it stopped the old one, ready or not.
var stopWait = 5 * time.Second

// restartWait is how long a client tries to reach the restarted service (launchd waits up to 30 s between starts).
var restartWait = 2 * time.Minute

var errStopping = errors.New("opgate is restarting")

// stop takes no more requests and starts no standing rule, ends the waiting requests and the runs in progress, and
// waits until those, and the requests being decided, are logged and their clients and the owner told.
func (b *Broker) stop() {
	b.mu.Lock()
	b.stopping = true
	for _, run := range b.stActive {
		run.stop(errStandingRestart)
	}
	b.mu.Unlock()
	for _, r := range b.Pending() {
		res := Result{Status: "error", Error: restartedDetail}
		if r.Kind != KindHandover { // the build that stopped this one may have replaced the asking one: install.sh again
			res.Again = timeLeft(b.now(), r.Expires)
		}
		go b.decide(r, res)
	}
	for end := time.Now().Add(stopWait); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		b.mu.Lock()
		done := len(b.pending) == 0 && b.busy == 0
		b.mu.Unlock()
		if done {
			return
		}
	}
}

// working counts what stop waits for: a decision, an answer to a client or a standing rule's run in progress.
func (b *Broker) working(n int) {
	b.mu.Lock()
	b.busy += n
	b.mu.Unlock()
}

// requestAgain is requestOn that asks the restarted service again when it stopped before a decision. It returns the
// connection the answer came on (the caller closes it).
func requestAgain(c net.Conn, in RequestIn, note string) (*Result, net.Conn, error) {
	for {
		res, err := requestOn(c, in, note)
		var again askAgain
		if !errors.As(err, &again) {
			return res, c, err
		}
		c.Close()
		fmt.Fprintln(os.Stderr, "opgate: the service restarted before the owner decided; asking again")
		in.Wait, note = again.left, ""
		for end := time.Now().Add(restartWait); ; {
			time.Sleep(500 * time.Millisecond)
			next, err := dial()
			if err == nil {
				c = next
				break
			}
			if time.Now().After(end) {
				return nil, c, err
			}
		}
	}
}

// askAgain is requestOn's error when the service stopped before a decision; left is the rest of the request's wait.
type askAgain struct {
	left time.Duration
	msg  string
}

func (e askAgain) Error() string { return e.msg }
