// Package token proves a connection comes from the process this one launched: the launcher hands the process a fresh token, which it sends first.
package token

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"net"
	"time"
)

// New returns 32 random bytes in hex.
func New() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Accept sends to found each connection to ln that presents token within timeout, until ln closes; once done closes, late ones are closed instead.
func Accept(ln net.Listener, token string, timeout time.Duration, found chan<- net.Conn, done <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			got := make([]byte, len(token))
			conn.SetReadDeadline(time.Now().Add(timeout))
			if _, err := io.ReadFull(conn, got); err != nil || subtle.ConstantTimeCompare(got, []byte(token)) != 1 {
				conn.Close()
				return
			}
			conn.SetReadDeadline(time.Time{})
			select {
			case found <- conn:
			case <-done:
				conn.Close()
			}
		}()
	}
}
