//go:build !linux

package unixsock

import (
	"errors"
	"net"
)

func peerCredentials(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("peer credentials unsupported on this platform")
}
