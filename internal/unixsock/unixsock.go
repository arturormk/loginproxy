// Package unixsock creates Unix domain socket listeners with restricted
// permissions and identifies the processes that connect to them.
package unixsock

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"
)

// Listen creates a Unix socket listener at path with the given mode. A stale
// socket left by an earlier run is replaced; any other file is an error.
// The socket is created with no permissions for group or others, then given
// the requested mode, so it is never briefly accessible to anyone else.
func Listen(path string, mode os.FileMode) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	// Changing the process umask is safe here: sockets are created during
	// start-up, before any other goroutine creates files.
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Peer identifies the process at the other end of a Unix socket connection.
type Peer struct {
	PID, UID, GID int
}

type peerKey struct{}

// ConnContext is an http.Server ConnContext hook that records the peer's
// credentials, when the platform provides them, in the request context.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if uc, ok := c.(*net.UnixConn); ok {
		if p, err := peerCredentials(uc); err == nil {
			return context.WithValue(ctx, peerKey{}, p)
		}
	}
	return ctx
}

// PeerFromContext returns the peer recorded by ConnContext.
func PeerFromContext(ctx context.Context) (Peer, bool) {
	p, ok := ctx.Value(peerKey{}).(Peer)
	return p, ok
}
