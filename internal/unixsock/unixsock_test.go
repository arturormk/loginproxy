package unixsock

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestListen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.sock")
	ln, err := Listen(path, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o660 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	ln.Close()

	// A stale socket file is replaced.
	os.Remove(path)
	stale, _ := net.Listen("unix", path)
	if ul, ok := stale.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	stale.Close()
	ln, err = Listen(path, 0o600)
	if err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	ln.Close()

	// Anything else is left alone.
	regular := filepath.Join(dir, "file")
	os.WriteFile(regular, []byte("keep"), 0o600)
	if _, err := Listen(regular, 0o600); err == nil {
		t.Error("regular file replaced")
	}
	if b, _ := os.ReadFile(regular); string(b) != "keep" {
		t.Error("regular file modified")
	}
}

func TestPeerCredentials(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_PEERCRED is Linux-only")
	}
	path := filepath.Join(t.TempDir(), "s.sock")
	ln, err := Listen(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ConnContext: ConnContext,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PeerFromContext(r.Context())
			if !ok {
				http.Error(w, "no peer", 500)
				return
			}
			io.WriteString(w, strconv.Itoa(p.UID)+" "+strconv.Itoa(p.PID))
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	c := &http.Client{Transport: &http.Transport{
		Dial: func(_, _ string) (net.Conn, error) { return net.Dial("unix", path) },
	}}
	res, err := c.Get("http://admin/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	want := strconv.Itoa(os.Getuid()) + " " + strconv.Itoa(os.Getpid())
	if string(b) != want {
		t.Errorf("peer %q, want %q", b, want)
	}
}
