package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arturormk/loginproxy/internal/metrics"
)

func TestRecords(t *testing.T) {
	var b bytes.Buffer
	reg := metrics.NewRegistry()
	l := New(&b, true, ClientFull).CountInto(reg)
	l.Log(context.Background(), "auth.login", Failure, "user_id", "u1")
	var rec map[string]any
	if err := json.Unmarshal(b.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["msg"] != "audit" || rec["event"] != "auth.login" || rec["outcome"] != "failure" ||
		rec["level"] != "WARN" || rec["user_id"] != "u1" {
		t.Errorf("record %v", rec)
	}
	var out strings.Builder
	reg.WriteTo(&out)
	if !strings.Contains(out.String(), `loginproxy_audit_events_total{event="auth.login",outcome="failure"} 1`) {
		t.Errorf("not counted:\n%s", out.String())
	}
	var nilLogger *Logger
	nilLogger.Log(context.Background(), "x", Success)
	if nilLogger.Client(netip.MustParseAddr("192.0.2.1"), true) != nil {
		t.Error("nil logger recorded a client")
	}
}

func TestClientPolicies(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("2001:db8:1:2:3::4")
	for _, tc := range []struct {
		policy string
		addr   netip.Addr
		want   []any
	}{
		{ClientFull, v4, []any{"client", "192.0.2.77"}},
		{ClientTruncated, v4, []any{"client", "192.0.2.0/24"}},
		{ClientTruncated, v6, []any{"client", "2001:db8:1::/48"}},
		{ClientNone, v4, nil},
	} {
		got := New(&bytes.Buffer{}, true, tc.policy).Client(tc.addr, true)
		if len(got) != len(tc.want) || (len(got) == 2 && got[1] != tc.want[1]) {
			t.Errorf("%s %s: %v", tc.policy, tc.addr, got)
		}
	}
}

func TestFileReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	f, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write([]byte("one\n"))
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("two\n"))
	if err := f.Reopen(); err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("three\n"))
	old, _ := os.ReadFile(path + ".1")
	cur, _ := os.ReadFile(path)
	if string(old) != "one\ntwo\n" || string(cur) != "three\n" {
		t.Errorf("rotated %q, current %q", old, cur)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}
