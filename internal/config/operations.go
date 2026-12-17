package config

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Audit configures the audit log (BLUEPRINT §33, ADR 0015).
type Audit struct {
	// File is an absolute path to which audit records are appended as JSON
	// lines. Empty (the default) writes them to the service log on stderr,
	// in its format.
	File string `yaml:"file"`
	// ClientAddress is how client addresses are recorded: full (default),
	// truncated (IPv4 /24, IPv6 /48) or none.
	ClientAddress string `yaml:"client_address"`
}

func (a *Audit) validate(p *problems) {
	if a.File != "" && (!filepath.IsAbs(a.File) || filepath.Clean(a.File) != a.File) {
		p.add("audit.file: must be an absolute, clean path")
	}
	switch a.ClientAddress {
	case "":
		a.ClientAddress = "full"
	case "full", "truncated", "none":
	default:
		p.add("audit.client_address: must be full, truncated or none")
	}
}

// Metrics configures the operational metrics and health listener
// (ADR 0016). Disabled when Listen is empty.
type Metrics struct {
	// Listen is "unix:/absolute/path" or "host:port".
	Listen     string `yaml:"listen"`
	SocketMode string `yaml:"socket_mode"` // Unix socket only; default 0660

	ListenNetwork  string      `yaml:"-"`
	ListenAddress  string      `yaml:"-"`
	SocketFileMode os.FileMode `yaml:"-"`
	// Loopback is true for a TCP listener on a loopback address.
	Loopback bool `yaml:"-"`
}

func (m *Metrics) validate(p *problems) {
	if m.Listen == "" {
		if m.SocketMode != "" {
			p.add("metrics.socket_mode: set without metrics.listen")
		}
		return
	}
	if sock, ok := strings.CutPrefix(m.Listen, "unix:"); ok {
		if !filepath.IsAbs(sock) || filepath.Clean(sock) != sock {
			p.add("metrics.listen: Unix socket path must be absolute and clean")
		}
		m.ListenNetwork, m.ListenAddress = "unix", sock
		if m.SocketMode == "" {
			m.SocketMode = DefaultSocketMode
		}
		v, err := strconv.ParseUint(m.SocketMode, 8, 32)
		switch {
		case err != nil || v > 0o777:
			p.add("metrics.socket_mode: must be an octal file mode such as \"0660\"")
		case v&0o007 != 0:
			p.add("metrics.socket_mode: must not grant access to other users")
		default:
			m.SocketFileMode = os.FileMode(v)
		}
		return
	}
	if m.SocketMode != "" {
		p.add("metrics.socket_mode: only used with a Unix socket listener")
	}
	host, port, err := net.SplitHostPort(m.Listen)
	if err != nil || host == "" {
		p.add("metrics.listen: must be \"host:port\" with an explicit host, or \"unix:/path\"")
		return
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		p.add("metrics.listen: invalid port %q", port)
	}
	m.ListenNetwork, m.ListenAddress = "tcp", m.Listen
	if a, err := netip.ParseAddr(host); err == nil {
		m.Loopback = a.Unmap().IsLoopback()
	} else {
		m.Loopback = host == "localhost"
	}
}

// Backups configures database backups made through the administrative API
// (ADR 0017).
type Backups struct {
	// Directory receives one subdirectory per backup. Default: "backups"
	// next to the sessions database, or else next to the first realm's.
	Directory string `yaml:"directory"`
}

func (b *Backups) validate(c *Config, p *problems) {
	if b.Directory != "" {
		if !filepath.IsAbs(b.Directory) || filepath.Clean(b.Directory) != b.Directory {
			p.add("backups.directory: must be an absolute, clean path")
		}
		return
	}
	switch {
	case c.Sessions.Database != "":
		b.Directory = filepath.Join(filepath.Dir(c.Sessions.Database), "backups")
	default:
		for _, name := range sortedKeys(c.Realms) {
			if r := c.Realms[name]; r != nil && r.Database != "" {
				b.Directory = filepath.Join(filepath.Dir(r.Database), "backups")
				break
			}
		}
	}
}
