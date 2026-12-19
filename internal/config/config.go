// Package config loads and validates the LoginProxy configuration file.
//
// Decoding is strict: unknown keys are errors, so a misspelt security setting
// can never be silently ignored. The schema grows milestone by milestone; keys
// for features that are not implemented yet are rejected rather than accepted
// and ignored.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/arturormk/loginproxy/internal/protocol"
)

// Defaults applied when a setting is omitted.
const (
	DefaultReadHeaderTimeout = Duration(10 * time.Second)
	DefaultIdleTimeout       = Duration(120 * time.Second)
	DefaultShutdownTimeout   = Duration(30 * time.Second)
	DefaultMaxHeaderBytes    = 64 << 10
	DefaultSocketMode        = "0660"
	DefaultDialTimeout       = Duration(10 * time.Second)
)

// Config is the root of the configuration file.
type Config struct {
	Server          Server                   `yaml:"server"`
	Logging         Logging                  `yaml:"logging"`
	Audit           Audit                    `yaml:"audit"`
	Metrics         Metrics                  `yaml:"metrics"`
	Backups         Backups                  `yaml:"backups"`
	Administration  Administration           `yaml:"administration"`
	ApplicationAPI  ApplicationAPI           `yaml:"application_api"`
	PasswordHashing PasswordHashing          `yaml:"password_hashing"`
	MFA             MFA                      `yaml:"mfa"`
	Realms          map[string]*Realm        `yaml:"realms"`
	Sessions        Sessions                 `yaml:"sessions"`
	SessionScopes   map[string]*SessionScope `yaml:"session_scopes"`
	LoginRateLimit  LoginRateLimit           `yaml:"login_rate_limit"`
	Applications    map[string]*Application  `yaml:"applications"`
	Routes          map[string]*Route        `yaml:"routes"`
}

// Server holds the settings of the proxy listener.
type Server struct {
	// Listen is "host:port" for TCP or "unix:/absolute/path" for a Unix
	// domain socket.
	Listen string `yaml:"listen"`

	// SocketMode is the octal file mode of a Unix listening socket.
	SocketMode string `yaml:"socket_mode"`

	// TrustedIngress lists the IP addresses or CIDR prefixes of the reverse
	// proxies allowed to connect over TCP. Connections from anywhere else
	// are refused. Not used with a Unix socket, where filesystem permissions
	// define the trust boundary.
	TrustedIngress []string `yaml:"trusted_ingress"`

	// RouteHeader names the header through which the trusted ingress selects
	// a route. Defaults to X-Gateway-Route.
	RouteHeader string `yaml:"route_header"`

	ReadHeaderTimeout Duration `yaml:"read_header_timeout"`
	IdleTimeout       Duration `yaml:"idle_timeout"`
	ShutdownTimeout   Duration `yaml:"shutdown_timeout"`
	MaxHeaderBytes    int      `yaml:"max_header_bytes"`

	// Derived during validation.
	ListenNetwork   string         `yaml:"-"` // "tcp" or "unix"
	ListenAddress   string         `yaml:"-"`
	SocketFileMode  os.FileMode    `yaml:"-"`
	IngressPrefixes []netip.Prefix `yaml:"-"`
}

// Route identifies one downstream server (BLUEPRINT §6.1).
type Route struct {
	Application string `yaml:"application"`

	// Upstream is "http://host:port[/prefix]", "https://host:port[/prefix]"
	// or "unix:/absolute/path".
	Upstream string `yaml:"upstream"`

	DialTimeout Duration `yaml:"dial_timeout"`

	// ResponseHeaderTimeout bounds the wait for downstream response headers.
	// Zero (the default) disables it, which long-polling applications need.
	ResponseHeaderTimeout Duration `yaml:"response_header_timeout"`

	// Derived during validation.
	Target *Upstream `yaml:"-"`
}

// Upstream is a parsed, validated downstream address.
type Upstream struct {
	// Network is "tcp" or "unix".
	Network string
	// SocketPath is set for Unix sockets.
	SocketPath string
	// URL holds the scheme, host and optional path prefix of the upstream.
	// For Unix sockets it is http://localhost.
	URL *url.URL
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Load reads, decodes and validates the configuration file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates a configuration document.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("configuration is empty")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("configuration must contain a single YAML document")
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidationError lists every problem found in a configuration.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid configuration:\n  - " + strings.Join(e.Problems, "\n  - ")
}

type problems []string

func (p *problems) add(format string, args ...interface{}) {
	*p = append(*p, fmt.Sprintf(format, args...))
}

func (c *Config) validate() error {
	var p problems
	c.Server.validate(&p)
	c.Logging.validate(&p)
	c.Audit.validate(&p)
	c.Metrics.validate(&p)
	c.Administration.validate(&p)
	c.ApplicationAPI.validate(&p)
	c.PasswordHashing.validate(&p)
	c.validateRealms(&p)
	c.validateSessions(&p)
	c.LoginRateLimit.validate(&p)
	c.Backups.validate(c, &p)
	if c.ApplicationAPI.Socket != "" && len(c.SessionScopes) == 0 {
		p.add("application_api.socket: requires session scopes (application keys are kept in the sessions database)")
	}

	if len(c.Applications) == 0 {
		p.add("applications: at least one application is required")
	}
	for _, name := range sortedKeys(c.Applications) {
		if !nameRE.MatchString(name) {
			p.add("applications.%s: invalid name (use lower-case letters, digits, '.', '_' and '-')", name)
		}
		if c.Applications[name] == nil {
			c.Applications[name] = &Application{}
		}
		c.Applications[name].validate(name, c, &p)
	}

	if len(c.Routes) == 0 {
		p.add("routes: at least one route is required")
	}
	for _, id := range sortedKeys(c.Routes) {
		r := c.Routes[id]
		where := "routes." + id
		if !nameRE.MatchString(id) {
			p.add("%s: invalid route identifier (use lower-case letters, digits, '.', '_' and '-')", where)
		}
		if r == nil {
			p.add("%s: route is empty", where)
			continue
		}
		if r.Application == "" {
			p.add("%s.application: required", where)
		} else if _, ok := c.Applications[r.Application]; !ok {
			p.add("%s.application: unknown application %q", where, r.Application)
		}
		t, err := ParseUpstream(r.Upstream)
		if err != nil {
			p.add("%s.upstream: %v", where, err)
		} else {
			r.Target = t
		}
		if r.DialTimeout == 0 {
			r.DialTimeout = DefaultDialTimeout
		}
	}

	if len(p) > 0 {
		return &ValidationError{Problems: p}
	}
	return nil
}

func (s *Server) validate(p *problems) {
	switch {
	case s.Listen == "":
		p.add("server.listen: required")
	case strings.HasPrefix(s.Listen, "unix:"):
		sock := strings.TrimPrefix(s.Listen, "unix:")
		if !filepath.IsAbs(sock) || filepath.Clean(sock) != sock {
			p.add("server.listen: Unix socket path must be absolute and clean")
		}
		s.ListenNetwork, s.ListenAddress = "unix", sock
		if len(s.TrustedIngress) > 0 {
			p.add("server.trusted_ingress: not used with a Unix socket listener; restrict access with socket_mode and directory permissions instead")
		}
		if s.SocketMode == "" {
			s.SocketMode = DefaultSocketMode
		}
		m, err := strconv.ParseUint(s.SocketMode, 8, 32)
		if err != nil || m > 0777 {
			p.add("server.socket_mode: must be an octal file mode such as \"0660\"")
		} else if m&0007 != 0 {
			p.add("server.socket_mode: must not grant access to other users")
		} else {
			s.SocketFileMode = os.FileMode(m)
		}
	default:
		host, port, err := net.SplitHostPort(s.Listen)
		if err != nil || port == "" {
			p.add("server.listen: must be \"host:port\" or \"unix:/path\"")
			break
		}
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			p.add("server.listen: invalid port %q", port)
		}
		if host == "" {
			p.add("server.listen: an explicit host is required (for example 127.0.0.1:9000)")
		}
		s.ListenNetwork, s.ListenAddress = "tcp", s.Listen
		if s.SocketMode != "" {
			p.add("server.socket_mode: only used with a Unix socket listener")
		}
		if len(s.TrustedIngress) == 0 {
			p.add("server.trusted_ingress: at least one trusted address is required for a TCP listener")
		}
		for _, entry := range s.TrustedIngress {
			pfx, err := parsePrefix(entry)
			if err != nil {
				p.add("server.trusted_ingress: %v", err)
				continue
			}
			if pfx.Bits() == 0 {
				p.add("server.trusted_ingress: %q would trust every address", entry)
				continue
			}
			s.IngressPrefixes = append(s.IngressPrefixes, pfx)
		}
	}

	if s.RouteHeader == "" {
		s.RouteHeader = protocol.DefaultRouteHeader
	}
	if err := validateRouteHeader(s.RouteHeader); err != nil {
		p.add("server.route_header: %v", err)
	}

	if s.ReadHeaderTimeout == 0 {
		s.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
	if s.IdleTimeout == 0 {
		s.IdleTimeout = DefaultIdleTimeout
	}
	if s.ShutdownTimeout == 0 {
		s.ShutdownTimeout = DefaultShutdownTimeout
	}
	switch {
	case s.MaxHeaderBytes == 0:
		s.MaxHeaderBytes = DefaultMaxHeaderBytes
	case s.MaxHeaderBytes < 4096 || s.MaxHeaderBytes > 1<<20:
		p.add("server.max_header_bytes: must be between 4096 and 1048576")
	}
}

// parsePrefix accepts a single IP address or a CIDR prefix. IPv4-mapped IPv6
// addresses are unmapped so they compare equal to their IPv4 form.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid address or prefix %q", s)
		}
		if pfx.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid address or prefix %q", s)
		}
		if pfx.Addr().Is4In6() {
			if pfx.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped prefix %q", s)
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address or prefix %q", s)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

var tokenRE = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// Headers that must never be repurposed as the routing header.
var forbiddenRouteHeaders = []string{
	"Host", "Connection", "Keep-Alive", "Upgrade", "Te", "Trailer",
	"Transfer-Encoding", "Content-Length", "Content-Type", "Cookie",
	"Authorization", "Proxy-Authorization", "Forwarded", "X-Forwarded-For",
	"X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip",
}

func validateRouteHeader(h string) error {
	if !tokenRE.MatchString(h) {
		return fmt.Errorf("%q is not a valid header name", h)
	}
	if protocol.IsReserved(h) {
		return fmt.Errorf("%q is in the reserved internal protocol namespace", h)
	}
	for _, f := range forbiddenRouteHeaders {
		if protocol.SameName(h, f) {
			return fmt.Errorf("%q cannot be used as the routing header", h)
		}
	}
	return nil
}

// ParseUpstream validates a downstream address. Only explicitly configured,
// fully specified destinations are accepted.
func ParseUpstream(s string) (*Upstream, error) {
	if s == "" {
		return nil, errors.New("required")
	}
	if strings.HasPrefix(s, "unix:") {
		sock := strings.TrimPrefix(s, "unix:")
		if !filepath.IsAbs(sock) || filepath.Clean(sock) != sock {
			return nil, errors.New("Unix socket path must be absolute and clean")
		}
		return &Upstream{
			Network:    "unix",
			SocketPath: sock,
			URL:        &url.URL{Scheme: "http", Host: "localhost"},
		}, nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q", s)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("scheme must be http, https or unix")
	case u.Opaque != "" || u.Host == "":
		return nil, errors.New("a host is required")
	case u.User != nil:
		return nil, errors.New("credentials in the upstream URL are not allowed")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, errors.New("query strings and fragments are not allowed")
	case u.Port() == "":
		return nil, errors.New("an explicit port is required")
	}
	if u.RawPath != "" {
		return nil, errors.New("escaped characters in the path prefix are not allowed")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	if u.Path != "" && u.Path != path.Clean(u.Path) {
		return nil, errors.New("path prefix must be absolute and clean")
	}
	u.RawPath = ""
	return &Upstream{Network: "tcp", URL: u}, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
