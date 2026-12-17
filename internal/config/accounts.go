package config

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/arturormk/loginproxy/internal/password"
)

// Logging selects log verbosity and format.
type Logging struct {
	Level  string `yaml:"level"`  // debug, info, warn, error (default info)
	Format string `yaml:"format"` // text or json (default text)

	SlogLevel slog.Level `yaml:"-"`
}

// Administration configures the administrative API listener (BLUEPRINT §27).
// It is only reachable through a Unix domain socket.
type Administration struct {
	Socket     string `yaml:"socket"`
	SocketMode string `yaml:"socket_mode"` // default 0600

	SocketFileMode os.FileMode `yaml:"-"`
}

// ApplicationAPI configures the internal application API (BLUEPRINT §28),
// through which applications use the capabilities granted to them. It is
// only reachable through a Unix domain socket, and every request must carry
// an application key.
type ApplicationAPI struct {
	Socket     string `yaml:"socket"`
	SocketMode string `yaml:"socket_mode"` // default 0660

	SocketFileMode os.FileMode `yaml:"-"`
}

// DefaultApplicationAPISocketMode lets the service's group connect;
// applications are identified by their keys, not by the socket.
const DefaultApplicationAPISocketMode = "0660"

func (a *ApplicationAPI) validate(p *problems) {
	if a.Socket == "" {
		if a.SocketMode != "" {
			p.add("application_api.socket_mode: set without application_api.socket")
		}
		return
	}
	if !filepath.IsAbs(a.Socket) || filepath.Clean(a.Socket) != a.Socket {
		p.add("application_api.socket: must be an absolute, clean path")
	}
	if a.SocketMode == "" {
		a.SocketMode = DefaultApplicationAPISocketMode
	}
	m, err := strconv.ParseUint(a.SocketMode, 8, 32)
	switch {
	case err != nil || m > 0o777:
		p.add("application_api.socket_mode: must be an octal file mode such as \"0660\"")
	case m&0o007 != 0:
		p.add("application_api.socket_mode: must not grant access to other users")
	default:
		a.SocketFileMode = os.FileMode(m)
	}
}

// PasswordHashing holds the Argon2id parameters shared by all realms.
type PasswordHashing struct {
	Memory        Size   `yaml:"memory"`         // default 64MiB
	Iterations    uint32 `yaml:"iterations"`     // default 3
	Parallelism   uint8  `yaml:"parallelism"`    // default 4
	MaxConcurrent int    `yaml:"max_concurrent"` // default: number of CPUs

	Params password.Params `yaml:"-"`
}

// Realm is an independent population of accounts (BLUEPRINT §6.3).
type Realm struct {
	Database string       `yaml:"database"`
	Username LengthPolicy `yaml:"username"`
	Password LengthPolicy `yaml:"password"`
	// Registration is the self-service registration policy (BLUEPRINT
	// §20): "admin" (default; only administrators create accounts) or
	// "invitation" (registration endpoints accept a valid invitation).
	Registration string `yaml:"registration"`
}

// Registration policies.
const (
	RegistrationAdmin      = "admin"
	RegistrationInvitation = "invitation"
)

// LengthPolicy bounds the length of usernames or passwords.
type LengthPolicy struct {
	MinLength int `yaml:"min_length"`
	MaxLength int `yaml:"max_length"`
}

// Bounds and defaults for realm policies.
const (
	DefaultUsernameMin = 3
	DefaultUsernameMax = 64
	MaxUsernameLength  = 254

	DefaultPasswordMin = 12
	DefaultPasswordMax = 256
	MinPasswordLength  = 8
	MaxPasswordLength  = 512

	DefaultAdminSocketMode = "0600"
)

func (l *Logging) validate(p *problems) {
	switch strings.ToLower(l.Level) {
	case "", "info":
		l.SlogLevel = slog.LevelInfo
	case "debug":
		l.SlogLevel = slog.LevelDebug
	case "warn", "warning":
		l.SlogLevel = slog.LevelWarn
	case "error":
		l.SlogLevel = slog.LevelError
	default:
		p.add("logging.level: must be debug, info, warn or error")
	}
	switch l.Format {
	case "":
		l.Format = "text"
	case "text", "json":
	default:
		p.add("logging.format: must be text or json")
	}
}

func (a *Administration) validate(p *problems) {
	if a.Socket == "" {
		if a.SocketMode != "" {
			p.add("administration.socket_mode: set without administration.socket")
		}
		return
	}
	if !filepath.IsAbs(a.Socket) || filepath.Clean(a.Socket) != a.Socket {
		p.add("administration.socket: must be an absolute, clean path")
	}
	if a.SocketMode == "" {
		a.SocketMode = DefaultAdminSocketMode
	}
	m, err := strconv.ParseUint(a.SocketMode, 8, 32)
	switch {
	case err != nil || m > 0o777:
		p.add("administration.socket_mode: must be an octal file mode such as \"0600\"")
	case m&0o007 != 0:
		p.add("administration.socket_mode: must not grant access to other users")
	default:
		a.SocketFileMode = os.FileMode(m)
	}
}

func (h *PasswordHashing) validate(p *problems) {
	if h.Memory == 0 {
		h.Memory = Size(password.DefaultParams.Memory) * 1024
	}
	if h.Iterations == 0 {
		h.Iterations = password.DefaultParams.Iterations
	}
	if h.Parallelism == 0 {
		h.Parallelism = password.DefaultParams.Parallelism
	}
	if h.MaxConcurrent == 0 {
		h.MaxConcurrent = runtime.NumCPU()
	}
	if h.MaxConcurrent < 1 || h.MaxConcurrent > 1024 {
		p.add("password_hashing.max_concurrent: must be between 1 and 1024")
	}
	if h.Memory%1024 != 0 {
		p.add("password_hashing.memory: must be a whole number of KiB")
		return
	}
	kib := uint64(h.Memory) / 1024
	if kib > 1<<32-1 {
		p.add("password_hashing.memory: too large")
		return
	}
	h.Params = password.Params{Memory: uint32(kib), Iterations: h.Iterations, Parallelism: h.Parallelism}
	if err := h.Params.Validate(); err != nil {
		p.add("password_hashing: %v", err)
	}
}

func (c *Config) validateRealms(p *problems) {
	databases := make(map[string]string)
	for _, name := range sortedKeys(c.Realms) {
		where := "realms." + name
		if !nameRE.MatchString(name) {
			p.add("%s: invalid realm name (use lower-case letters, digits, '.', '_' and '-')", where)
		}
		r := c.Realms[name]
		if r == nil {
			p.add("%s: database is required", where)
			continue
		}
		switch {
		case r.Database == "":
			p.add("%s.database: required", where)
		case !filepath.IsAbs(r.Database) || filepath.Clean(r.Database) != r.Database:
			p.add("%s.database: must be an absolute, clean path", where)
		case strings.ContainsAny(r.Database, "?#"):
			p.add("%s.database: must not contain '?' or '#'", where)
		default:
			if other, dup := databases[r.Database]; dup {
				p.add("%s.database: also used by realm %q; realms must not share a database", where, other)
			}
			databases[r.Database] = name
		}

		switch r.Registration {
		case "":
			r.Registration = RegistrationAdmin
		case RegistrationAdmin, RegistrationInvitation:
		case "open", "approval":
			p.add("%s.registration: %q is not supported yet; use admin or invitation", where, r.Registration)
		default:
			p.add("%s.registration: must be admin or invitation", where)
		}

		u := &r.Username
		if u.MinLength == 0 {
			u.MinLength = DefaultUsernameMin
		}
		if u.MaxLength == 0 {
			u.MaxLength = DefaultUsernameMax
		}
		if u.MinLength < 1 || u.MaxLength > MaxUsernameLength || u.MinLength > u.MaxLength {
			p.add("%s.username: lengths must satisfy 1 <= min_length <= max_length <= %d", where, MaxUsernameLength)
		}

		pw := &r.Password
		if pw.MinLength == 0 {
			pw.MinLength = DefaultPasswordMin
		}
		if pw.MaxLength == 0 {
			pw.MaxLength = DefaultPasswordMax
		}
		if pw.MinLength < MinPasswordLength || pw.MaxLength > MaxPasswordLength || pw.MinLength > pw.MaxLength {
			p.add("%s.password: lengths must satisfy %d <= min_length <= max_length <= %d",
				where, MinPasswordLength, MaxPasswordLength)
		}
	}

	// Sockets and databases must not collide with one another.
	paths := map[string]string{}
	claim := func(path, what string) {
		if path == "" {
			return
		}
		if other, dup := paths[path]; dup {
			p.add("%s: same path as %s", what, other)
		}
		paths[path] = what
	}
	if c.Server.ListenNetwork == "unix" {
		claim(c.Server.ListenAddress, "server.listen")
	}
	claim(c.Administration.Socket, "administration.socket")
	claim(c.ApplicationAPI.Socket, "application_api.socket")
	claim(c.Sessions.Database, "sessions.database")
	for _, name := range sortedKeys(c.Realms) {
		if r := c.Realms[name]; r != nil {
			claim(r.Database, "realms."+name+".database")
		}
	}
}

// Size is a byte count written with a binary unit: "65536KiB", "64MiB",
// "1GiB". A plain integer is a number of bytes.
type Size uint64

// ParseSize parses a Size.
func ParseSize(s string) (Size, error) {
	s = strings.TrimSpace(s)
	mult := uint64(1)
	for _, u := range []struct {
		suffix string
		mult   uint64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}} {
		if v, ok := strings.CutSuffix(s, u.suffix); ok {
			s, mult = strings.TrimSpace(v), u.mult
			break
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > (1<<63)/mult {
		return 0, fmt.Errorf("invalid size %q (use e.g. 64MiB)", s)
	}
	return Size(n * mult), nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (sz *Size) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: size must be a scalar such as 64MiB", n.Line)
	}
	v, err := ParseSize(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %v", n.Line, err)
	}
	*sz = v
	return nil
}
