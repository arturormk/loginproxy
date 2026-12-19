package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

// Warnings returns settings that are valid but weaken security or are
// probably mistakes. They are printed by "loginproxy -check" and
// "loginproxyctl config check", and logged at start-up.
func (c *Config) Warnings() []string {
	var w problems
	for _, name := range sortedKeys(c.SessionScopes) {
		if sc := c.SessionScopes[name]; sc != nil && !sc.Cookie.IsSecure() {
			w.add("session_scopes.%s.cookie.secure: false sends session cookies over plain HTTP; use it only for development", name)
		}
	}
	usedScopes := map[string]bool{}
	registers := map[string]bool{} // realms with a register endpoint
	for _, name := range sortedKeys(c.Applications) {
		a := c.Applications[name]
		if a == nil || a.Authentication == AuthNone {
			continue
		}
		usedScopes[a.SessionScope] = true
		if a.Endpoints.Register != "" {
			registers[a.RealmName] = true
		}
		if r := c.Realms[a.RealmName]; r != nil && r.UsesTOTP() && a.Endpoints.Login != "" && a.Endpoints.MFASetup == "" {
			w.add("applications.%s.endpoints.mfa_setup: not set, so users of realm %q cannot enroll an authenticator through this application", name, a.RealmName)
		}
		if a.CrossOriginProtection == CrossOriginEndpoints {
			w.add("applications.%s.cross_origin_protection: endpoints leaves session-authenticated writes unchecked; the application must reject cross-site requests itself", name)
		}
	}
	for _, name := range sortedKeys(c.SessionScopes) {
		if !usedScopes[name] {
			w.add("session_scopes.%s: no application uses this scope", name)
		}
	}
	for _, name := range sortedKeys(c.Realms) {
		if r := c.Realms[name]; r != nil && r.Registration == RegistrationInvitation && !registers[name] {
			w.add("realms.%s.registration: invitation, but no application of the realm has a register endpoint", name)
		}
	}
	for _, id := range sortedKeys(c.Routes) {
		r := c.Routes[id]
		if r == nil || r.Target == nil || r.Target.Network != "tcp" || r.Target.URL.Scheme != "http" {
			continue
		}
		if !isLocalHost(r.Target.URL.Hostname()) {
			w.add("routes.%s.upstream: identity headers travel unencrypted to %s; use a Unix socket, a loopback address or https",
				id, r.Target.URL.Host)
		}
	}
	for _, pfx := range c.Server.IngressPrefixes {
		if (pfx.Addr().Is4() && pfx.Bits() < 24) || (pfx.Addr().Is6() && pfx.Bits() < 64) {
			w.add("server.trusted_ingress: %s trusts many addresses; every host in it can assert routes and client addresses", pfx)
		}
	}
	if c.Metrics.ListenNetwork == "tcp" && !c.Metrics.Loopback {
		w.add("metrics.listen: metrics and health are served without authentication on %s", c.Metrics.Listen)
	}
	return w
}

func isLocalHost(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// CheckFiles inspects the files and directories the configuration names,
// as the user LoginProxy runs as, before anything is created. errs are
// conditions under which LoginProxy must not start: another user could
// change its configuration or replace its databases. warnings are weaker
// permissions worth fixing.
func (c *Config) CheckFiles(configPath string) (errs, warnings []string) {
	var e, w problems
	uid := os.Geteuid()

	if fi, err := os.Stat(configPath); err == nil {
		mode := fi.Mode().Perm()
		switch {
		case mode&0o002 != 0:
			e.add("%s: the configuration is writable by every user (mode %04o)", configPath, mode)
		case mode&0o020 != 0:
			w.add("%s: the configuration is writable by its group (mode %04o)", configPath, mode)
		}
		if owner(fi) == uid && uid != 0 {
			w.add("%s: the configuration is owned by the service's own user, which could rewrite it; make root its owner", configPath)
		}
	}
	checkDir(&e, filepath.Dir(configPath), "configuration")

	dirs := map[string]string{} // directory -> what lives there
	addDir := func(d, what string) {
		if _, ok := dirs[d]; !ok {
			dirs[d] = what
		}
	}
	files := map[string]string{}
	for _, name := range sortedKeys(c.Realms) {
		if r := c.Realms[name]; r != nil && r.Database != "" {
			files[r.Database] = "realm database"
			addDir(filepath.Dir(r.Database), "database")
		}
	}
	if c.Sessions.Database != "" {
		files[c.Sessions.Database] = "sessions database"
		addDir(filepath.Dir(c.Sessions.Database), "database")
	}
	if c.Audit.File != "" {
		files[c.Audit.File] = "audit log"
		addDir(filepath.Dir(c.Audit.File), "audit log")
	}
	if c.Backups.Directory != "" {
		addDir(filepath.Dir(c.Backups.Directory), "backup")
		if fi, err := os.Stat(c.Backups.Directory); err == nil && fi.Mode().Perm()&0o077 != 0 {
			w.add("%s: the backup directory is accessible to other users (mode %04o); chmod 700 it",
				c.Backups.Directory, fi.Mode().Perm())
		}
	}
	for _, sock := range []string{c.Server.ListenAddress, c.Administration.Socket, c.ApplicationAPI.Socket, c.Metrics.ListenAddress} {
		if filepath.IsAbs(sock) {
			addDir(filepath.Dir(sock), "socket")
		}
	}
	if k := c.MFA.KeyFile; k != "" {
		checkDir(&e, filepath.Dir(k), "MFA key")
		if fi, err := os.Stat(k); err == nil {
			switch mode := fi.Mode().Perm(); {
			case mode&0o004 != 0:
				e.add("%s: the MFA key is readable by every user (mode %04o); chmod 600 it", k, mode)
			case mode&0o070 != 0:
				w.add("%s: the MFA key is accessible to its group (mode %04o); chmod 600 it", k, mode)
			}
		}
	}
	for _, d := range sortedKeys(dirs) {
		checkDir(&e, d, dirs[d])
	}
	for _, f := range sortedKeys(files) {
		if fi, err := os.Stat(f); err == nil && fi.Mode().Perm()&0o077 != 0 {
			w.add("%s: the %s is accessible to other users (mode %04o); chmod 600 it", f, files[f], fi.Mode().Perm())
		}
	}
	return e, w
}

// checkDir refuses a directory, or any of its ancestors, that other users
// could write to without the sticky bit: they could replace what it holds.
func checkDir(e *problems, dir, what string) {
	for d := dir; ; d = filepath.Dir(d) {
		fi, err := os.Stat(d)
		switch {
		case errors.Is(err, os.ErrNotExist):
			// Created later with private permissions.
		case err != nil:
			e.add("%s: %v", d, err)
			return
		case fi.Mode()&0o002 != 0 && fi.Mode()&os.ModeSticky == 0:
			e.add("%s: the %s directory %s is writable by every user", dir, what, describe(d, dir))
			return
		}
		if parent := filepath.Dir(d); parent == d {
			return
		}
	}
}

func describe(d, dir string) string {
	if d == dir {
		return "itself"
	}
	return fmt.Sprintf("ancestor %s", d)
}

func owner(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}
