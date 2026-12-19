// Command loginproxy runs the LoginProxy server.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/appapi"
	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/metrics"
	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/proxy"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/sdnotify"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/unixsock"
	"github.com/arturormk/loginproxy/internal/version"
)

func main() {
	configPath := flag.String("config", "/etc/loginproxy/loginproxy.yaml", "path to the configuration file")
	check := flag.Bool("check", false, "validate the configuration and the permissions of its files, and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("loginproxy", version.Version)
		return
	}

	data, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", *configPath, err)
		os.Exit(1)
	}
	warnings := cfg.Warnings()
	fileErrs, fileWarnings := cfg.CheckFiles(*configPath)
	warnings = append(warnings, fileWarnings...)

	if *check {
		for _, w := range warnings {
			fmt.Fprintln(os.Stderr, "warning:", w)
		}
		for _, e := range fileErrs {
			fmt.Fprintln(os.Stderr, "error:", e)
		}
		if len(fileErrs) > 0 {
			os.Exit(1)
		}
		fmt.Println("configuration OK")
		return
	}

	// LoginProxy needs no privileges; running as root would put every
	// database and socket in reach of a compromise.
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "loginproxy: refusing to run as root; run it as an unprivileged user such as loginproxy")
		os.Exit(1)
	}

	logger := newLogger(os.Stderr, cfg.Logging)
	for _, w := range warnings {
		logger.Warn("configuration warning", "problem", w)
	}
	if len(fileErrs) > 0 {
		for _, e := range fileErrs {
			logger.Error("unsafe file permissions", "problem", e)
		}
		os.Exit(1)
	}
	sum := sha256.Sum256(data)
	if err := run(cfg, logger, hex.EncodeToString(sum[:])); err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// Records of ended sessions are kept this long for auditing (visible with
// "loginproxyctl session list --all"), then purged.
const (
	sessionRetention     = 7 * 24 * time.Hour
	sessionPurgeInterval = time.Hour
)

func newLogger(w io.Writer, l config.Logging) *slog.Logger {
	opts := &slog.HandlerOptions{Level: l.SlogLevel}
	if l.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// openAudit returns the audit log: a JSON-lines file when one is
// configured (with the file, to reopen after rotation), else records in
// the service log's format on stderr.
func openAudit(cfg *config.Config) (*audit.Logger, *audit.File, error) {
	if cfg.Audit.File == "" {
		return audit.New(os.Stderr, cfg.Logging.Format == "json", cfg.Audit.ClientAddress), nil, nil
	}
	f, err := audit.OpenFile(cfg.Audit.File)
	if err != nil {
		return nil, nil, fmt.Errorf("audit file: %w", err)
	}
	return audit.New(f, true, cfg.Audit.ClientAddress), f, nil
}

func run(cfg *config.Config, logger *slog.Logger, configSHA256 string) error {
	started := time.Now()
	reg := metrics.NewRegistry()
	metrics.RegisterProcess(reg, version.Version, started)

	aud, auditFile, err := openAudit(cfg)
	if err != nil {
		return err
	}
	if auditFile != nil {
		defer auditFile.Close()
	}
	aud.CountInto(reg)

	realms, err := openRealms(cfg, logger)
	if err != nil {
		aud.Log(context.Background(), "service.failure", audit.Error, "step", "open realm databases")
		return err
	}
	defer realms.Close()

	var sessions *session.Manager
	if len(cfg.SessionScopes) > 0 {
		var created bool
		sessions, created, err = session.Open(context.Background(), cfg.Sessions.Database,
			session.PoliciesFromConfig(cfg), logger)
		if err != nil {
			aud.Log(context.Background(), "service.failure", audit.Error, "step", "open sessions database")
			return fmt.Errorf("sessions database: %w", err)
		}
		defer sessions.Close()
		if created {
			logger.Info("created new sessions database", "database", cfg.Sessions.Database)
		}
	}
	checks := readinessChecks(realms, sessions)
	registerStoreMetrics(reg, realms, sessions)

	bg, stopBackground := context.WithCancel(context.Background())
	defer stopBackground()
	if sessions != nil {
		go sessions.RunPurger(bg, sessionPurgeInterval, sessionRetention)
	}
	px := proxy.New(cfg, proxy.Deps{Realms: realms, Sessions: sessions, Logger: logger, Audit: aud, Metrics: reg})
	go px.RunMaintenance(bg)

	apiRequests := reg.NewCounter("loginproxy_api_requests_total",
		"Requests to the administrative and application APIs, by API and response status class.", "api", "class")
	errLog := slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
	var (
		servers   []*http.Server
		listeners []net.Listener
	)
	closeListeners := func() {
		for _, l := range listeners {
			l.Close()
		}
	}
	addServer := func(ln net.Listener, srv *http.Server) {
		srv.ErrorLog = errLog
		listeners = append(listeners, ln)
		servers = append(servers, srv)
	}
	localServer := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:           h,
			ConnContext:       unixsock.ConnContext,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}

	ln, err := listen(cfg.Server.ListenNetwork, cfg.Server.ListenAddress, cfg.Server.SocketFileMode)
	if err != nil {
		return err
	}
	addServer(ln, &http.Server{
		Handler:           px,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.D(),
		IdleTimeout:       cfg.Server.IdleTimeout.D(),
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
		// No ReadTimeout or WriteTimeout: request and response bodies may
		// legitimately stream for a long time (BLUEPRINT §31).
	})

	if a := cfg.Administration; a.Socket != "" {
		aln, err := unixsock.Listen(a.Socket, a.SocketFileMode)
		if err != nil {
			closeListeners()
			return fmt.Errorf("administration socket: %w", err)
		}
		h := admin.NewServer(realms, sessions, logger).SetApplications(cfg.Applications).
			SetAudit(aud).SetBackupDirectory(cfg.Backups.Directory)
		addServer(aln, localServer(metrics.CountRequests(apiRequests, "admin", h)))
		logger.Info("administrative API listening", "socket", a.Socket)
	} else {
		logger.Info("administrative API disabled (no administration.socket configured)")
	}

	if a := cfg.ApplicationAPI; a.Socket != "" {
		pln, err := unixsock.Listen(a.Socket, a.SocketFileMode)
		if err != nil {
			closeListeners()
			return fmt.Errorf("application API socket: %w", err)
		}
		h := appapi.NewServer(realms, sessions, cfg.Applications, logger).SetAudit(aud)
		addServer(pln, localServer(metrics.CountRequests(apiRequests, "application", h)))
		logger.Info("application API listening", "socket", a.Socket)
	}

	if m := cfg.Metrics; m.Listen != "" {
		mln, err := listen(m.ListenNetwork, m.ListenAddress, m.SocketFileMode)
		if err != nil {
			closeListeners()
			return fmt.Errorf("metrics listener: %w", err)
		}
		addServer(mln, localServer(metrics.Handler(reg, checks)))
		logger.Info("metrics and health checks listening", "listen", m.Listen)
	}

	errc := make(chan error, len(servers))
	for i, srv := range servers {
		go func() { errc <- srv.Serve(listeners[i]) }()
	}
	logger.Info("loginproxy started", "version", version.Version,
		"listen", cfg.Server.ListenNetwork+":"+cfg.Server.ListenAddress,
		"routes", len(cfg.Routes), "realms", len(cfg.Realms), "session_scopes", len(cfg.SessionScopes))
	aud.Log(context.Background(), "service.start", audit.Success, "version", version.Version,
		"config_sha256", configSHA256, "pid", os.Getpid())
	if _, err := sdnotify.Notify("READY=1\nSTATUS=serving"); err != nil {
		logger.Warn("could not notify systemd of readiness", "err", err)
	}
	if iv := sdnotify.WatchdogInterval(); iv > 0 {
		go watchdog(bg, iv, checks, logger)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	var serveErr error
	reason := ""
wait:
	for {
		select {
		case sig := <-stop:
			reason = sig.String()
			logger.Info("shutting down", "signal", reason)
			break wait
		case serveErr = <-errc:
			reason = "listener failed"
			logger.Error("listener failed; shutting down", "err", serveErr)
			break wait
		case <-hup:
			// SIGHUP reopens the audit file after rotation. The
			// configuration is only read at start: restart to change it.
			if auditFile == nil {
				logger.Info("SIGHUP: no audit file to reopen; restart to apply configuration changes")
				continue
			}
			if err := auditFile.Reopen(); err != nil {
				logger.Error("could not reopen the audit file; still writing to the old one", "err", err)
			} else {
				logger.Info("reopened the audit file", "file", cfg.Audit.File)
			}
		}
	}
	_, _ = sdnotify.Notify("STOPPING=1\nSTATUS=shutting down")
	aud.Log(context.Background(), "service.stop", audit.Success, "reason", reason)

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout.D())
	defer cancel()
	var errs []error
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		errs = append(errs, serveErr)
	}
	for _, srv := range servers {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("shutdown: %w", err))
		}
	}
	logger.Info("stopped")
	return errors.Join(errs...)
}

// readinessChecks read every database. They back /ready and the systemd
// watchdog.
func readinessChecks(realms *realm.Manager, sessions *session.Manager) []metrics.Check {
	var checks []metrics.Check
	for _, name := range realms.Names() {
		rl, _ := realms.Get(name)
		checks = append(checks, metrics.Check{Name: "realm " + name, Check: rl.Ping})
	}
	if sessions != nil {
		checks = append(checks, metrics.Check{Name: "sessions", Check: sessions.Ping})
	}
	return checks
}

// registerStoreMetrics adds gauges read from the databases at each scrape.
func registerStoreMetrics(reg *metrics.Registry, realms *realm.Manager, sessions *session.Manager) {
	reg.NewCollected("loginproxy_accounts", "Accounts by realm and status.", []string{"realm", "status"},
		func() []metrics.Sample {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var out []metrics.Sample
			for _, name := range realms.Names() {
				rl, _ := realms.Get(name)
				total, active, err := rl.Counts(ctx)
				if err != nil {
					continue
				}
				out = append(out,
					metrics.Sample{Labels: []string{name, "active"}, Value: float64(active)},
					metrics.Sample{Labels: []string{name, "disabled"}, Value: float64(total - active)})
			}
			return out
		})
	if sessions == nil {
		return
	}
	counts := func() map[string]session.ScopeCounts {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := sessions.Counts(ctx)
		if err != nil {
			return nil
		}
		return c
	}
	reg.NewCollected("loginproxy_sessions_active", "Live browser sessions by session scope.", []string{"scope"},
		func() []metrics.Sample {
			var out []metrics.Sample
			for scope, c := range counts() {
				out = append(out, metrics.Sample{Labels: []string{scope}, Value: float64(c.Sessions)})
			}
			return out
		})
	reg.NewCollected("loginproxy_access_tokens_active", "Usable access tokens by session scope.", []string{"scope"},
		func() []metrics.Sample {
			var out []metrics.Sample
			for scope, c := range counts() {
				out = append(out, metrics.Sample{Labels: []string{scope}, Value: float64(c.Tokens)})
			}
			return out
		})
}

// watchdog tells systemd the service is alive while its databases answer.
// If they stop answering for the whole WatchdogSec, systemd restarts it.
func watchdog(ctx context.Context, interval time.Duration, checks []metrics.Check, logger *slog.Logger) {
	t := time.NewTicker(interval / 2)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if failed := metrics.Ready(ctx, checks, interval/4); len(failed) > 0 {
				for name, err := range failed {
					logger.Error("readiness check failed; withholding the watchdog keep-alive", "check", name, "err", err)
				}
				continue
			}
			if _, err := sdnotify.Notify("WATCHDOG=1"); err != nil {
				logger.Warn("watchdog notification failed", "err", err)
			}
		}
	}
}

func openRealms(cfg *config.Config, logger *slog.Logger) (*realm.Manager, error) {
	hasher, err := password.NewHasher(cfg.PasswordHashing.Params, cfg.PasswordHashing.MaxConcurrent)
	if err != nil {
		return nil, err
	}
	// The MFA key is read once, before any realm opens, so that a missing
	// or malformed key stops start-up instead of failing logins later.
	var mfaKey *mfakey.Key
	if cfg.MFA.KeyFile != "" {
		if mfaKey, err = mfakey.Load(cfg.MFA.KeyFile); err != nil {
			return nil, fmt.Errorf("mfa.key_file: %w", err)
		}
	}
	ctx := context.Background()
	var realms []*realm.Realm
	closeAll := func() {
		for _, r := range realms {
			r.Close()
		}
	}
	for name, rc := range cfg.Realms {
		st, created, err := realm.OpenStore(ctx, name, rc.Database)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("realm %s: %w", name, err)
		}
		if created {
			logger.Warn("created new, empty realm database", "realm", name, "database", rc.Database)
		}
		var mfa *realm.MFAOptions
		if rc.UsesTOTP() {
			mfa = &realm.MFAOptions{Key: mfaKey, Issuer: rc.TOTP.Issuer, EnrollmentWindow: rc.TOTP.EnrollmentWindow.D(),
				CodeOnly: rc.Authentication == config.AuthTOTP}
		}
		realms = append(realms, realm.New(name, st, realm.Options{
			Usernames: realm.UsernamePolicy{MinLength: rc.Username.MinLength, MaxLength: rc.Username.MaxLength},
			Passwords: password.Policy{MinLength: rc.Password.MinLength, MaxLength: rc.Password.MaxLength},
			Hasher:    hasher,
			Logger:    logger,
			MFA:       mfa,
			Passkeys:  realm.PasskeyOptions{Enabled: rc.Passkeys.Enabled, Passwordless: rc.Passkeys.Passwordless},
		}))
	}
	return realm.NewManager(realms...), nil
}

func listen(network, address string, mode os.FileMode) (net.Listener, error) {
	if network == "unix" {
		return unixsock.Listen(address, mode)
	}
	return net.Listen("tcp", address)
}
