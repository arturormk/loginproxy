// Command loginproxy runs the LoginProxy server.
package main

import (
	"context"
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

	"loginproxy/internal/admin"
	"loginproxy/internal/appapi"
	"loginproxy/internal/config"
	"loginproxy/internal/password"
	"loginproxy/internal/proxy"
	"loginproxy/internal/realm"
	"loginproxy/internal/session"
	"loginproxy/internal/unixsock"
	"loginproxy/internal/version"
)

func main() {
	configPath := flag.String("config", "/etc/loginproxy/loginproxy.yaml", "path to the configuration file")
	check := flag.Bool("check", false, "validate the configuration and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("loginproxy", version.Version)
		return
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *check {
		fmt.Println("configuration OK")
		return
	}

	logger := newLogger(os.Stderr, cfg.Logging)
	if err := run(cfg, logger); err != nil {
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

func run(cfg *config.Config, logger *slog.Logger) error {
	realms, err := openRealms(cfg, logger)
	if err != nil {
		return err
	}
	defer realms.Close()

	var sessions *session.Manager
	if len(cfg.SessionScopes) > 0 {
		var created bool
		sessions, created, err = session.Open(context.Background(), cfg.Sessions.Database,
			session.PoliciesFromConfig(cfg), logger)
		if err != nil {
			return fmt.Errorf("sessions database: %w", err)
		}
		defer sessions.Close()
		if created {
			logger.Info("created new sessions database", "database", cfg.Sessions.Database)
		}
	}

	bg, stopBackground := context.WithCancel(context.Background())
	defer stopBackground()
	if sessions != nil {
		go sessions.RunPurger(bg, sessionPurgeInterval, sessionRetention)
	}
	px := proxy.New(cfg, proxy.Deps{Realms: realms, Sessions: sessions, Logger: logger})
	go px.RunMaintenance(bg)

	ln, err := listen(&cfg.Server)
	if err != nil {
		return err
	}
	errLog := slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
	servers := []*http.Server{{
		Handler:           px,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.D(),
		IdleTimeout:       cfg.Server.IdleTimeout.D(),
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
		ErrorLog:          errLog,
		// No ReadTimeout or WriteTimeout: request and response bodies may
		// legitimately stream for a long time (BLUEPRINT §31).
	}}
	listeners := []net.Listener{ln}

	if a := cfg.Administration; a.Socket != "" {
		aln, err := unixsock.Listen(a.Socket, a.SocketFileMode)
		if err != nil {
			ln.Close()
			return fmt.Errorf("administration socket: %w", err)
		}
		listeners = append(listeners, aln)
		servers = append(servers, &http.Server{
			Handler:           admin.NewServer(realms, sessions, logger).SetApplications(cfg.Applications),
			ConnContext:       unixsock.ConnContext,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          errLog,
		})
		logger.Info("administrative API listening", "socket", a.Socket)
	} else {
		logger.Info("administrative API disabled (no administration.socket configured)")
	}

	if a := cfg.ApplicationAPI; a.Socket != "" {
		pln, err := unixsock.Listen(a.Socket, a.SocketFileMode)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return fmt.Errorf("application API socket: %w", err)
		}
		listeners = append(listeners, pln)
		servers = append(servers, &http.Server{
			Handler:           appapi.NewServer(realms, sessions, cfg.Applications, logger),
			ConnContext:       unixsock.ConnContext,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          errLog,
		})
		logger.Info("application API listening", "socket", a.Socket)
	}

	errc := make(chan error, len(servers))
	for i, srv := range servers {
		go func() { errc <- srv.Serve(listeners[i]) }()
	}
	logger.Info("loginproxy started", "version", version.Version,
		"listen", cfg.Server.ListenNetwork+":"+cfg.Server.ListenAddress,
		"routes", len(cfg.Routes), "realms", len(cfg.Realms), "session_scopes", len(cfg.SessionScopes))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	var serveErr error
	select {
	case sig := <-stop:
		logger.Info("shutting down", "signal", sig.String())
	case serveErr = <-errc:
		logger.Error("listener failed; shutting down", "err", serveErr)
	}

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

func openRealms(cfg *config.Config, logger *slog.Logger) (*realm.Manager, error) {
	hasher, err := password.NewHasher(cfg.PasswordHashing.Params, cfg.PasswordHashing.MaxConcurrent)
	if err != nil {
		return nil, err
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
		if fi, err := os.Stat(rc.Database); err == nil && fi.Mode().Perm()&0o077 != 0 {
			logger.Warn("realm database is accessible to other users; chmod 600 it",
				"realm", name, "database", rc.Database, "mode", fi.Mode().Perm().String())
		}
		realms = append(realms, realm.New(name, st, realm.Options{
			Usernames: realm.UsernamePolicy{MinLength: rc.Username.MinLength, MaxLength: rc.Username.MaxLength},
			Passwords: password.Policy{MinLength: rc.Password.MinLength, MaxLength: rc.Password.MaxLength},
			Hasher:    hasher,
			Logger:    logger,
		}))
	}
	return realm.NewManager(realms...), nil
}

func listen(s *config.Server) (net.Listener, error) {
	if s.ListenNetwork == "unix" {
		return unixsock.Listen(s.ListenAddress, s.SocketFileMode)
	}
	return net.Listen("tcp", s.ListenAddress)
}
