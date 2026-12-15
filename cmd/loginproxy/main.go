// Command loginproxy runs the LoginProxy server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"loginproxy/internal/config"
	"loginproxy/internal/proxy"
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

	logger := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatal(err)
	}
	if *check {
		fmt.Println("configuration OK")
		return
	}

	if err := run(cfg, logger); err != nil {
		logger.Fatal(err)
	}
}

func run(cfg *config.Config, logger *log.Logger) error {
	ln, err := listen(&cfg.Server)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Handler:           proxy.New(cfg, logger),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.D(),
		IdleTimeout:       cfg.Server.IdleTimeout.D(),
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
		ErrorLog:          logger,
		// No ReadTimeout or WriteTimeout: request and response bodies may
		// legitimately stream for a long time (BLUEPRINT §31).
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() {
		sig := <-stop
		logger.Printf("received %v, shutting down", sig)
		ctx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout.D())
		defer cancel()
		done <- srv.Shutdown(ctx)
	}()

	logger.Printf("loginproxy %s listening on %s:%s with %d routes",
		version.Version, cfg.Server.ListenNetwork, cfg.Server.ListenAddress, len(cfg.Routes))
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	if err := <-done; err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	logger.Print("stopped")
	return nil
}

func listen(s *config.Server) (net.Listener, error) {
	if s.ListenNetwork != "unix" {
		return net.Listen("tcp", s.ListenAddress)
	}

	// Remove a stale socket left by an earlier run, but never anything that
	// is not a socket.
	if fi, err := os.Lstat(s.ListenAddress); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", s.ListenAddress)
		}
		if err := os.Remove(s.ListenAddress); err != nil {
			return nil, err
		}
	}

	// Create the socket with no permissions for others from the start, then
	// apply the configured mode. Nothing else runs yet, so changing the
	// process umask briefly is safe.
	old := syscall.Umask(0177)
	ln, err := net.Listen("unix", s.ListenAddress)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(s.ListenAddress, s.SocketFileMode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}
