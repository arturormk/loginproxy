// Command loginproxyctl administers LoginProxy.
//
// Milestone 1 provides configuration checking only. User, realm, session,
// token and invitation commands arrive with the corresponding milestones and
// will use the administrative API (BLUEPRINT §26-27).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"loginproxy/internal/config"
	"loginproxy/internal/version"
)

const usage = `usage: loginproxyctl <command> [arguments]

commands:
  config check [--config PATH] [--json]   validate a configuration file
  version                                  print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, "loginproxyctl", version.Version)
		return 0
	case "config":
		if len(args) > 1 && args[1] == "check" {
			return configCheck(args[2:], stdout, stderr)
		}
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprint(stderr, usage)
	return 2
}

func configCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "/etc/loginproxy/loginproxy.yaml", "configuration file")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*path)
	if *asJSON {
		out := map[string]interface{}{"valid": err == nil}
		if err != nil {
			if ve, ok := asValidationError(err); ok {
				out["problems"] = ve.Problems
			} else {
				out["problems"] = []string{err.Error()}
			}
		} else {
			out["routes"] = routeSummary(cfg)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		if err != nil {
			return 1
		}
		return 0
	}

	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "configuration OK: listening on %s:%s\n", cfg.Server.ListenNetwork, cfg.Server.ListenAddress)
	for _, r := range routeSummary(cfg) {
		fmt.Fprintf(stdout, "  route %-20s application %-20s -> %s\n", r["route"], r["application"], r["upstream"])
	}
	return 0
}

func routeSummary(cfg *config.Config) []map[string]string {
	ids := make([]string, 0, len(cfg.Routes))
	for id := range cfg.Routes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		r := cfg.Routes[id]
		out = append(out, map[string]string{
			"route":       id,
			"application": r.Application,
			"upstream":    r.Upstream,
		})
	}
	return out
}

func asValidationError(err error) (*config.ValidationError, bool) {
	var ve *config.ValidationError
	ok := errors.As(err, &ve)
	return ve, ok
}
