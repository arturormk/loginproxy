// Command loginproxyctl administers LoginProxy (BLUEPRINT §26).
//
// Except for "config check", commands talk to a running LoginProxy through
// its administrative API socket, so that every change goes through the same
// service layer as request processing.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/version"
)

const defaultSocket = "/run/loginproxy/admin.sock"

const usage = `usage: loginproxyctl <command> [flags] [arguments]

commands:
  status                                   show server version and realms
  realm list                               list realms with account counts
  user list    --realm R                   list accounts
  user show    --realm R (NAME | --id ID)  show one account
  user create  --realm R NAME              create an account (prompts for a password)
               [--no-password | --password-stdin | --service]
                                           --service: a service account, which has
                                           no password and uses access tokens
  user passwd  --realm R (NAME | --id ID)  set a new password
               [--password-stdin]
  user rename  --realm R (NAME | --id ID) NEWNAME
  user enable  --realm R (NAME | --id ID)
  user disable --realm R (NAME | --id ID)
  user delete  --realm R (NAME | --id ID) [--yes]
  user mfa status --realm R (NAME | --id ID)
                                           show the account's authenticator,
                                           passkeys, recovery codes and lockout
  user mfa reset  --realm R (NAME | --id ID) [--invitation] [--expires 7d]
                                           delete the authenticator, passkeys and
                                           recovery codes, end the sessions; the user
                                           enrolls again; --invitation (implied in
                                           totp realms) prints an enrollment
                                           invitation on stdout, once
  user mfa invite --realm R (NAME | --id ID) [--expires 7d]
                                           print an enrollment invitation on
                                           stdout, once
  user mfa open   --realm R (NAME | --id ID | --all) [--within 7d]
                                           reopen enrollment through the password,
                                           with a deadline if --within is given
  user mfa unlock --realm R (NAME | --id ID)
                                           clear the failed-code lockout
  user passkey list   --realm R (NAME | --id ID)
  user passkey remove --realm R (NAME | --id ID) PASSKEY_ID
                                           remove a passkey and end the
                                           account's sessions
  session list [--realm R [NAME | --id ID]] [--all]
                                           list active sessions (--all: also
                                           ended ones not yet purged)
  session show ID                          show one session
  session revoke ID                        end one session
  session revoke-all --realm R (NAME | --id ID)
                                           end every session of an account
  token create --realm R --scope S (NAME | --id ID)
               [--name LABEL] [--expires 90d|never] [--app APP]...
                                           issue an access token; only the secret
                                           is printed on stdout, once
  token list   [--realm R [NAME | --id ID]] [--all]
  token show   ID
  token revoke ID
  token revoke-all --realm R (NAME | --id ID)
  key add    --realm R (NAME | --id ID) [--name LABEL] [FILE | -]
                                           register an SSH public key (one line,
                                           from FILE or stdin) for a service
                                           account's key logins
  key list   --realm R (NAME | --id ID)
  key remove --realm R (NAME | --id ID) KEY_ID|FINGERPRINT
                                           remove a key and revoke the access
                                           tokens obtained with it
  invitation create --realm R [--app APP] [--expires 7d] [--uses N] [--name LABEL]
                                           create a registration invitation; only
                                           the token is printed on stdout, once
  invitation list   --realm R [--app APP] [--all]
  invitation show   --realm R ID
  invitation revoke --realm R ID
  app list                                 list applications and their capabilities
  app key create APP [--name LABEL]        issue an application API key; only the
                                           key is printed on stdout, once
  app key list [APP] [--all]
  app key revoke ID
  backup create [--keep N]                 back up every database into the
                                           server's backup directory; --keep N
                                           then deletes all but the newest N
  backup list                              list backups
  backup verify DIR                        check a backup's files, checksums,
                                           integrity and schema versions (offline)
  mfa keygen FILE                          create the key that protects TOTP secrets
                                           and recovery codes (mode 0600); never
                                           overwrites an existing file
  config check [--config PATH]             validate a configuration file
  version                                  print the version

common flags:
  --socket PATH   administrative API socket (default $LOGINPROXY_ADMIN_SOCKET
                  or ` + defaultSocket + `)
  --json          machine-readable output
`

// env abstracts the process environment so commands can be tested.
type env struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
	// terminal reports whether stdin is an interactive terminal.
	terminal func() bool
	// readSecret prompts on stderr and reads a line without echo.
	readSecret func(prompt string) (string, error)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fd := int(os.Stdin.Fd())
	e := &env{
		stdin:    os.Stdin,
		stdout:   os.Stdout,
		stderr:   os.Stderr,
		getenv:   os.Getenv,
		terminal: func() bool { return term.IsTerminal(fd) },
		readSecret: func(prompt string) (string, error) {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(fd)
			fmt.Fprintln(os.Stderr)
			return string(b), err
		},
	}
	os.Exit(run(ctx, os.Args[1:], e))
}

// errUsage marks errors that should print the usage text.
var errUsage = errors.New("usage")

func run(ctx context.Context, args []string, e *env) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "help", "-h", "--help":
		fmt.Fprint(e.stdout, usage)
		return 0
	case "version":
		fmt.Fprintln(e.stdout, "loginproxyctl", version.Version)
		return 0
	case "config":
		if len(rest) > 0 && rest[0] == "check" {
			return configCheck(rest[1:], e)
		}
		err = errUsage
	case "mfa":
		if len(rest) == 2 && rest[0] == "keygen" {
			err = mfaKeygen(rest[1], e)
		} else {
			err = errUsage
		}
	case "status":
		err = statusCmd(ctx, rest, e)
	case "realm":
		if len(rest) > 0 && rest[0] == "list" {
			err = realmList(ctx, rest[1:], e)
		} else {
			err = errUsage
		}
	case "user":
		if len(rest) == 0 {
			err = errUsage
			break
		}
		err = userCmd(ctx, rest[0], rest[1:], e)
	case "session":
		if len(rest) == 0 {
			err = errUsage
			break
		}
		err = sessionCmd(ctx, rest[0], rest[1:], e)
	case "token":
		if len(rest) == 0 {
			err = errUsage
			break
		}
		err = tokenCmd(ctx, rest[0], rest[1:], e)
	case "key":
		if len(rest) == 0 {
			err = errUsage
			break
		}
		err = keyCmd(ctx, rest[0], rest[1:], e)
	case "invitation":
		if len(rest) == 0 {
			err = errUsage
			break
		}
		err = invitationCmd(ctx, rest[0], rest[1:], e)
	case "app":
		err = appCmd(ctx, rest, e)
	case "backup":
		if len(rest) == 0 {
			err = errUsage
			break
		}
		err = backupCmd(ctx, rest[0], rest[1:], e)
	default:
		err = errUsage
	}

	var ae *admin.APIError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(e.stderr, usage)
		return 2
	case errors.As(err, &ae):
		fmt.Fprintf(e.stderr, "loginproxyctl: %s\n", ae.Message)
		return 1
	default:
		fmt.Fprintf(e.stderr, "loginproxyctl: %v\n", err)
		return 1
	}
}

// opts holds the flags shared by API commands.
type opts struct {
	fs            *flag.FlagSet
	socket        string
	json          bool
	realm         string
	id            string
	noPassword    bool
	passwordStdin bool
	yes           bool
	all           bool
	service       bool
	args          []string
}

// parse parses flags that may appear before, between or after positional
// arguments, which the flag package does not support on its own.
func parse(name string, args []string, e *env, define func(*opts)) (*opts, error) {
	o := &opts{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	o.fs.SetOutput(io.Discard)
	sock := e.getenv("LOGINPROXY_ADMIN_SOCKET")
	if sock == "" {
		sock = defaultSocket
	}
	o.fs.StringVar(&o.socket, "socket", sock, "")
	o.fs.BoolVar(&o.json, "json", false, "")
	if define != nil {
		define(o)
	}
	for {
		if err := o.fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		args = o.fs.Args()
		if len(args) == 0 {
			break
		}
		if args[0] == "--" {
			o.args = append(o.args, args[1:]...)
			break
		}
		o.args = append(o.args, args[0])
		args = args[1:]
	}
	return o, nil
}

func (o *opts) client() *admin.Client { return admin.NewClient(o.socket) }

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func statusCmd(ctx context.Context, args []string, e *env) error {
	o, err := parse("status", args, e, nil)
	if err != nil {
		return err
	}
	if len(o.args) != 0 {
		return errUsage
	}
	st, err := o.client().Status(ctx)
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(e.stdout, st)
	}
	fmt.Fprintf(e.stdout, "loginproxy %s\nrealms: %s\n", st.Version, strings.Join(st.Realms, ", "))
	return nil
}

func realmList(ctx context.Context, args []string, e *env) error {
	o, err := parse("realm list", args, e, nil)
	if err != nil {
		return err
	}
	if len(o.args) != 0 {
		return errUsage
	}
	realms, err := o.client().Realms(ctx)
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(e.stdout, map[string]any{"realms": realms})
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "REALM\tUSERS\tACTIVE")
	for _, r := range realms {
		fmt.Fprintf(tw, "%s\t%d\t%d\n", r.Name, r.Users, r.ActiveUsers)
	}
	return tw.Flush()
}

func userCmd(ctx context.Context, sub string, args []string, e *env) error {
	if sub == "mfa" {
		return userMFACmd(ctx, args, e)
	}
	if sub == "passkey" {
		return userPasskeyCmd(ctx, args, e)
	}
	o, err := parse("user "+sub, args, e, func(o *opts) {
		o.fs.StringVar(&o.realm, "realm", "", "")
		switch sub {
		case "show", "passwd", "rename", "enable", "disable", "delete":
			o.fs.StringVar(&o.id, "id", "", "")
		}
		switch sub {
		case "create":
			o.fs.BoolVar(&o.noPassword, "no-password", false, "")
			o.fs.BoolVar(&o.passwordStdin, "password-stdin", false, "")
			o.fs.BoolVar(&o.service, "service", false, "")
		case "passwd":
			o.fs.BoolVar(&o.passwordStdin, "password-stdin", false, "")
		case "delete":
			o.fs.BoolVar(&o.yes, "yes", false, "")
		}
	})
	if err != nil {
		return err
	}
	if o.realm == "" {
		return fmt.Errorf("user %s: --realm is required", sub)
	}
	c := o.client()

	switch sub {
	case "list":
		if len(o.args) != 0 {
			return errUsage
		}
		users, err := c.Users(ctx, o.realm)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"realm": o.realm, "users": users})
		}
		return printUsers(e.stdout, o.realm, users)

	case "create":
		if len(o.args) != 1 || (o.noPassword && o.passwordStdin) || (o.service && (o.noPassword || o.passwordStdin)) {
			return errUsage
		}
		if o.service {
			u, err := c.CreateServiceAccount(ctx, o.realm, o.args[0])
			if err != nil {
				return err
			}
			return report(e, o, u, "created service account %s (%s)\n", u.Username, u.ID)
		}
		var pw *string
		if !o.noPassword {
			p, err := readNewPassword(e, o.passwordStdin)
			if err != nil {
				return err
			}
			pw = &p
		}
		u, err := c.CreateUser(ctx, o.realm, o.args[0], pw)
		if err != nil {
			return err
		}
		return report(e, o, u, "created user %s (%s)\n", u.Username, u.ID)
	}

	// The remaining commands act on one existing user.
	rest := o.args
	var u admin.User
	switch {
	case o.id != "":
		u, err = c.User(ctx, o.realm, o.id)
	case len(rest) > 0:
		u, err = c.UserByName(ctx, o.realm, rest[0])
		rest = rest[1:]
	default:
		return errUsage
	}
	if err != nil {
		return err
	}

	switch sub {
	case "show":
		if len(rest) != 0 {
			return errUsage
		}
		if o.json {
			return printJSON(e.stdout, u)
		}
		return printUser(e.stdout, o.realm, u)

	case "passwd":
		if len(rest) != 0 {
			return errUsage
		}
		pw, err := readNewPassword(e, o.passwordStdin)
		if err != nil {
			return err
		}
		u, err = c.SetPassword(ctx, o.realm, u.ID, pw)
		if err != nil {
			return err
		}
		return report(e, o, u, "password set for %s (%s); all of its sessions were ended\n", u.Username, u.ID)

	case "rename":
		if len(rest) != 1 {
			return errUsage
		}
		old := u.Username
		u, err = c.Rename(ctx, o.realm, u.ID, rest[0])
		if err != nil {
			return err
		}
		return report(e, o, u, "renamed %s to %s (%s)\n", old, u.Username, u.ID)

	case "enable", "disable":
		if len(rest) != 0 {
			return errUsage
		}
		st := realm.StatusActive
		if sub == "disable" {
			st = realm.StatusDisabled
		}
		u, err = c.SetStatus(ctx, o.realm, u.ID, st)
		if err != nil {
			return err
		}
		if st == realm.StatusDisabled {
			return report(e, o, u, "%s (%s) is now disabled; all of its sessions and access tokens were ended\n", u.Username, u.ID)
		}
		return report(e, o, u, "%s (%s) is now %s\n", u.Username, u.ID, u.Status)

	case "delete":
		if len(rest) != 0 {
			return errUsage
		}
		if !o.yes {
			if err := confirmDelete(e, u); err != nil {
				return err
			}
		}
		if err := c.DeleteUser(ctx, o.realm, u.ID); err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"deleted": u.ID})
		}
		fmt.Fprintf(e.stdout, "deleted %s (%s)\n", u.Username, u.ID)
		return nil
	}
	return errUsage
}

func report(e *env, o *opts, u admin.User, format string, args ...any) error {
	if o.json {
		return printJSON(e.stdout, u)
	}
	_, err := fmt.Fprintf(e.stdout, format, args...)
	return err
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func printUsers(w io.Writer, realmName string, users []admin.User) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tID\tKIND\tSTATUS\tPASSWORD\tSESSIONS\tTOKENS\tCREATED\tLAST LOGIN")
	for _, u := range users {
		pw := "set"
		if !u.HasPassword {
			pw = "none"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n",
			u.Username, u.ID, u.Kind, u.Status, pw, u.ActiveSessions, u.ActiveTokens, fmtTime(&u.CreatedAt), fmtTime(u.LastLoginAt))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d users in realm %s\n", len(users), realmName)
	return err
}

func printUser(w io.Writer, realmName string, u admin.User) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	pw := "set (changed " + fmtTime(u.PasswordChangedAt) + ")"
	switch {
	case u.Kind == realm.KindService:
		pw = "none (service account: access tokens only)"
	case !u.HasPassword:
		pw = "none (cannot log in)"
	}
	fmt.Fprintf(tw, "username:\t%s\n", u.Username)
	fmt.Fprintf(tw, "id:\t%s\n", u.ID)
	fmt.Fprintf(tw, "kind:\t%s\n", u.Kind)
	fmt.Fprintf(tw, "realm:\t%s\n", realmName)
	fmt.Fprintf(tw, "status:\t%s\n", u.Status)
	fmt.Fprintf(tw, "password:\t%s\n", pw)
	fmt.Fprintf(tw, "created:\t%s\n", fmtTime(&u.CreatedAt))
	fmt.Fprintf(tw, "updated:\t%s\n", fmtTime(&u.UpdatedAt))
	fmt.Fprintf(tw, "last login:\t%s\n", fmtTime(u.LastLoginAt))
	fmt.Fprintf(tw, "sessions:\t%d active\n", u.ActiveSessions)
	fmt.Fprintf(tw, "access tokens:\t%d active\n", u.ActiveTokens)
	if u.Kind == realm.KindService {
		fmt.Fprintf(tw, "SSH keys:\t%d\n", u.SSHKeys)
	}
	return tw.Flush()
}

// maxPasswordInput bounds what is read from standard input.
const maxPasswordInput = 4096

// readNewPassword obtains a new password interactively (asked twice,
// without echo) or from standard input. Passwords are never accepted as
// command-line arguments, which leak through shell history and the process
// list.
func readNewPassword(e *env, fromStdin bool) (string, error) {
	if fromStdin {
		b, err := io.ReadAll(io.LimitReader(e.stdin, maxPasswordInput+1))
		if err != nil {
			return "", err
		}
		if len(b) > maxPasswordInput {
			return "", errors.New("password on standard input is too long")
		}
		s := string(b)
		s = strings.TrimSuffix(s, "\n")
		s = strings.TrimSuffix(s, "\r")
		if s == "" || strings.ContainsAny(s, "\r\n") {
			return "", errors.New("standard input must contain exactly one password line")
		}
		return s, nil
	}
	if !e.terminal() {
		return "", errors.New("standard input is not a terminal; use --password-stdin")
	}
	first, err := e.readSecret("New password: ")
	if err != nil {
		return "", err
	}
	second, err := e.readSecret("Repeat password: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("passwords do not match")
	}
	if first == "" {
		return "", errors.New("empty password")
	}
	return first, nil
}

func confirmDelete(e *env, u admin.User) error {
	if !e.terminal() {
		return errors.New("refusing to delete without confirmation; use --yes")
	}
	fmt.Fprintf(e.stderr, "Permanently delete %s (%s)? Its ID will never be reused.\nType the username to confirm: ", u.Username, u.ID)
	line, err := bufio.NewReader(e.stdin).ReadString('\n')
	if err != nil && line == "" {
		return errors.New("not confirmed")
	}
	if strings.TrimRight(line, "\r\n") != u.Username {
		return errors.New("not confirmed")
	}
	return nil
}

func configCheck(args []string, e *env) int {
	fs := flag.NewFlagSet("config check", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	path := fs.String("config", "/etc/loginproxy/loginproxy.yaml", "configuration file")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}

	cfg, err := config.Load(*path)
	if *asJSON {
		out := map[string]any{"valid": err == nil}
		if err != nil {
			var ve *config.ValidationError
			if errors.As(err, &ve) {
				out["problems"] = ve.Problems
			} else {
				out["problems"] = []string{err.Error()}
			}
		} else {
			out["routes"] = routeSummary(cfg)
			out["realms"] = sortedRealms(cfg)
			out["session_scopes"] = scopeSummary(cfg)
			out["applications"] = appSummary(cfg)
			out["warnings"] = append([]string{}, cfg.Warnings()...)
		}
		_ = printJSON(e.stdout, out)
		if err != nil {
			return 1
		}
		return 0
	}

	if err != nil {
		fmt.Fprintln(e.stderr, err)
		return 1
	}
	fmt.Fprintf(e.stdout, "configuration OK: listening on %s:%s\n", cfg.Server.ListenNetwork, cfg.Server.ListenAddress)
	for _, r := range routeSummary(cfg) {
		fmt.Fprintf(e.stdout, "  route %-20s application %-20s -> %s\n", r["route"], r["application"], r["upstream"])
	}
	for _, name := range sortedRealms(cfg) {
		fmt.Fprintf(e.stdout, "  realm %-20s database %s (registration: %s)\n", name, cfg.Realms[name].Database, cfg.Realms[name].Registration)
	}
	for _, sc := range scopeSummary(cfg) {
		fmt.Fprintf(e.stdout, "  scope %-20s realm %-26s cookie %s\n", sc["scope"], sc["realm"], sc["cookie"])
	}
	for _, a := range appSummary(cfg) {
		if a["authentication"] == config.AuthNone {
			continue
		}
		tokens := ""
		if a["access_tokens"] == "true" {
			tokens = ", access tokens"
		}
		if a["registration"] == "true" {
			tokens += ", registration"
		}
		if a["capabilities"] != "" {
			tokens += ", capabilities " + a["capabilities"]
		}
		if a["session_variables"] != "0" {
			tokens += ", session variables (" + a["session_variables"] + " bytes)"
		}
		fmt.Fprintf(e.stdout, "  app   %-20s scope %-26s authentication %s%s\n", a["application"], a["session_scope"], a["authentication"], tokens)
	}
	if cfg.Sessions.Database != "" {
		fmt.Fprintf(e.stdout, "  sessions database %s\n", cfg.Sessions.Database)
	}
	// Permissions are checked by "loginproxy -check", which runs as the
	// service user on the server.
	for _, w := range cfg.Warnings() {
		fmt.Fprintln(e.stderr, "warning:", w)
	}
	if cfg.Administration.Socket != "" {
		fmt.Fprintf(e.stdout, "  administration socket %s\n", cfg.Administration.Socket)
	}
	if cfg.ApplicationAPI.Socket != "" {
		fmt.Fprintf(e.stdout, "  application API socket %s\n", cfg.ApplicationAPI.Socket)
	}
	return 0
}

func sortedRealms(cfg *config.Config) []string {
	names := make([]string, 0, len(cfg.Realms))
	for n := range cfg.Realms {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func routeSummary(cfg *config.Config) []map[string]string {
	ids := make([]string, 0, len(cfg.Routes))
	for id := range cfg.Routes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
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

func scopeSummary(cfg *config.Config) []map[string]string {
	out := []map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(cfg.SessionScopes)) {
		sc := cfg.SessionScopes[name]
		out = append(out, map[string]string{"scope": name, "realm": sc.Realm, "cookie": sc.Cookie.Name})
	}
	return out
}

func appSummary(cfg *config.Config) []map[string]string {
	out := []map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(cfg.Applications)) {
		a := cfg.Applications[name]
		out = append(out, map[string]string{"application": name, "session_scope": a.SessionScope,
			"authentication": a.Authentication, "access_tokens": strconv.FormatBool(a.AccessTokens),
			"registration": strconv.FormatBool(a.Endpoints.Register != ""), "capabilities": strings.Join(a.Capabilities, ","),
			"session_variables": strconv.Itoa(a.SessionVariables.MaxBytes)})
	}
	return out
}
