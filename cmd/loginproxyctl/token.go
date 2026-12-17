package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/session"
)

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func tokenCmd(ctx context.Context, sub string, args []string, e *env) error {
	var scope, name, expires string
	var apps stringList
	o, err := parse("token "+sub, args, e, func(o *opts) {
		switch sub {
		case "create", "list", "revoke-all":
			o.fs.StringVar(&o.realm, "realm", "", "")
			o.fs.StringVar(&o.id, "id", "", "")
		}
		switch sub {
		case "create":
			o.fs.StringVar(&scope, "scope", "", "")
			o.fs.StringVar(&name, "name", "", "")
			o.fs.StringVar(&expires, "expires", "", "")
			o.fs.Var(&apps, "app", "")
		case "list":
			o.fs.BoolVar(&o.all, "all", false, "")
		}
	})
	if err != nil {
		return err
	}
	c := o.client()

	account := func() (admin.User, bool, error) {
		switch {
		case o.id != "" && len(o.args) == 0:
			u, err := c.User(ctx, o.realm, o.id)
			return u, true, err
		case o.id == "" && len(o.args) == 1:
			u, err := c.UserByName(ctx, o.realm, o.args[0])
			return u, true, err
		case o.id == "" && len(o.args) == 0:
			return admin.User{}, false, nil
		}
		return admin.User{}, false, errUsage
	}
	requireAccount := func() (admin.User, error) {
		if o.realm == "" {
			return admin.User{}, fmt.Errorf("token %s: --realm is required", sub)
		}
		u, ok, err := account()
		if err == nil && !ok {
			err = errUsage
		}
		return u, err
	}

	switch sub {
	case "create":
		if scope == "" {
			return fmt.Errorf("token create: --scope is required")
		}
		u, err := requireAccount()
		if err != nil {
			return err
		}
		ct, err := c.CreateToken(ctx, o.realm, u.ID, admin.CreateTokenRequest{
			Scope: scope, Name: name, ExpiresIn: expires, Applications: apps,
		})
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, ct)
		}
		// Only the secret goes to stdout, so that it can be captured
		// with $(...) without also capturing commentary.
		exp := "never"
		if ct.Token.ExpiresAt != nil {
			exp = fmtTime(ct.Token.ExpiresAt)
		}
		fmt.Fprintf(e.stderr, "issued access token %s for %s (%s) in scope %s, expires %s\n",
			ct.Token.ID, u.Username, u.ID, ct.Token.Scope, exp)
		fmt.Fprintln(e.stderr, "store the token now: it cannot be shown again")
		fmt.Fprintln(e.stdout, ct.Secret)
		return nil

	case "list":
		var userID string
		if o.realm != "" {
			u, ok, err := account()
			if err != nil {
				return err
			}
			if ok {
				userID = u.ID
			}
		} else if o.id != "" || len(o.args) != 0 {
			return fmt.Errorf("token list: selecting an account requires --realm")
		}
		list, err := c.Tokens(ctx, o.realm, userID, o.all)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"tokens": list})
		}
		return printTokens(e.stdout, list)

	case "show", "revoke":
		if len(o.args) != 1 {
			return errUsage
		}
		if sub == "revoke" {
			if err := c.RevokeToken(ctx, o.args[0]); err != nil {
				return err
			}
			if o.json {
				return printJSON(e.stdout, map[string]any{"revoked": o.args[0]})
			}
			fmt.Fprintf(e.stdout, "revoked access token %s\n", o.args[0])
			return nil
		}
		t, err := c.Token(ctx, o.args[0])
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, t)
		}
		return printToken(e.stdout, t)

	case "revoke-all":
		u, err := requireAccount()
		if err != nil {
			return err
		}
		n, err := c.RevokeUserTokens(ctx, o.realm, u.ID)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"user_id": u.ID, "revoked": n})
		}
		fmt.Fprintf(e.stdout, "revoked %d access tokens of %s (%s)\n", n, u.Username, u.ID)
		return nil
	}
	return errUsage
}

func tokenState(t session.AccessToken) string {
	switch {
	case t.Active:
		return "active"
	case t.RevokedAt != nil:
		return "revoked (" + t.RevokeReason + ")"
	}
	return "expired"
}

func tokenApps(t session.AccessToken) string {
	if len(t.Applications) == 0 {
		return "all"
	}
	return strings.Join(t.Applications, ",")
}

func optTime(t *time.Time, none string) string {
	if t == nil {
		return none
	}
	return fmtTime(t)
}

func printTokens(w io.Writer, list []session.AccessToken) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TOKEN\tNAME\tUSER\tREALM\tSCOPE\tAPPS\tSTATE\tEXPIRES\tLAST USED")
	for _, t := range list {
		name := t.Name
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, name, t.UserID, t.Realm, t.Scope,
			tokenApps(t), tokenState(t), optTime(t.ExpiresAt, "never"), optTime(t.LastUsedAt, "never"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d access tokens\n", len(list))
	return err
}

func printToken(w io.Writer, t session.AccessToken) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "id:\t%s\n", t.ID)
	fmt.Fprintf(tw, "name:\t%s\n", t.Name)
	fmt.Fprintf(tw, "user id:\t%s\n", t.UserID)
	fmt.Fprintf(tw, "realm:\t%s\n", t.Realm)
	fmt.Fprintf(tw, "scope:\t%s\n", t.Scope)
	fmt.Fprintf(tw, "applications:\t%s\n", tokenApps(t))
	fmt.Fprintf(tw, "state:\t%s\n", tokenState(t))
	fmt.Fprintf(tw, "created:\t%s\n", fmtTime(&t.CreatedAt))
	fmt.Fprintf(tw, "expires:\t%s\n", optTime(t.ExpiresAt, "never"))
	fmt.Fprintf(tw, "last used:\t%s\n", optTime(t.LastUsedAt, "never"))
	fmt.Fprintf(tw, "revoked:\t%s\n", optTime(t.RevokedAt, "-"))
	return tw.Flush()
}
