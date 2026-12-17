package main

import (
	"context"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/session"
)

func sessionCmd(ctx context.Context, sub string, args []string, e *env) error {
	o, err := parse("session "+sub, args, e, func(o *opts) {
		switch sub {
		case "list", "revoke-all":
			o.fs.StringVar(&o.realm, "realm", "", "")
			o.fs.StringVar(&o.id, "id", "", "")
		}
		if sub == "list" {
			o.fs.BoolVar(&o.all, "all", false, "")
		}
	})
	if err != nil {
		return err
	}
	c := o.client()

	// account resolves the optional account selector of list/revoke-all.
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

	switch sub {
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
			return fmt.Errorf("session list: selecting an account requires --realm")
		}
		list, err := c.Sessions(ctx, o.realm, userID, o.all)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"sessions": list})
		}
		return printSessions(e.stdout, list)

	case "show", "revoke":
		if len(o.args) != 1 {
			return errUsage
		}
		if sub == "revoke" {
			if err := c.RevokeSession(ctx, o.args[0]); err != nil {
				return err
			}
			if o.json {
				return printJSON(e.stdout, map[string]any{"revoked": o.args[0]})
			}
			fmt.Fprintf(e.stdout, "revoked session %s\n", o.args[0])
			return nil
		}
		s, err := c.Session(ctx, o.args[0])
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, s)
		}
		return printSession(e.stdout, s)

	case "revoke-all":
		if o.realm == "" {
			return fmt.Errorf("session revoke-all: --realm is required")
		}
		u, ok, err := account()
		if err != nil {
			return err
		}
		if !ok {
			return errUsage
		}
		n, err := c.RevokeUserSessions(ctx, o.realm, u.ID)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"user_id": u.ID, "revoked": n})
		}
		fmt.Fprintf(e.stdout, "revoked %d sessions of %s (%s)\n", n, u.Username, u.ID)
		return nil
	}
	return errUsage
}

func sessionState(s session.Session) string {
	switch {
	case s.Active:
		return "active"
	case s.RevokedAt != nil:
		return "revoked (" + s.RevokeReason + ")"
	}
	return "expired"
}

func printSessions(w io.Writer, list []session.Session) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tUSER\tREALM\tSCOPE\tSTATE\tCREATED\tLAST SEEN\tEXPIRES")
	for _, s := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.UserID, s.Realm, s.Scope, sessionState(s),
			fmtTime(&s.CreatedAt), fmtTime(&s.LastSeenAt), fmtTime(&s.ExpiresAt))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d sessions\n", len(list))
	return err
}

func printSession(w io.Writer, s session.Session) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "id:\t%s\n", s.ID)
	fmt.Fprintf(tw, "user id:\t%s\n", s.UserID)
	fmt.Fprintf(tw, "realm:\t%s\n", s.Realm)
	fmt.Fprintf(tw, "scope:\t%s\n", s.Scope)
	fmt.Fprintf(tw, "state:\t%s\n", sessionState(s))
	fmt.Fprintf(tw, "remember me:\t%t\n", s.Remember)
	fmt.Fprintf(tw, "created:\t%s\n", fmtTime(&s.CreatedAt))
	fmt.Fprintf(tw, "last seen:\t%s\n", fmtTime(&s.LastSeenAt))
	fmt.Fprintf(tw, "expires:\t%s\n", fmtTime(&s.ExpiresAt))
	fmt.Fprintf(tw, "absolute expiry:\t%s\n", fmtTime(&s.AbsoluteExpiresAt))
	fmt.Fprintf(tw, "token rotated:\t%s\n", fmtTime(s.RotatedAt))
	fmt.Fprintf(tw, "revoked:\t%s\n", fmtTime(s.RevokedAt))
	return tw.Flush()
}
