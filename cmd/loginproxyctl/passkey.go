package main

import (
	"context"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/realm"
)

// userPasskeyCmd manages an account's passkeys (ADR 0022):
//
//	user passkey list   --realm R (NAME | --id ID)
//	user passkey remove --realm R (NAME | --id ID) PASSKEY_ID
func userPasskeyCmd(ctx context.Context, args []string, e *env) error {
	if len(args) == 0 {
		return errUsage
	}
	sub := args[0]
	o, err := parse("user passkey "+sub, args[1:], e, func(o *opts) {
		o.fs.StringVar(&o.realm, "realm", "", "")
		o.fs.StringVar(&o.id, "id", "", "")
	})
	if err != nil {
		return err
	}
	want := map[string]int{"list": 0, "remove": 1}
	n, ok := want[sub]
	if !ok {
		return errUsage
	}
	if o.realm == "" {
		return fmt.Errorf("user passkey %s: --realm is required", sub)
	}
	c := o.client()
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
	if len(rest) != n {
		return errUsage
	}
	if sub == "list" {
		list, err := c.Passkeys(ctx, o.realm, u.ID)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"passkeys": list})
		}
		return printPasskeys(e.stdout, list)
	}
	rm, err := c.RemovePasskey(ctx, o.realm, u.ID, rest[0])
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(e.stdout, rm)
	}
	fmt.Fprintf(e.stdout, "removed passkey %s (%s) of %s (%s); ended %d sessions\n",
		rm.Passkey.ID, rm.Passkey.Name, u.Username, u.ID, rm.SessionsRevoked)
	return nil
}

func printPasskeys(w io.Writer, list []realm.Passkey) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PASSKEY\tNAME\tRP ID\tSYNCED\tCREATED\tLAST USED")
	for _, p := range list {
		synced := "no"
		if p.Synced {
			synced = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.ID, p.Name, p.RPID, synced, fmtTime(&p.CreatedAt), optTime(p.LastUsedAt, "never"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d passkeys\n", len(list))
	return err
}
