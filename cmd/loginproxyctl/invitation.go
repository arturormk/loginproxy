package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

func invitationCmd(ctx context.Context, sub string, args []string, e *env) error {
	var app, name, expires string
	var uses int
	o, err := parse("invitation "+sub, args, e, func(o *opts) {
		o.fs.StringVar(&o.realm, "realm", "", "")
		switch sub {
		case "create":
			o.fs.StringVar(&app, "app", "", "")
			o.fs.StringVar(&name, "name", "", "")
			o.fs.StringVar(&expires, "expires", "", "")
			o.fs.IntVar(&uses, "uses", 0, "")
		case "list":
			o.fs.StringVar(&app, "app", "", "")
			o.fs.BoolVar(&o.all, "all", false, "")
		}
	})
	if err != nil {
		return err
	}
	if o.realm == "" {
		return fmt.Errorf("invitation %s: --realm is required", sub)
	}
	c := o.client()

	switch sub {
	case "create":
		if len(o.args) != 0 {
			return errUsage
		}
		ci, err := c.CreateInvitation(ctx, o.realm, admin.CreateInvitationRequest{
			Name: name, Application: app, ExpiresIn: expires, MaxUses: uses,
		})
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, ci)
		}
		inv := ci.Invitation
		where := "any registration endpoint of realm " + inv.Realm
		if inv.Application != "" {
			where = "application " + inv.Application
		}
		// Only the token goes to stdout, so that it can be captured with
		// $(...) and placed in a registration link.
		fmt.Fprintf(e.stderr, "created invitation %s for %s: %d registration(s), expires %s\n",
			inv.ID, where, inv.MaxUses, fmtTime(&inv.ExpiresAt))
		fmt.Fprintln(e.stderr, "hand the token to the invitee now: it cannot be shown again")
		fmt.Fprintln(e.stdout, ci.Token)
		return nil

	case "list":
		if len(o.args) != 0 {
			return errUsage
		}
		list, err := c.Invitations(ctx, o.realm, app, o.all)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"realm": o.realm, "invitations": list})
		}
		return printInvitations(e.stdout, list)

	case "show", "revoke":
		if len(o.args) != 1 {
			return errUsage
		}
		var inv realm.Invitation
		if sub == "revoke" {
			inv, err = c.RevokeInvitation(ctx, o.realm, o.args[0])
		} else {
			inv, err = c.Invitation(ctx, o.realm, o.args[0])
		}
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, inv)
		}
		if sub == "revoke" {
			fmt.Fprintf(e.stdout, "revoked invitation %s\n", inv.ID)
			return nil
		}
		return printInvitation(e.stdout, inv)
	}
	return errUsage
}

func invitationState(inv realm.Invitation) string {
	if inv.State == realm.InvitationRevoked && inv.RevokeReason != "" {
		return "revoked (" + inv.RevokeReason + ")"
	}
	return strings.ReplaceAll(inv.State, "_", " ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func invitationCreator(inv realm.Invitation) string {
	if inv.CreatedByApplication != "" {
		return "application " + inv.CreatedByApplication
	}
	return "administrator"
}

func printInvitations(w io.Writer, list []realm.Invitation) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INVITATION\tNAME\tAPP\tCREATED BY\tUSES\tSTATE\tEXPIRES")
	for _, inv := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d\t%s\t%s\n", inv.ID, orDash(inv.Name), orDash(inv.Application),
			invitationCreator(inv), inv.Uses, inv.MaxUses, invitationState(inv), fmtTime(&inv.ExpiresAt))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d invitations\n", len(list))
	return err
}

func printInvitation(w io.Writer, inv realm.Invitation) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "id:\t%s\n", inv.ID)
	fmt.Fprintf(tw, "name:\t%s\n", inv.Name)
	fmt.Fprintf(tw, "realm:\t%s\n", inv.Realm)
	fmt.Fprintf(tw, "application:\t%s\n", orDash(inv.Application))
	fmt.Fprintf(tw, "created by:\t%s\n", invitationCreator(inv))
	fmt.Fprintf(tw, "state:\t%s\n", invitationState(inv))
	fmt.Fprintf(tw, "uses:\t%d of %d\n", inv.Uses, inv.MaxUses)
	fmt.Fprintf(tw, "created:\t%s\n", fmtTime(&inv.CreatedAt))
	fmt.Fprintf(tw, "expires:\t%s\n", fmtTime(&inv.ExpiresAt))
	fmt.Fprintf(tw, "revoked:\t%s\n", optTime(inv.RevokedAt, "-"))
	fmt.Fprintf(tw, "registered users:\t%s\n", orDash(strings.Join(inv.UserIDs, ", ")))
	return tw.Flush()
}

func appCmd(ctx context.Context, args []string, e *env) error {
	if len(args) > 0 && args[0] == "list" {
		o, err := parse("app list", args[1:], e, nil)
		if err != nil {
			return err
		}
		if len(o.args) != 0 {
			return errUsage
		}
		apps, err := o.client().Applications(ctx)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"applications": apps})
		}
		tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "APPLICATION\tREALM\tSCOPE\tAUTHENTICATION\tREGISTRATION\tCAPABILITIES")
		for _, a := range apps {
			reg := "no"
			if a.Registration {
				reg = "yes"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", a.Name, orDash(a.Realm), orDash(a.SessionScope),
				a.Authentication, reg, orDash(strings.Join(a.Capabilities, ",")))
		}
		return tw.Flush()
	}
	if len(args) < 2 || args[0] != "key" {
		return errUsage
	}
	sub := args[1]
	var name string
	o, err := parse("app key "+sub, args[2:], e, func(o *opts) {
		switch sub {
		case "create":
			o.fs.StringVar(&name, "name", "", "")
		case "list":
			o.fs.BoolVar(&o.all, "all", false, "")
		}
	})
	if err != nil {
		return err
	}
	c := o.client()

	switch sub {
	case "create":
		if len(o.args) != 1 {
			return errUsage
		}
		ck, err := c.CreateAppKey(ctx, o.args[0], name)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, ck)
		}
		fmt.Fprintf(e.stderr, "issued application key %s for %s\n", ck.Key.ID, ck.Key.Application)
		fmt.Fprintln(e.stderr, "store the key now: it cannot be shown again")
		fmt.Fprintln(e.stdout, ck.Secret)
		return nil

	case "list":
		if len(o.args) > 1 {
			return errUsage
		}
		app := ""
		if len(o.args) == 1 {
			app = o.args[0]
		}
		keys, err := c.AppKeys(ctx, app, o.all)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"keys": keys})
		}
		return printAppKeys(e.stdout, keys)

	case "revoke":
		if len(o.args) != 1 {
			return errUsage
		}
		if err := c.RevokeAppKey(ctx, o.args[0]); err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"revoked": o.args[0]})
		}
		fmt.Fprintf(e.stdout, "revoked application key %s\n", o.args[0])
		return nil
	}
	return errUsage
}

func printAppKeys(w io.Writer, keys []session.AppKey) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tAPPLICATION\tNAME\tSTATE\tCREATED\tLAST USED")
	for _, k := range keys {
		state := "active"
		if !k.Active {
			state = "revoked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, k.Application, orDash(k.Name), state,
			fmtTime(&k.CreatedAt), optTime(k.LastUsedAt, "never"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d application keys\n", len(keys))
	return err
}
