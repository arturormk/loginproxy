package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"text/tabwriter"
	"time"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/realm"
)

// mfaKeygen creates an MFA key file (ADR 0020). It never overwrites one:
// replacing a key makes every enrolled authenticator and recovery code
// unusable. The key itself is never printed.
func mfaKeygen(path string, e *env) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists; an MFA key is never replaced, because every enrolled user would have to enroll again", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.WriteString(mfakey.Generate()); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "created %s; make it readable only by LoginProxy's user, and back it up separately from the databases\n", path)
	return nil
}

// userMFACmd runs "user mfa SUB" (ADR 0020).
func userMFACmd(ctx context.Context, args []string, e *env) error {
	if len(args) == 0 {
		return errUsage
	}
	sub := args[0]
	var expires, within string
	var invitation bool
	o, err := parse("user mfa "+sub, args[1:], e, func(o *opts) {
		o.fs.StringVar(&o.realm, "realm", "", "")
		o.fs.StringVar(&o.id, "id", "", "")
		switch sub {
		case "reset":
			o.fs.BoolVar(&invitation, "invitation", false, "")
			o.fs.StringVar(&expires, "expires", "", "")
		case "invite":
			o.fs.StringVar(&expires, "expires", "", "")
		case "open":
			o.fs.StringVar(&within, "within", "", "")
			o.fs.BoolVar(&o.all, "all", false, "")
		}
	})
	if err != nil {
		return err
	}
	switch sub {
	case "status", "reset", "invite", "open", "unlock":
	default:
		return errUsage
	}
	if o.realm == "" {
		return fmt.Errorf("user mfa %s: --realm is required", sub)
	}
	c := o.client()

	if sub == "open" && o.all {
		if o.id != "" || len(o.args) != 0 {
			return errUsage
		}
		n, err := c.OpenEnrollmentAll(ctx, o.realm, within)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"realm": o.realm, "accounts": n})
		}
		if within == "" {
			fmt.Fprintf(e.stdout, "enrollment is open with no deadline for %d account(s) without an authenticator\n", n)
		} else {
			fmt.Fprintf(e.stdout, "%d account(s) without an authenticator must enroll within %s\n", n, within)
		}
		return nil
	}

	var u admin.User
	switch {
	case o.id != "" && len(o.args) == 0:
		u, err = c.User(ctx, o.realm, o.id)
	case o.id == "" && len(o.args) == 1:
		u, err = c.UserByName(ctx, o.realm, o.args[0])
	default:
		return errUsage
	}
	if err != nil {
		return err
	}

	switch sub {
	case "status":
		st, err := c.MFAStatus(ctx, o.realm, u.ID)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, st)
		}
		return printMFAStatus(e.stdout, u, st)

	case "reset":
		res, err := c.ResetMFA(ctx, o.realm, u.ID, admin.MFAResetRequest{Invitation: invitation, ExpiresIn: expires})
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, res)
		}
		fmt.Fprintf(e.stderr, "reset the authenticator of %s (%s); %d session(s) were ended\n", u.Username, u.ID, res.SessionsRevoked)
		if res.Token == "" {
			fmt.Fprintf(e.stderr, "%s enrolls a new authenticator at its next login with its password%s\n", u.Username, deadlineNote(res.EnrollBy))
			return nil
		}
		printEnrollmentToken(e, u, *res.Invitation, res.Token)
		return nil

	case "invite":
		ci, err := c.CreateEnrollmentInvitation(ctx, o.realm, u.ID, expires)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, ci)
		}
		printEnrollmentToken(e, u, ci.Invitation, ci.Token)
		return nil

	case "open":
		st, err := c.OpenEnrollment(ctx, o.realm, u.ID, within)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, st)
		}
		if st.Enrolled {
			fmt.Fprintf(e.stdout, "%s (%s) already has an authenticator; the deadline applies after a reset\n", u.Username, u.ID)
			return nil
		}
		fmt.Fprintf(e.stdout, "%s (%s) can enroll an authenticator%s\n", u.Username, u.ID, deadlineNote(st.EnrollBy))
		return nil

	case "unlock":
		if _, err := c.UnlockMFA(ctx, o.realm, u.ID); err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"unlocked": u.ID})
		}
		fmt.Fprintf(e.stdout, "cleared the failed-code lockout of %s (%s)\n", u.Username, u.ID)
		return nil
	}
	return errUsage
}

func deadlineNote(t *time.Time) string {
	if t == nil {
		return ", with no deadline"
	}
	return " until " + fmtTime(t)
}

// printEnrollmentToken prints an enrollment invitation's token alone on
// stdout, so that it can be captured, and the rest on stderr.
func printEnrollmentToken(e *env, u admin.User, inv realm.Invitation, token string) {
	fmt.Fprintf(e.stderr, "created enrollment invitation %s for %s (%s), expires %s\n",
		inv.ID, u.Username, u.ID, fmtTime(&inv.ExpiresAt))
	fmt.Fprintln(e.stderr, "the user logs in with the username and this token instead of a password, then")
	fmt.Fprintln(e.stderr, "scans the QR code; hand it to the user now: it cannot be shown again")
	fmt.Fprintln(e.stdout, token)
}

func printMFAStatus(w io.Writer, u admin.User, st admin.MFAStatus) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "username:\t%s\n", u.Username)
	fmt.Fprintf(tw, "id:\t%s\n", u.ID)
	fmt.Fprintf(tw, "realm:\t%s (%s)\n", st.Realm, st.Authentication)
	if st.Enrolled {
		if st.TOTP {
			fmt.Fprintf(tw, "authenticator:\tenrolled %s\n", fmtTime(st.EnrolledAt))
		} else {
			fmt.Fprintf(tw, "authenticator:\tnone\n")
		}
		fmt.Fprintf(tw, "recovery codes:\t%d left\n", st.RecoveryCodesLeft)
	} else {
		how := "at the next login with the password"
		if st.Authentication == "totp" {
			how = "with an enrollment invitation only"
		} else if st.EnrollBy != nil && !time.Now().Before(*st.EnrollBy) {
			how = "closed: needs an enrollment invitation or 'user mfa open'"
		}
		if st.EnrollBy != nil {
			how += ", deadline " + fmtTime(st.EnrollBy)
		}
		fmt.Fprintf(tw, "authenticator:\tnone\n")
		fmt.Fprintf(tw, "enrollment:\t%s\n", how)
	}
	lock := "none"
	if st.LockedUntil != nil && time.Now().Before(*st.LockedUntil) {
		lock = "until " + fmtTime(st.LockedUntil)
	}
	fmt.Fprintf(tw, "failed codes:\t%d (lockout: %s)\n", st.Failures, lock)
	fmt.Fprintf(tw, "passkeys:\t%d\n", len(st.PasskeyList))
	for _, p := range st.PasskeyList {
		fmt.Fprintf(tw, "  %s\t%s, %s, last used %s\n", p.ID, p.Name, p.RPID, optTime(p.LastUsedAt, "never"))
	}
	return tw.Flush()
}
