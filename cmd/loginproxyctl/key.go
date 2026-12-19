package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/realm"
)

// maxPublicKeyFile bounds what "key add" reads; a public key line is a few
// hundred bytes, an RSA one under 2 KiB.
const maxPublicKeyFile = 16 << 10

// keyCmd manages the SSH keys of service accounts (ADR 0021):
//
//	key add    --realm R (NAME | --id ID) [--name LABEL] [FILE | -]
//	key list   --realm R (NAME | --id ID)
//	key remove --realm R (NAME | --id ID) KEY_ID|FINGERPRINT
func keyCmd(ctx context.Context, sub string, args []string, e *env) error {
	var name string
	o, err := parse("key "+sub, args, e, func(o *opts) {
		o.fs.StringVar(&o.realm, "realm", "", "")
		o.fs.StringVar(&o.id, "id", "", "")
		if sub == "add" {
			o.fs.StringVar(&name, "name", "", "")
		}
	})
	if err != nil {
		return err
	}
	if o.realm == "" {
		return fmt.Errorf("key %s: --realm is required", sub)
	}
	// The account comes first, by name or --id; then the command's own
	// argument.
	rest := o.args
	var maxRest int
	switch sub {
	case "add":
		maxRest = 1
	case "list":
		maxRest = 0
	case "remove":
		maxRest = 1
	default:
		return errUsage
	}
	c := o.client()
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
	if len(rest) > maxRest || (sub == "remove" && len(rest) != 1) {
		return errUsage
	}

	switch sub {
	case "add":
		var in io.Reader = e.stdin
		if len(rest) == 1 && rest[0] != "-" {
			f, err := os.Open(rest[0])
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		data, err := io.ReadAll(io.LimitReader(in, maxPublicKeyFile+1))
		if err != nil {
			return err
		}
		if len(data) > maxPublicKeyFile {
			return fmt.Errorf("key add: expected one public key line, not %d+ bytes", maxPublicKeyFile)
		}
		k, err := c.AddKey(ctx, o.realm, u.ID, admin.AddKeyRequest{PublicKey: string(data), Name: name})
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, k)
		}
		fmt.Fprintf(e.stdout, "added SSH key %s %s (%s) to %s (%s)\n", k.ID, k.Fingerprint, k.Type, u.Username, u.ID)
		return nil

	case "list":
		keys, err := c.Keys(ctx, o.realm, u.ID)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, map[string]any{"keys": keys})
		}
		return printKeys(e.stdout, keys)

	case "remove":
		rm, err := c.RemoveKey(ctx, o.realm, u.ID, rest[0])
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, rm)
		}
		fmt.Fprintf(e.stdout, "removed SSH key %s %s of %s (%s); revoked %d access tokens\n",
			rm.Key.ID, rm.Key.Fingerprint, u.Username, u.ID, rm.TokensRevoked)
		return nil
	}
	return errUsage
}

func printKeys(w io.Writer, keys []realm.SSHKey) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tFINGERPRINT\tTYPE\tNAME\tCREATED\tLAST USED")
	for _, k := range keys {
		n := k.Name
		if n == "" {
			n = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, k.Fingerprint, k.Type, n, fmtTime(&k.CreatedAt), optTime(k.LastUsedAt, "never"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d SSH keys\n", len(keys))
	return err
}
