package main

import (
	"context"
	"fmt"
	"text/tabwriter"

	"github.com/arturormk/loginproxy/internal/backup"
)

func backupCmd(ctx context.Context, sub string, args []string, e *env) error {
	var keep int
	o, err := parse("backup "+sub, args, e, func(o *opts) {
		if sub == "create" {
			o.fs.IntVar(&keep, "keep", 0, "")
		}
	})
	if err != nil {
		return err
	}
	switch sub {
	case "create":
		if len(o.args) != 0 {
			return errUsage
		}
		if keep < 0 {
			return fmt.Errorf("backup create: --keep must not be negative")
		}
		res, err := o.client().CreateBackup(ctx, keep)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, res)
		}
		fmt.Fprintln(e.stdout, res.Path)
		for _, name := range res.Pruned {
			fmt.Fprintf(e.stderr, "pruned %s\n", name)
		}
		return nil
	case "list":
		if len(o.args) != 0 {
			return errUsage
		}
		res, err := o.client().Backups(ctx)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(e.stdout, res)
		}
		tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "BACKUP\tDATABASES\tSIZE")
		for _, b := range res.Backups {
			fmt.Fprintf(tw, "%s\t%d\t%d\n", b.Path, b.Databases, b.Size)
		}
		return tw.Flush()
	case "verify":
		// Offline: reads the files directly, needs no running server.
		if len(o.args) != 1 {
			return errUsage
		}
		m, checks, verr := backup.Verify(ctx, o.args[0])
		if o.json {
			out := map[string]any{"valid": verr == nil, "manifest": m, "databases": checks}
			if verr != nil {
				out["problem"] = verr.Error()
			}
			if err := printJSON(e.stdout, out); err != nil {
				return err
			}
			return verr
		}
		if checks == nil && verr != nil {
			return verr
		}
		fmt.Fprintf(e.stdout, "backup made %s by loginproxy %s\n",
			m.CreatedAt.Local().Format("2006-01-02 15:04:05"), m.LoginProxyVersion)
		tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "FILE\tKIND\tSCHEMA\tRESULT")
		for _, c := range checks {
			result := "ok"
			if c.Problem != "" {
				result = c.Problem
			}
			fmt.Fprintf(tw, "%s\t%s\t%d/%d\t%s\n", c.File, c.Kind, c.SchemaVersion, c.Supported, result)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		return verr
	}
	return errUsage
}
