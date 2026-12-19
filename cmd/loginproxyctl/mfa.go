package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/arturormk/loginproxy/internal/mfakey"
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
