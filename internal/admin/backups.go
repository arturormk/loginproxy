package admin

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/arturormk/loginproxy/internal/backup"
	"github.com/arturormk/loginproxy/internal/version"
)

// BackupRequest is the body of POST /v1/backups.
type BackupRequest struct {
	// Keep, if positive, deletes all but the newest Keep backups after a
	// successful backup.
	Keep int `json:"keep,omitempty"`
}

// BackupResult is returned by POST /v1/backups.
type BackupResult struct {
	Path     string          `json:"path"`
	Manifest backup.Manifest `json:"manifest"`
	Pruned   []string        `json:"pruned"`
}

// BackupList is returned by GET /v1/backups.
type BackupList struct {
	Directory string           `json:"directory"`
	Backups   []backup.Summary `json:"backups"`
}

type backups struct {
	dir string
	mu  sync.Mutex // one backup at a time
}

// SetBackupDirectory enables backups into dir.
func (s *Server) SetBackupDirectory(dir string) *Server {
	s.backups = &backups{dir: dir}
	return s
}

func (s *Server) withBackups(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.backups == nil || s.backups.dir == "" {
			writeError(w, http.StatusNotFound, "backups_disabled", "", "no backup directory is configured")
			return
		}
		h(w, r)
	}
}

// sources lists every database: the sessions database first, then realms
// by name.
func (s *Server) sources() []backup.Source {
	var out []backup.Source
	if s.sessions != nil {
		out = append(out, backup.Source{Kind: backup.KindSessions, Backup: s.sessions.Backup})
	}
	for _, name := range s.realms.Names() {
		rl, _ := s.realms.Get(name)
		out = append(out, backup.Source{Kind: backup.KindRealm, Name: name, Backup: rl.Backup})
	}
	return out
}

// POST /v1/backups
func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	var req BackupRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Keep < 0 {
		writeError(w, http.StatusUnprocessableEntity, "invalid_request", "", "keep must not be negative")
		return
	}
	s.backups.mu.Lock()
	defer s.backups.mu.Unlock()
	path, m, err := backup.Create(r.Context(), s.backups.dir, s.sources(), version.Version, time.Now())
	if err != nil {
		s.log.Error("backup failed", "directory", s.backups.dir, "err", err)
		s.auditOp(r, "backup.create", errBackup, "directory", s.backups.dir)
		writeError(w, http.StatusInternalServerError, "backup_failed", "", "backup failed: "+err.Error())
		return
	}
	res := BackupResult{Path: path, Manifest: m, Pruned: []string{}}
	if req.Keep > 0 {
		res.Pruned, err = backup.Prune(s.backups.dir, req.Keep)
		if err != nil {
			s.log.Error("pruning backups failed", "directory", s.backups.dir, "err", err)
		}
		if res.Pruned == nil {
			res.Pruned = []string{}
		}
	}
	s.auditOp(r, "backup.create", nil, "path", path, "databases", len(m.Databases), "pruned", len(res.Pruned))
	writeJSON(w, http.StatusCreated, res)
}

// GET /v1/backups
func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	list, err := backup.List(s.backups.dir)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, BackupList{Directory: s.backups.dir, Backups: list})
}

// CreateBackup backs up every database; keep > 0 prunes older backups.
func (c *Client) CreateBackup(ctx context.Context, keep int) (BackupResult, error) {
	var res BackupResult
	err := c.do(ctx, http.MethodPost, "/v1/backups", BackupRequest{Keep: keep}, &res)
	return res, err
}

// Backups lists the backups in the server's backup directory.
func (c *Client) Backups(ctx context.Context) (BackupList, error) {
	var res BackupList
	err := c.do(ctx, http.MethodGet, "/v1/backups", nil, &res)
	return res, err
}
