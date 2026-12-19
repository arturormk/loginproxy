package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/authreq"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/sshsig"
)

// Key login (ADR 0021): a service account proves possession of a
// registered SSH key by signing a challenge LoginProxy issued, and gets a
// short-lived access token in return.

const (
	challengePrefix = "lpc1_"
	challengeTTL    = 2 * time.Minute
	// SignatureNamespace is the ssh-keygen -n value of key logins.
	SignatureNamespace = "loginproxy"
	// maxUsedChallenges bounds the memory of the single-use check.
	maxUsedChallenges = 100_000
	challengeRandom   = 16
	challengeMAC      = 16
	challengeRaw      = 8 + challengeRandom + challengeMAC
)

// challenges issues stateless challenges and remembers which have been
// presented, so each is exchanged at most once.
type challenges struct {
	key [32]byte // random per process: a restart invalidates every challenge
	max int
	ttl time.Duration

	mu   sync.Mutex
	used map[string]time.Time // challenge -> expiry
}

func newChallenges(ttl time.Duration) *challenges {
	c := &challenges{max: maxUsedChallenges, ttl: ttl, used: map[string]time.Time{}}
	if _, err := rand.Read(c.key[:]); err != nil {
		panic(err)
	}
	return c
}

func (c *challenges) mac(app string, head []byte) []byte {
	m := hmac.New(sha256.New, c.key[:])
	m.Write([]byte(challengePrefix))
	m.Write(head)
	m.Write([]byte(app))
	return m.Sum(nil)[:challengeMAC]
}

// issue returns a new challenge for an application.
func (c *challenges) issue(app string, now time.Time) string {
	raw := make([]byte, challengeRaw)
	binary.BigEndian.PutUint64(raw, uint64(now.Add(c.ttl).UnixMilli()))
	if _, err := rand.Read(raw[8 : 8+challengeRandom]); err != nil {
		panic(err)
	}
	copy(raw[8+challengeRandom:], c.mac(app, raw[:8+challengeRandom]))
	return challengePrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// Challenge outcomes.
var (
	errChallenge     = errors.New("invalid, expired or used challenge")
	errChallengeFull = errors.New("too many outstanding challenges")
)

// check reports whether a challenge is one this process issued for app,
// unexpired and not yet used, without marking it. It costs no memory, so
// it may run before the client has proved anything.
func (c *challenges) check(app, s string, now time.Time) (time.Time, error) {
	enc, ok := strings.CutPrefix(s, challengePrefix)
	if !ok || len(enc) != base64.RawURLEncoding.EncodedLen(challengeRaw) {
		return time.Time{}, errChallenge
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(raw) != challengeRaw {
		return time.Time{}, errChallenge
	}
	if !hmac.Equal(raw[8+challengeRandom:], c.mac(app, raw[:8+challengeRandom])) {
		return time.Time{}, errChallenge
	}
	exp := time.UnixMilli(int64(binary.BigEndian.Uint64(raw)))
	if !now.Before(exp) {
		return time.Time{}, errChallenge
	}
	c.mu.Lock()
	_, seen := c.used[s]
	c.mu.Unlock()
	if seen {
		return time.Time{}, errChallenge
	}
	return exp, nil
}

// claim checks a challenge and marks it used, atomically: of several
// concurrent claims of one challenge, one succeeds. Callers claim only
// after the signature verified with a registered key, so only key holders
// can add to the used set.
func (c *challenges) claim(app, s string, now time.Time) error {
	exp, err := c.check(app, s, now)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, seen := c.used[s]; seen {
		return errChallenge
	}
	if len(c.used) >= c.max {
		c.sweepLocked(now)
		if len(c.used) >= c.max {
			return errChallengeFull
		}
	}
	c.used[s] = exp
	return nil
}

// sweep forgets used challenges that have expired anyway.
func (c *challenges) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(now)
}

func (c *challenges) sweepLocked(now time.Time) {
	for k, exp := range c.used {
		if !now.Before(exp) {
			delete(c.used, k)
		}
	}
}

// Key login error codes.
const (
	keyErrInvalidChallenge   = "invalid_challenge"
	keyErrInvalidCredentials = "invalid_credentials"
	keyErrInvalidRequest     = "invalid_request"
	keyErrRateLimited        = "rate_limited"
	keyErrUnavailable        = "temporarily_unavailable"
)

func keyJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func keyError(w http.ResponseWriter, status int, code, desc string) {
	keyJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// keyLogin answers the key_login endpoint itself; nothing is forwarded.
func (p *Proxy) keyLogin(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo) {
	fi.operation = config.OpKeyLogin
	if r.Method == http.MethodGet {
		keyJSON(w, http.StatusOK, map[string]any{
			"challenge":  p.challenges.issue(a.name, p.now()),
			"expires_in": int(challengeTTL.Seconds()),
		})
		return
	}
	ctx := r.Context()
	if p.sessions == nil || a.realm == nil {
		p.failure(r, fi, config.OpKeyLogin, errors.New("no sessions database or realm"))
		keyError(w, http.StatusServiceUnavailable, keyErrUnavailable, "try again later")
		return
	}
	ipKey := p.ipKey(fi)
	if wait := p.ipLimit.Blocked(ipKey); wait > 0 {
		p.m.rejected.Inc(rejectRateLimited)
		p.audit(r, fi, "auth.key_login", audit.Refused, "reason", "rate_limited", "retry_after", wait.Round(time.Second).String())
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		keyError(w, http.StatusTooManyRequests, keyErrRateLimited, "too many attempts; try again later")
		return
	}

	body, err := authreq.Parse(r, "challenge", "signature")
	var challenge, armored string
	if err == nil {
		challenge, err = body.String("challenge")
	}
	if err == nil {
		armored, err = body.String("signature")
	}
	if err == nil {
		body.Remove("challenge", "signature")
		if body.Len() > 0 {
			err = &authreq.Error{Status: http.StatusBadRequest, Message: "the only fields are challenge and signature"}
		}
	}
	if err != nil {
		status, msg := http.StatusBadRequest, "malformed key login request"
		var ae *authreq.Error
		if errors.As(err, &ae) {
			status, msg = ae.Status, ae.Message
		}
		p.m.rejected.Inc(rejectMalformedAuth)
		p.audit(r, fi, "auth.key_login", audit.Refused, "reason", "malformed", "problem", msg)
		keyError(w, status, keyErrInvalidRequest, msg)
		return
	}

	badChallenge := func() {
		p.audit(r, fi, "auth.key_login", audit.Failure, "reason", keyErrInvalidChallenge)
		keyError(w, http.StatusBadRequest, keyErrInvalidChallenge, "the challenge is invalid, expired or used; get a new one")
	}
	if _, err := p.challenges.check(a.name, challenge, p.now()); err != nil {
		badChallenge()
		return
	}

	// From here on, every failure looks the same to the client.
	fail := func(detail string, attrs ...any) {
		attrs = append([]any{"reason", keyErrInvalidCredentials, "detail", detail}, attrs...)
		if lock := p.ipLimit.Fail(ipKey); lock > 0 {
			attrs = append(attrs, "lockout", lock.String())
		}
		p.audit(r, fi, "auth.key_login", audit.Failure, attrs...)
		keyError(w, http.StatusUnauthorized, keyErrInvalidCredentials, "the signature or key was not accepted")
	}
	sig, err := sshsig.Parse(armored)
	switch {
	case errors.Is(err, sshsig.ErrUnsupportedKey):
		fail("unsupported_key")
		return
	case err != nil:
		fail("malformed_signature")
		return
	}
	fp := sshsig.Fingerprint(sig.Key)
	if err := sig.Verify(SignatureNamespace, []byte(challenge)); err != nil {
		detail := "bad_signature"
		if errors.Is(err, sshsig.ErrNamespace) {
			detail = "wrong_namespace"
		}
		fail(detail, "fingerprint", fp)
		return
	}
	key, err := a.realm.KeyByFingerprint(ctx, fp)
	switch {
	case errors.Is(err, realm.ErrKeyNotFound):
		fail("unknown_key", "fingerprint", fp)
		return
	case err != nil:
		p.failure(r, fi, "look up SSH key", err)
		keyError(w, http.StatusServiceUnavailable, keyErrUnavailable, "try again later")
		return
	}
	u, err := a.realm.User(ctx, key.UserID)
	switch {
	case errors.Is(err, realm.ErrNotFound):
		fail("unknown_user", "key_id", key.ID)
		return
	case err != nil:
		p.failure(r, fi, "look up account", err)
		keyError(w, http.StatusServiceUnavailable, keyErrUnavailable, "try again later")
		return
	case u.Status != realm.StatusActive:
		fail("disabled", "key_id", key.ID, "user_id", u.ID)
		return
	case u.Kind != realm.KindService:
		fail("not_service_account", "key_id", key.ID, "user_id", u.ID)
		return
	}

	// Only now is the challenge marked used: a failed attempt leaves
	// nothing behind, and a valid signature works once.
	switch err := p.challenges.claim(a.name, challenge, p.now()); {
	case errors.Is(err, errChallengeFull):
		p.failure(r, fi, "claim key login challenge", err)
		keyError(w, http.StatusServiceUnavailable, keyErrUnavailable, "try again later")
		return
	case err != nil:
		badChallenge()
		return
	}

	tok, secret, err := p.sessions.CreateToken(ctx, session.TokenRequest{
		Scope: a.scope, UserID: u.ID, Name: "SSH key " + key.Fingerprint, Lifetime: a.keyTokenLifetime, KeyID: key.ID,
	})
	if err != nil {
		p.failure(r, fi, "issue access token for SSH key", err)
		keyError(w, http.StatusServiceUnavailable, keyErrUnavailable, "try again later")
		return
	}
	if err := a.realm.RecordKeyUse(ctx, key.ID); err != nil {
		p.log.Warn("could not record SSH key use", "key_id", key.ID, "err", err)
	}
	p.audit(r, fi, "auth.key_login", audit.Success, "user_id", u.ID, "key_id", key.ID, "fingerprint", fp, "token_id", tok.ID)
	keyJSON(w, http.StatusOK, map[string]any{
		"access_token": secret,
		"token_type":   "Bearer",
		"expires_in":   int(a.keyTokenLifetime.Seconds()),
		"token_id":     tok.ID,
	})
}
