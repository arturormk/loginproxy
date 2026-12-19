package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/sshsig"
	"golang.org/x/crypto/ssh"
)

const keyPath = "/.auth/key"

type machine struct {
	signer ssh.Signer
	user   realm.User
	key    realm.SSHKey
}

// machine creates a service account with a registered Ed25519 key.
func (e *authEnv) machine(name string) machine {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.realm.CreateServiceAccount(ctx, name)
	if err != nil {
		e.t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	k, err := e.realm.AddKey(ctx, u.ID, string(ssh.MarshalAuthorizedKey(s.PublicKey())), name)
	if err != nil {
		e.t.Fatal(err)
	}
	return machine{signer: s, user: u, key: k}
}

func (e *authEnv) challenge(route string) string {
	e.t.Helper()
	r := e.req(route, "GET", keyPath, "", "", nil)
	var out struct {
		Challenge string `json:"challenge"`
		ExpiresIn int    `json:"expires_in"`
	}
	if r.status != 200 || json.Unmarshal([]byte(r.raw), &out) != nil || out.ExpiresIn != 120 ||
		!strings.HasPrefix(out.Challenge, challengePrefix) || r.header.Get("Cache-Control") != "no-store" {
		e.t.Fatalf("challenge: %d %v %s", r.status, r.header, r.raw)
	}
	return out.Challenge
}

func sign(t testing.TB, s ssh.Signer, namespace, msg string) string {
	t.Helper()
	armored, err := sshsig.Sign(s, namespace, []byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	return armored
}

type keyReply struct {
	reply
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	TokenID     string `json:"token_id"`
	Error       string `json:"error"`
}

func (e *authEnv) exchange(route, challenge, signature string, hdr map[string]string) keyReply {
	e.t.Helper()
	body, _ := json.Marshal(map[string]string{"challenge": challenge, "signature": signature})
	r := e.req(route, "POST", keyPath, "application/json", string(body), hdr)
	kr := keyReply{reply: r}
	json.Unmarshal([]byte(r.raw), &kr)
	return kr
}

func (e *authEnv) keyLogin(route string, m machine) keyReply {
	e.t.Helper()
	c := e.challenge(route)
	return e.exchange(route, c, sign(e.t, m.signer, SignatureNamespace, c), nil)
}

func TestKeyLogin(t *testing.T) {
	e := newAuthEnv(t)
	m := e.machine("backup-agent")
	before := e.downstreamHits()

	r := e.keyLogin("api", m)
	if r.status != 200 || !session.IsAccessToken(r.AccessToken) || r.TokenType != "Bearer" || r.ExpiresIn != 3600 ||
		r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("key login: %d %s", r.status, r.raw)
	}
	if e.downstreamHits() != before {
		t.Fatal("key login reached the application")
	}
	tok, err := e.sessions.Token(context.Background(), r.TokenID)
	if err != nil || tok.KeyID != m.key.ID || tok.Scope != "web" || len(tok.Applications) != 0 ||
		tok.ExpiresAt == nil || tok.ExpiresAt.Sub(tok.CreatedAt) != time.Hour {
		t.Fatalf("token record %+v %v", tok, err)
	}
	if !strings.Contains(e.audit.String(), "auth.key_login") || strings.Contains(e.audit.String(), r.AccessToken) {
		t.Error("audit record missing, or it contains the token")
	}

	// The token works like any other, in every token application of the
	// scope, and says how it was obtained.
	for _, route := range []string{"api", "cli"} {
		got := e.req(route, "GET", "/data", "", "", bearer(r.AccessToken))
		h := got.echo.Headers
		if got.status != 200 || h["X-Auth-User-Id"] != m.user.ID || h["X-Auth-Session-Id"] != r.TokenID ||
			h["X-Auth-Credential"] != "access_token" || h["X-Auth-User-Kind"] != "service" || h["X-Auth-Methods"] != "key" {
			t.Errorf("%s: %d %v", route, got.status, h)
		}
	}
	keys, _ := e.realm.Keys(context.Background(), m.user.ID)
	if keys[0].LastUsedAt == nil {
		t.Error("key use not recorded")
	}

	// Form encoding works too, as curl --data-urlencode sends it.
	c := e.challenge("api")
	form := url.Values{"challenge": {c}, "signature": {sign(t, m.signer, SignatureNamespace, c)}}.Encode()
	if f := e.req("api", "POST", keyPath, "application/x-www-form-urlencoded", form, nil); f.status != 200 {
		t.Errorf("form: %d %s", f.status, f.raw)
	}
}

func TestKeyLoginRefusals(t *testing.T) {
	e := newAuthEnv(t)
	m := e.machine("agent")
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	strangerSigner, _ := ssh.NewSignerFromKey(stranger)

	// A valid signature can be exchanged once.
	c := e.challenge("api")
	good := sign(t, m.signer, SignatureNamespace, c)
	if r := e.exchange("api", c, good, nil); r.status != 200 {
		t.Fatalf("first use: %d %s", r.status, r.raw)
	}
	if r := e.exchange("api", c, good, nil); r.status != 400 || r.Error != "invalid_challenge" {
		t.Errorf("replay: %d %s", r.status, r.raw)
	}

	cases := []struct {
		name   string
		route  string
		sig    func(c string) string
		chal   func(c string) string
		status int
		code   string
	}{
		{"unknown key", "api", func(c string) string { return sign(t, strangerSigner, SignatureNamespace, c) }, nil, 401, "invalid_credentials"},
		{"wrong namespace", "api", func(c string) string { return sign(t, m.signer, "git", c) }, nil, 401, "invalid_credentials"},
		{"other message", "api", func(c string) string { return sign(t, m.signer, SignatureNamespace, c+"x") }, nil, 401, "invalid_credentials"},
		{"garbage signature", "api", func(string) string { return "nope" }, nil, 401, "invalid_credentials"},
		{"forged challenge", "api", nil, func(c string) string { return c[:len(c)-2] + "AA" }, 400, "invalid_challenge"},
		{"no challenge", "api", nil, func(string) string { return "" }, 400, "invalid_challenge"},
		{"other application's challenge", "api", nil, func(string) string { return e.challenge("otherapi") }, 400, "invalid_challenge"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := e.challenge(tc.route)
			sig := sign(t, m.signer, SignatureNamespace, c)
			if tc.sig != nil {
				sig = tc.sig(c)
			}
			if tc.chal != nil {
				c = tc.chal(c)
				sig = sign(t, m.signer, SignatureNamespace, c)
			}
			r := e.exchange(tc.route, c, sig, nil)
			if r.status != tc.status || r.Error != tc.code || r.AccessToken != "" {
				t.Fatalf("%d %s", r.status, r.raw)
			}
		})
	}

	// Malformed requests.
	for name, body := range map[string]string{
		"extra field":   `{"challenge":"x","signature":"y","username":"z"}`,
		"missing field": `{"challenge":"x"}`,
		"not a string":  `{"challenge":1,"signature":"y"}`,
	} {
		if r := e.req("api", "POST", keyPath, "application/json", body, nil); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	// Access tokens are refused at the endpoint.
	_, secret := e.token("web", m.user.ID)
	if r := e.req("api", "GET", keyPath, "", "", bearer(secret)); r.status != 400 {
		t.Errorf("bearer at key endpoint: %d", r.status)
	}
	// Applications without the endpoint forward the path.
	before := e.downstreamHits()
	if r := e.req("cli", "GET", keyPath, "", "", bearer(secret)); r.status != 200 || e.downstreamHits() != before+1 {
		t.Errorf("cli: %d", r.status)
	}
}

// TestFailedKeyLoginLeavesNoTrace: a failed attempt does not use the
// challenge up. Only exchanges that verify with a registered key are
// remembered, so unauthenticated clients cannot fill the used set.
func TestFailedKeyLoginLeavesNoTrace(t *testing.T) {
	e := newAuthEnv(t)
	m := e.machine("agent")
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	ss, _ := ssh.NewSignerFromKey(stranger)
	c := e.challenge("api")
	e.exchange("api", c, sign(t, ss, SignatureNamespace, c), nil)
	e.exchange("api", c, "garbage", nil)
	if n := len(e.proxy.challenges.used); n != 0 {
		t.Fatalf("failed attempts left %d challenges in the used set", n)
	}
	if r := e.exchange("api", c, sign(t, m.signer, SignatureNamespace, c), nil); r.status != 200 {
		t.Fatalf("after failed attempts: %d %s", r.status, r.raw)
	}
	if n := len(e.proxy.challenges.used); n != 1 {
		t.Errorf("used set holds %d challenges, want 1", n)
	}
}

func TestKeyLoginAccountState(t *testing.T) {
	e := newAuthEnv(t)
	ctx := context.Background()
	m := e.machine("agent")
	if _, err := e.realm.SetStatus(ctx, m.user.ID, realm.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if r := e.keyLogin("api", m); r.status != 401 || !strings.Contains(e.audit.String(), "disabled") {
		t.Fatalf("disabled account: %d %s", r.status, r.raw)
	}
	// Keys survive disabling: the machine works again once enabled.
	e.realm.SetStatus(ctx, m.user.ID, realm.StatusActive)
	r := e.keyLogin("api", m)
	if r.status != 200 {
		t.Fatalf("re-enabled: %d %s", r.status, r.raw)
	}

	// A key removed behind the sessions database's back stops its tokens
	// at their next use (safety net).
	if _, err := e.realm.RemoveKey(ctx, m.user.ID, m.key.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.req("api", "GET", "/data", "", "", bearer(r.AccessToken)); got.status != 401 {
		t.Fatalf("token of removed key: %d", got.status)
	}
	if tok, _ := e.sessions.Token(ctx, r.TokenID); tok.Active || tok.RevokeReason != session.ReasonKeyRemoved {
		t.Errorf("token %+v", tok)
	}
	if r := e.keyLogin("api", m); r.status != 401 {
		t.Errorf("removed key: %d", r.status)
	}
}

func TestKeyLoginRateLimit(t *testing.T) {
	e := newAuthEnv(t)
	m := e.machine("agent")
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	ss, _ := ssh.NewSignerFromKey(stranger)
	for range 6 { // login_rate_limit.per_ip
		c := e.challenge("api")
		e.exchange("api", c, sign(t, ss, SignatureNamespace, c), nil)
	}
	r := e.keyLogin("api", m)
	if r.status != 429 || r.header.Get("Retry-After") == "" || r.Error != "rate_limited" {
		t.Fatalf("after failures: %d %s", r.status, r.raw)
	}
}

func TestChallenges(t *testing.T) {
	c := newChallenges(challengeTTL)
	now := time.Now()
	s := c.issue("api", now)
	if err := c.claim("other", s, now); !errors.Is(err, errChallenge) {
		t.Errorf("other app: %v", err)
	}
	if err := c.claim("api", s, now.Add(challengeTTL)); !errors.Is(err, errChallenge) {
		t.Errorf("expired: %v", err)
	}
	if err := c.claim("api", s, now.Add(time.Minute)); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if err := c.claim("api", s, now.Add(time.Minute)); !errors.Is(err, errChallenge) {
		t.Errorf("reuse: %v", err)
	}
	// Another process (another key) did not issue it.
	if err := newChallenges(challengeTTL).claim("api", c.issue("api", now), now); !errors.Is(err, errChallenge) {
		t.Errorf("foreign: %v", err)
	}

	// The used set is bounded; expired entries make room.
	c.max = 2
	c.claim("api", c.issue("api", now), now)
	if err := c.claim("api", c.issue("api", now), now); !errors.Is(err, errChallengeFull) {
		t.Errorf("full: %v", err)
	}
	later := now.Add(challengeTTL + time.Second)
	if err := c.claim("api", c.issue("api", later), later); err != nil {
		t.Errorf("after expiry: %v", err)
	}
	c.sweep(later.Add(challengeTTL))
	if len(c.used) != 0 {
		t.Errorf("sweep left %d", len(c.used))
	}
}

// TestKeyLoginWithOpenSSH runs the shell client of ADR 0021 against
// LoginProxy, with a key made and used by the real ssh-keygen.
func TestKeyLoginWithOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	e := newAuthEnv(t)
	ctx := context.Background()
	dir := t.TempDir()
	key := filepath.Join(dir, "id_ed25519")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "build@ci", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pub, _ := os.ReadFile(key + ".pub")
	u, err := e.realm.CreateServiceAccount(ctx, "ci-runner")
	if err != nil {
		t.Fatal(err)
	}
	if k, err := e.realm.AddKey(ctx, u.ID, string(pub), ""); err != nil || k.Name != "build@ci" {
		t.Fatalf("%+v %v", k, err)
	}

	c := e.challenge("api")
	cmd := exec.Command("ssh-keygen", "-Y", "sign", "-n", "loginproxy", "-f", key, "-q")
	cmd.Stdin = strings.NewReader(c)
	sig, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	r := e.exchange("api", c, string(sig), nil)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if got := e.req("api", "GET", "/x", "", "", bearer(r.AccessToken)); got.echo.Headers["X-Auth-User-Id"] != u.ID {
		t.Errorf("%d %v", got.status, got.echo.Headers)
	}
}
