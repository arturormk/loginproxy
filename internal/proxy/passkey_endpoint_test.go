package proxy

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/protocol"
)

const pkPath = "/.auth/passkey"

type pkOptions struct {
	Mode      string `json:"mode"`
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
		RP        struct {
			ID, Name string
		} `json:"rp"`
		User struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"user"`
		Allow    []map[string]any `json:"allowCredentials"`
		Exclude  []map[string]any `json:"excludeCredentials"`
		UV       string           `json:"userVerification"`
		Selector struct {
			ResidentKey      string `json:"residentKey"`
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`
		Params []struct {
			Alg int `json:"alg"`
		} `json:"pubKeyCredParams"`
	} `json:"publicKey"`
}

func (b *browser) options(action string) (pkOptions, []byte) {
	b.e.t.Helper()
	rep := b.post(pkPath, `{"action":"`+action+`"}`)
	var o pkOptions
	if rep.status != 200 || json.Unmarshal([]byte(rep.raw), &o) != nil {
		b.e.t.Fatalf("%s: %d %s", action, rep.status, rep.raw)
	}
	if rep.header.Get("Cache-Control") != "no-store" {
		b.e.t.Errorf("%s: cache %q", action, rep.header.Get("Cache-Control"))
	}
	ch, err := base64.RawURLEncoding.DecodeString(o.PublicKey.Challenge)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return o, ch
}

func TestPasskeyScript(t *testing.T) {
	e := newPasskeyEnv(t)
	b := &browser{e: e, route: "app"}
	hits := e.downstreamHits()
	rep := b.send("GET", pkPath, "", "")
	if rep.status != 200 || !strings.HasPrefix(rep.header.Get("Content-Type"), "text/javascript") ||
		!strings.Contains(rep.raw, "window.LoginProxyPasskey") || rep.header.Get("ETag") == "" {
		t.Fatalf("script: %d %v", rep.status, rep.header)
	}
	rep = e.req("app", "GET", pkPath, "", "", map[string]string{"If-None-Match": rep.header.Get("ETag")})
	if rep.status != 304 {
		t.Errorf("revalidation: %d", rep.status)
	}
	if e.downstreamHits() != hits {
		t.Error("passkey endpoint was forwarded")
	}
}

func TestPasskeyEndpointCeremonies(t *testing.T) {
	e := newPasskeyEnv(t)
	pk := newPasskey()
	b := &browser{e: e, route: "app"}
	u := e.user("ana", "example-password")

	// Enrollment through enroll_options.
	if rep := b.post(pkPath, `{"action":"enroll_options"}`); rep.status != 409 {
		t.Errorf("enroll_options without enrollment: %d", rep.status)
	}
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	o, ch := b.options("enroll_options")
	if o.PublicKey.User.ID != base64.RawURLEncoding.EncodeToString(handle(t, u.ID)) || o.PublicKey.User.Name != "ana" ||
		o.PublicKey.RP.ID != "example.org" || o.PublicKey.RP.Name != "internal" || len(o.PublicKey.Params) != 3 ||
		o.PublicKey.Selector.ResidentKey != "required" || o.PublicKey.Selector.UserVerification != "required" {
		t.Errorf("creation options %+v", o)
	}
	if rep := b.post("/login", passkeyBody("passkey", pk.Register(ch))); result(rep) != "success" {
		t.Fatalf("enrollment: %v", rep.echo.Headers)
	}

	// Second step through login_options.
	b2 := &browser{e: e, route: "app"}
	b2.post("/login", `{"username":"ana","password":"example-password"}`)
	o, ch = b2.options("login_options")
	if o.Mode != "second_factor" || len(o.PublicKey.Allow) != 1 || o.PublicKey.UV != "preferred" || o.PublicKey.RPID != "example.org" {
		t.Errorf("second-step options %+v", o)
	}
	if rep := b2.post("/login", passkeyBody("passkey", pk.Assert(ch, nil))); result(rep) != "success" {
		t.Fatalf("second step: %v", rep.echo.Headers)
	}

	// Passwordless through login_options.
	b3 := &browser{e: e, route: "app"}
	o, ch = b3.options("login_options")
	if o.Mode != "passwordless" || len(o.PublicKey.Allow) != 0 || o.PublicKey.UV != "required" {
		t.Errorf("passwordless options %+v", o)
	}
	rep := b3.send("POST", "/login", "application/x-www-form-urlencoded",
		"next=%2Fhome&remember=on&passkey="+urlEscape(pk.Assert(ch, handle(t, u.ID))))
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pop" || rep.echo.Body != "next=%2Fhome" {
		t.Fatalf("form-encoded passwordless: %s %v", rep.echo.Body, rep.echo.Headers)
	}
}

func TestPasskeyManagement(t *testing.T) {
	e := newPasskeyEnv(t)
	pk := newPasskey()
	anon := &browser{e: e, route: "app"}
	if rep := anon.post(pkPath, `{"action":"list"}`); rep.status != 401 {
		t.Errorf("list without session: %d", rep.status)
	}
	for _, body := range []string{`{"action":"list","extra":1}`, `{"action":"fly"}`, `{}`} {
		if rep := anon.post(pkPath, body); rep.status != 400 {
			t.Errorf("%s: %d", body, rep.status)
		}
	}

	b := &browser{e: e, route: "app"}
	enrollPasskey(t, e, b, "ana", pk)

	// Add a second passkey.
	second := newPasskey()
	o, ch := b.options("add_options")
	if len(o.PublicKey.Exclude) != 1 || o.PublicKey.Selector.UserVerification != "required" {
		t.Errorf("add options %+v", o)
	}
	rep := b.post(pkPath, `{"action":"add","name":"Phone","credential":`+mustJSON(second.Register(ch))+`}`)
	var added struct{ ID, Name string }
	if rep.status != 201 || json.Unmarshal([]byte(rep.raw), &added) != nil || added.Name != "Phone" {
		t.Fatalf("add: %d %s", rep.status, rep.raw)
	}
	// The same response cannot add it twice.
	if rep := b.post(pkPath, `{"action":"add","credential":`+mustJSON(second.Register(ch))+`}`); rep.status != 400 {
		t.Errorf("replayed add: %d %s", rep.status, rep.raw)
	}
	// A registration without user verification is refused.
	third := newPasskey()
	third.Flags &^= 0x04
	_, ch = b.options("add_options")
	if rep := b.post(pkPath, `{"action":"add","credential":`+mustJSON(third.Register(ch))+`}`); rep.status != 400 || !strings.Contains(rep.raw, "invalid_passkey") {
		t.Errorf("add without UV: %d %s", rep.status, rep.raw)
	}

	rep = b.post(pkPath, `{"action":"list"}`)
	var listed struct {
		Passkeys []struct{ ID, Name string } `json:"passkeys"`
	}
	if rep.status != 200 || json.Unmarshal([]byte(rep.raw), &listed) != nil || len(listed.Passkeys) != 2 {
		t.Fatalf("list: %d %s", rep.status, rep.raw)
	}
	if rep := b.post(pkPath, `{"action":"rename","id":"`+added.ID+`","name":"Work phone"}`); rep.status != 200 || !strings.Contains(rep.raw, "Work phone") {
		t.Errorf("rename: %d %s", rep.status, rep.raw)
	}
	elsewhere := &browser{e: e, route: "app"}
	elsewhere.post("/login", `{"username":"ana","password":"example-password"}`)
	_, ch2 := elsewhere.options("login_options")
	if rep := elsewhere.post("/login", passkeyBody("passkey", pk.Assert(ch2, nil))); result(rep) != "success" {
		t.Fatalf("second browser: %v", rep.echo.Headers)
	}
	if rep := b.post(pkPath, `{"action":"remove","id":"`+added.ID+`"}`); rep.status != 204 {
		t.Errorf("remove: %d %s", rep.status, rep.raw)
	}
	// Other sessions end; this one continues.
	if rep := elsewhere.send("GET", "/page", "", ""); rep.echo.Headers[protocol.HeaderUserID] != "" {
		t.Errorf("other session survived a passkey removal")
	}
	if rep := b.send("GET", "/page", "", ""); rep.echo.Headers[protocol.HeaderUserID] == "" {
		t.Errorf("the removing session ended")
	}
	if rep := b.post(pkPath, `{"action":"remove","id":"`+listed.Passkeys[0].ID+`"}`); rep.status != 409 || !strings.Contains(rep.raw, "last_factor") {
		t.Errorf("remove last factor: %d %s", rep.status, rep.raw)
	}
	// Another account's passkey is not found.
	other := &browser{e: e, route: "app"}
	enrollPasskey(t, e, other, "bob", newPasskey())
	if rep := other.post(pkPath, `{"action":"rename","id":"`+listed.Passkeys[0].ID+`","name":"x"}`); rep.status != 404 {
		t.Errorf("rename another's: %d", rep.status)
	}

	// An older session must sign in again to add or remove.
	e.proxy.now = func() time.Time { return time.Now().Add(RecentAuthentication + time.Minute) }
	for _, action := range []string{"add_options", "remove"} {
		rep := b.post(pkPath, `{"action":"`+action+`","id":"`+listed.Passkeys[0].ID+`"}`)
		if rep.status != 403 || !strings.Contains(rep.raw, "reauthentication_required") {
			t.Errorf("%s from an old session: %d %s", action, rep.status, rep.raw)
		}
	}
	if rep := b.post(pkPath, `{"action":"list"}`); rep.status != 200 {
		t.Errorf("list from an old session: %d", rep.status)
	}
}

func urlEscape(s string) string {
	return strings.NewReplacer("%", "%25", "+", "%2B", "&", "%26", "=", "%3D", " ", "%20", "#", "%23").Replace(s)
}
