package admin

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/realm"
)

func TestInvitationsAPI(t *testing.T) {
	f := start(t)
	c := f.client

	ci, err := c.CreateInvitation(ctx, "community", CreateInvitationRequest{Name: "spring cohort", MaxUses: 3, ExpiresIn: "2d"})
	if err != nil {
		t.Fatal(err)
	}
	inv := ci.Invitation
	if !strings.HasPrefix(ci.Token, realm.InvitationPrefix) || inv.MaxUses != 3 || inv.Name != "spring cohort" ||
		inv.State != realm.InvitationActive || inv.ExpiresAt.Sub(inv.CreatedAt) != 48*time.Hour {
		t.Errorf("created %+v", ci)
	}
	if strings.Contains(f.logs.String(), ci.Token) {
		t.Error("invitation token logged")
	}
	def, err := c.CreateInvitation(ctx, "community", CreateInvitationRequest{Application: "forum"})
	if err != nil || def.Invitation.MaxUses != 1 || def.Invitation.Application != "forum" ||
		def.Invitation.ExpiresAt.Sub(def.Invitation.CreatedAt) != DefaultInvitationLifetime {
		t.Errorf("defaults %+v, %v", def, err)
	}

	for _, tc := range []struct {
		realm string
		req   CreateInvitationRequest
		code  string
	}{
		{"internal", CreateInvitationRequest{}, "registration_disabled"},
		{"community", CreateInvitationRequest{Application: "api"}, "invalid_invitation_request"},
		{"community", CreateInvitationRequest{ExpiresIn: "soon"}, "invalid_invitation_request"},
		{"community", CreateInvitationRequest{ExpiresIn: "400d"}, "invalid_invitation_request"},
		{"community", CreateInvitationRequest{MaxUses: -1}, "invalid_invitation_request"},
		{"nowhere", CreateInvitationRequest{}, "realm_not_found"},
	} {
		if _, err := c.CreateInvitation(ctx, tc.realm, tc.req); apiCode(err) != tc.code {
			t.Errorf("%s %+v: %v, want %s", tc.realm, tc.req, err, tc.code)
		}
	}

	list, err := c.Invitations(ctx, "community", "", false)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %v, %v", list, err)
	}
	if forum, _ := c.Invitations(ctx, "community", "forum", false); len(forum) != 1 || forum[0].ID != def.Invitation.ID {
		t.Errorf("filtered %v", forum)
	}
	revoked, err := c.RevokeInvitation(ctx, "community", inv.ID)
	if err != nil || revoked.State != realm.InvitationRevoked {
		t.Errorf("revoke = %+v, %v", revoked, err)
	}
	if got, err := c.Invitation(ctx, "community", inv.ID); err != nil || got.RevokeReason != "admin" {
		t.Errorf("show = %+v, %v", got, err)
	}
	if live, _ := c.Invitations(ctx, "community", "", false); len(live) != 1 {
		t.Errorf("%d live after revoke", len(live))
	}
	if all, _ := c.Invitations(ctx, "community", "", true); len(all) != 2 {
		t.Errorf("%d in total", len(all))
	}
	// Invitations are per realm.
	if _, err := c.Invitation(ctx, "internal", inv.ID); apiCode(err) != "invitation_not_found" {
		t.Errorf("cross-realm lookup: %v", err)
	}
	if !strings.Contains(f.logs.String(), "event=admin.invitation.revoke") {
		t.Error("revocation not audited")
	}
}

func TestApplicationKeysAPI(t *testing.T) {
	f := start(t)
	c := f.client

	apps, err := c.Applications(ctx)
	if err != nil || len(apps) != 3 || apps[1].Name != "forum" || !apps[1].Registration || len(apps[1].Capabilities) != 2 {
		t.Fatalf("applications = %+v, %v", apps, err)
	}

	ck, err := c.CreateAppKey(ctx, "forum", "production")
	if err != nil || !strings.HasPrefix(ck.Secret, "lpk1_") || ck.Key.Application != "forum" {
		t.Fatalf("CreateAppKey = %+v, %v", ck, err)
	}
	if strings.Contains(f.logs.String(), ck.Secret) {
		t.Error("key logged")
	}
	if _, err := c.CreateAppKey(ctx, "api", ""); apiCode(err) != "no_capabilities" {
		t.Errorf("key without capabilities: %v", err)
	}
	if _, err := c.CreateAppKey(ctx, "nope", ""); apiCode(err) != "application_not_found" {
		t.Errorf("unknown application: %v", err)
	}
	if keys, err := c.AppKeys(ctx, "forum", false); err != nil || len(keys) != 1 {
		t.Errorf("AppKeys = %v, %v", keys, err)
	}
	if err := c.RevokeAppKey(ctx, ck.Key.ID); err != nil {
		t.Fatal(err)
	}
	if k, err := c.AppKey(ctx, ck.Key.ID); err != nil || k.Active {
		t.Errorf("after revoke %+v, %v", k, err)
	}
	if keys, _ := c.AppKeys(ctx, "", false); len(keys) != 0 {
		t.Errorf("%d live keys after revoke", len(keys))
	}
	var ae *APIError
	if err := c.RevokeAppKey(ctx, "not-an-id"); !errors.As(err, &ae) || ae.Code != "application_key_not_found" || ae.Status != http.StatusNotFound {
		t.Errorf("unknown key: %v", err)
	}
}
