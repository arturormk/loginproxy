package protocol

import "testing"

func TestIsReserved(t *testing.T) {
	reserved := []string{
		"X-Auth-User-Id",
		"x-auth-user-id",
		"X-AUTH-SESSION-ID",
		"X_Auth_User_Id",
		"x_auth_user_id",
		"X.Auth.User.Id",
		"X-Auth-",
		"X-Session-Data",
		"x_session_patch",
		"X-LoginProxy-Result",
		"x-loginproxy-anything",
	}
	for _, h := range reserved {
		if !IsReserved(h) {
			t.Errorf("IsReserved(%q) = false, want true", h)
		}
	}

	ordinary := []string{
		"Authorization",
		"X-Authorization",
		"X-Authentication",
		"X-Sessionid",
		"Cookie",
		"Content-Type",
		"X-Forwarded-For",
		"X-Gateway-Route",
	}
	for _, h := range ordinary {
		if IsReserved(h) {
			t.Errorf("IsReserved(%q) = true, want false", h)
		}
	}
}

func TestSameName(t *testing.T) {
	if !SameName("X-Gateway-Route", "x_gateway_route") {
		t.Error("expected alias to match")
	}
	if SameName("X-Gateway-Route", "X-Gateway-Routes") {
		t.Error("unexpected match")
	}
}
