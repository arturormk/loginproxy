// Package protocol defines the header names of the trusted HTTP identity
// protocol between LoginProxy and downstream applications, and the rules for
// recognising header names that are reserved for it.
package protocol

import "strings"

// Identity headers inserted by LoginProxy into forwarded requests.
// The names are provisional (BLUEPRINT §10).
const (
	HeaderUserID    = "X-Auth-User-Id"
	HeaderSessionID = "X-Auth-Session-Id"
	// HeaderCredential says how the request authenticated: "session"
	// (browser cookie) or "access_token" (bearer token). With an access
	// token, HeaderSessionID is the token's stable UUID.
	HeaderCredential = "X-Auth-Credential"
	// HeaderUserKind is "person" or "service".
	HeaderUserKind = "X-Auth-User-Kind"
	// HeaderMethods lists how the credential was authenticated,
	// comma-separated: pwd, otp, rec (a recovery code) and pop (a
	// passkey) for sessions; token for access tokens, or key for tokens
	// obtained by SSH key login (ADRs 0020 to 0022).
	HeaderMethods = "X-Auth-Methods"
)

// Credential types reported in HeaderCredential.
const (
	CredentialSession     = "session"
	CredentialAccessToken = "access_token"
)

// Authentication operation headers, inserted into forwarded requests to
// configured authentication endpoints (docs/PROTOCOL.md).
const (
	// HeaderOperation names the operation: login, logout, logout_all,
	// password or register.
	HeaderOperation = "X-Auth-Operation"
	// HeaderResult is "success", "failure" or "pending" (ADR 0020).
	HeaderResult = "X-Auth-Result"
	// HeaderPending says what a pending login needs next: "totp" (a
	// code), "totp_enrollment" (setting up an authenticator), and in realms
	// with passkeys "second_factor" (a code or a passkey) or
	// "factor_enrollment" (an authenticator or a passkey).
	HeaderPending = "X-Auth-Pending"
	// HeaderFactors lists the factors a pending result accepts: "totp",
	// "passkey" or "totp,passkey" (ADR 0022).
	HeaderFactors = "X-Auth-Factors"
	// HeaderResultReason explains a failure: invalid_credentials,
	// unauthenticated, password_policy, invalid_invitation,
	// username_unavailable, invalid_username, invalid_code,
	// pending_expired, enrollment_closed or invalid_passkey.
	HeaderResultReason = "X-Auth-Result-Reason"
	// HeaderResultDetail refines password_policy and invalid_username
	// failures with the rule that was violated, e.g. too_short.
	HeaderResultDetail = "X-Auth-Result-Detail"
	// HeaderEndedSessionID and HeaderEndedUserID identify the session a
	// logout ended. They are deliberately distinct from the identity
	// headers: a logged-out identity is never presented as authenticated.
	HeaderEndedSessionID = "X-Auth-Ended-Session-Id"
	HeaderEndedUserID    = "X-Auth-Ended-User-Id"
	// HeaderInvitationID identifies the invitation a successful
	// registration used. It is the invitation's public UUID, never its
	// token.
	HeaderInvitationID = "X-Auth-Invitation-Id"
	// HeaderRecoveryCodes is "available" on the success that completes an
	// enrollment: the application's mfa_setup endpoint shows them once.
	HeaderRecoveryCodes = "X-Auth-Recovery-Codes"
)

// Session variable headers (ADR 0013). Values are base64url-encoded JSON
// objects.
const (
	// HeaderSessionData and HeaderSessionVersion carry the application's
	// variables on requests with a live browser session, when the
	// application enabled them.
	HeaderSessionData    = "X-LoginProxy-Session-Data"
	HeaderSessionVersion = "X-LoginProxy-Session-Version"
	// HeaderSessionPatch, on a downstream response, is a merge patch to
	// apply; HeaderSessionIfVersion optionally makes it conditional.
	HeaderSessionPatch     = "X-LoginProxy-Session-Patch"
	HeaderSessionIfVersion = "X-LoginProxy-Session-If-Version"
)

// DefaultRouteHeader is the header through which the trusted ingress (NGINX)
// names the route of a request, unless configured otherwise.
const DefaultRouteHeader = "X-Gateway-Route"

// reservedPrefixes are the normalised prefixes of every header name reserved
// for the internal protocol. Any header whose normalised name starts with one
// of these is removed from client requests and from downstream responses.
var reservedPrefixes = []string{
	"X-AUTH-",
	"X-SESSION-",
	"X-LOGINPROXY-",
}

// Normalize maps a header name onto the form used for reserved-name
// comparisons: upper case, with every character that is not an ASCII letter
// or digit replaced by '-'.
//
// Header names are case-insensitive, and many server environments (CGI, PHP,
// WSGI, Rack, ...) also fold '-' and '_' together, so that "X-Auth-User-Id"
// and "X_Auth_User_Id" reach the application under the same variable name.
// Comparing normalised names stops a client from smuggling a reserved header
// past the sanitiser under such an alias.
func Normalize(name string) string {
	b := make([]byte, len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - ('a' - 'A')
		case (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			b[i] = c
		default:
			b[i] = '-'
		}
	}
	return string(b)
}

// IsReserved reports whether name, or an alias of it, belongs to the
// LoginProxy internal protocol namespace.
func IsReserved(name string) bool {
	n := Normalize(name)
	for _, p := range reservedPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// SameName reports whether two header names are equal after normalisation.
func SameName(a, b string) bool {
	return Normalize(a) == Normalize(b)
}
