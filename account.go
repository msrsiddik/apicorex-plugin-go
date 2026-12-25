package plugin

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Accounts are students and guardians: people who sign in with a phone code
// and a device key, outside any institution (Identity's accounts). Core
// resolves their access token — bound to the device key by a DPoP proof it
// checks on every request — and injects who they are as signed headers, with
// no tenant headers at all.
//
// An account reaches only the routes a plugin opens to accounts (ForAccounts).
// Every other non-public route refuses it at the gateway: a route written for
// staff, with no permission declared, would otherwise take any signed-in
// caller, and a student is one.

// Account headers Core injects for an account's request.
const (
	HeaderAccountID   = "X-ApiCoreX-Account-ID"
	HeaderAccountKind = "X-ApiCoreX-Account-Kind"
	// HeaderAccountApproved is "true" when the account's device is approved:
	// the account's first device, or one an approved device let in. A device
	// signed in with the phone's code alone, still waiting for that answer,
	// has no such header — nor does any request through a Core too old to
	// send it, so a route that needs it stays shut rather than open.
	HeaderAccountApproved = "X-ApiCoreX-Account-Approved"
)

// UserTypeAccount is X-ApiCoreX-User-Type for an account.
const UserTypeAccount = "account"

// Account kinds.
const (
	AccountStudent  = "student"
	AccountGuardian = "guardian"
)

// AccountID is the signed-in account's ID (ac_…), or "" when the caller is
// not an account.
func AccountID(c *gin.Context) string { return c.GetHeader(HeaderAccountID) }

// AccountKind is "student" or "guardian", or "" when the caller is not an
// account.
func AccountKind(c *gin.Context) string { return c.GetHeader(HeaderAccountKind) }

// AccountApproved reports whether the account's device is approved (see
// HeaderAccountApproved). False for anyone but an account.
func AccountApproved(c *gin.Context) bool {
	return UserType(c) == UserTypeAccount && c.GetHeader(HeaderAccountApproved) == "true"
}

// NotApprovedResponse is the 403 RequireApprovedAccount answers. The app
// asks the person to let this phone in from their earlier one.
type NotApprovedResponse struct {
	Error string `json:"error" example:"allow this phone from your earlier phone first"`
	Code  string `json:"code" example:"not_approved"`
}

// WrongKindResponse is the 403 RequireAccount answers another kind of
// account: code not_student on a students' route, not_guardian on a
// guardians', wrong_account_kind where more than one kind may come. The
// app says which account the action needs rather than "not allowed".
type WrongKindResponse struct {
	Error string `json:"error" example:"for a student's account"`
	Code  string `json:"code" example:"not_student"`
}

// wrongKind is the refusal for a route open to kinds.
func wrongKind(kinds []string) WrongKindResponse {
	if len(kinds) == 1 {
		switch kinds[0] {
		case AccountStudent:
			return WrongKindResponse{Error: "for a student's account", Code: "not_student"}
		case AccountGuardian:
			return WrongKindResponse{Error: "for a guardian's account", Code: "not_guardian"}
		}
	}
	return WrongKindResponse{Error: "not for this kind of account", Code: "wrong_account_kind"}
}

// ForAccounts opens a route to accounts as well as to staff. A route that
// only accounts may use adds RequireAccount.
func (p *Plugin) ForAccounts(path string) { p.accounts[path] = true }

// RequireAccount refuses a request that is not from an account — defence in
// depth behind Core, which sends an account only to routes opened with
// ForAccounts. kinds, when given, are the kinds allowed; another kind gets
// 403 WrongKindResponse.
func RequireAccount(kinds ...string) gin.HandlerFunc { return requireAccount(false, kinds) }

// RequireApprovedAccount is RequireAccount for a route that reaches records
// or acts for the account: a device still waiting for approval gets 403
// not_approved (NotApprovedResponse). Its sign-in took only a code sent to
// the account's phone, and a code can be read off someone else's screen.
func RequireApprovedAccount(kinds ...string) gin.HandlerFunc { return requireAccount(true, kinds) }

func requireAccount(approved bool, kinds []string) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, kind := AccountID(c), AccountKind(c)
		if id == "" || UserType(c) != UserTypeAccount {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "sign in with a student or guardian account"})
			return
		}
		if len(kinds) > 0 {
			ok := false
			for _, k := range kinds {
				ok = ok || k == kind
			}
			if !ok {
				c.AbortWithStatusJSON(http.StatusForbidden, wrongKind(kinds))
				return
			}
		}
		if approved && !AccountApproved(c) {
			c.AbortWithStatusJSON(http.StatusForbidden, NotApprovedResponse{
				Error: "allow this phone from your earlier phone first", Code: "not_approved"})
			return
		}
		c.Next()
	}
}
