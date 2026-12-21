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

// ForAccounts opens a route to accounts as well as to staff. A route that
// only accounts may use adds RequireAccount.
func (p *Plugin) ForAccounts(path string) { p.accounts[path] = true }

// RequireAccount refuses a request that is not from an account — defence in
// depth behind Core, which sends an account only to routes opened with
// ForAccounts. kinds, when given, are the kinds allowed.
func RequireAccount(kinds ...string) gin.HandlerFunc {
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
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "not for this kind of account"})
				return
			}
		}
		c.Next()
	}
}
