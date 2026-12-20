package plugin

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// Who a request actually came from.
//
// A plugin never talks to the internet. Core proxies to it, so the address on
// the socket is always Core's, and the caller's is somewhere in
// X-Forwarded-For — which is a header, which means it is whatever the caller
// chose to send plus whatever the proxies in between appended.
//
// This is the same rule the Header* constants are governed by, one file over:
// **an injected header a plugin trusts is a spoofed identity if a caller can
// set it.** Core strips the ApiCoreX headers on the way in for exactly that
// reason. X-Forwarded-For cannot be stripped — it is how the address travels at
// all — so it has to be read in the one way that does not trust the sender.
//
// # Why the default was wrong
//
// gin.New() trusts every proxy (0.0.0.0/0) with ForwardedByClientIP on, and
// resolves c.ClientIP() by walking X-Forwarded-For from the right until it
// finds an address that is *not* a trusted proxy. Trusting everything means it
// never finds one and returns the **leftmost** entry — the one furthest from
// us, appended by nobody, chosen entirely by the caller.
//
// So `c.ClientIP()` in a plugin returned a value the caller could set to
// anything, in one header, with no error and nothing in a log. Anything counting
// per-address — a rate limit on an OTP, on a login, on a public form — counted
// a number the sender picked, which is not a limit.
//
// # How this reads it instead
//
// Go's httputil.ReverseProxy, which Core uses, **appends** the address it saw
// to X-Forwarded-For. The rightmost entry is therefore the only one written by
// something we run; everything left of it was supplied by whoever called Core,
// and is evidence of nothing.
//
//	X-Forwarded-For: 1.2.3.4, 9.9.9.9, <what Core's socket saw>
//	                 └── the caller wrote these two ──┘
//
// With another proxy in front of Core — a TLS terminator, an ingress — the
// rightmost is that proxy and the caller's is one further left, which is
// deployment knowledge and so is configuration: Config.ExtraTrustedProxies.
// Counted rather than listed by address, because in a container network those
// addresses are assigned by the scheduler and change without notice, and a
// trusted-proxy list that is wrong fails open.
//
// If the header is shorter than the hops we are told to expect, that is a
// request that did not come through the proxies it should have, so it falls
// back to the socket. Short is not a reason to reach further left.

// ClientIP returns the address the request came from, or Core's when there is
// nothing trustworthy to read.
//
// Use this, not c.ClientIP(), for anything that counts by address. c.ClientIP()
// is left truthful rather than removed — New() stops it consulting the header,
// so it reports the peer, which is Core.
func ClientIP(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	// Core read it already, knowing how many proxies stand in front of it,
	// and signed it: on a request whose signature checked out that is the
	// answer, with no arithmetic here to get wrong.
	if c.GetBool(coreVerifiedKey) {
		if ip := parseIP(c.GetHeader(HeaderClientIP)); ip != "" {
			return ip
		}
	}
	peer := peerIP(c.Request)
	forwarded := forwardedChain(c.Request)
	// The rightmost entry is the one our own proxy wrote; each configured extra
	// proxy in front of Core moves the caller one place further left.
	i := len(forwarded) - 1 - trustedHops(c)
	if i < 0 || i >= len(forwarded) {
		return peer
	}
	return forwarded[i]
}

// forwardedChain is X-Forwarded-For as a list of addresses that parse.
//
// Anything that is not an address is dropped rather than passed on: it is a
// value from the network, and returning it would put an arbitrary string into
// whatever counts or logs the result.
func forwardedChain(r *http.Request) []string {
	var out []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(header, ",") {
			part = strings.TrimSpace(part)
			// A bracketed IPv6 address, with or without a port, is still one.
			if host, _, err := net.SplitHostPort(part); err == nil {
				part = host
			}
			part = strings.Trim(part, "[]")
			if net.ParseIP(part) != nil {
				out = append(out, part)
			}
		}
	}
	return out
}

// peerIP is the address on the socket — Core's, in any real deployment.
func peerIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// trustedHopsKey carries the deployment's proxy count from New() to ClientIP.
//
// In the context rather than a package variable so that two plugins in one
// process — which is what a test binary is — cannot overwrite each other's.
const trustedHopsKey = "apicorex.trusted_hops"

// trustedHops is how many proxies sit in front of Core. Zero unless the
// deployment says otherwise, which is the common case: Core is the only hop.
func trustedHops(c *gin.Context) int {
	if v, ok := c.Get(trustedHopsKey); ok {
		if n, ok := v.(int); ok && n > 0 {
			return n
		}
	}
	return 0
}

// withTrustedHops publishes the count to every request.
func withTrustedHops(n int) gin.HandlerFunc {
	return func(c *gin.Context) {
		if n > 0 {
			c.Set(trustedHopsKey, n)
		}
		c.Next()
	}
}

// HeaderClientIP and HeaderClientASN are the caller's address and its network
// (autonomous system number), as Core read them, sent under Core's signature.
const (
	HeaderClientIP  = "X-ApiCoreX-Client-IP"
	HeaderClientASN = "X-ApiCoreX-Client-ASN"
)

// ClientASN is the network announcing the caller's address, from Core's
// signed header; 0 when Core sent none (no ASN data, an address in no
// network) or the request's signature was not checked.
//
// For a lane that needs a limit across many addresses — an SMS code to
// whoever asks — never for ordinary traffic: one mobile operator's ASN is
// millions of people.
func ClientASN(c *gin.Context) uint32 {
	if c == nil || !c.GetBool(coreVerifiedKey) {
		return 0
	}
	n, err := strconv.ParseUint(c.GetHeader(HeaderClientASN), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func parseIP(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
