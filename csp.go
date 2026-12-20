package plugin

import (
	"bytes"

	"github.com/gin-gonic/gin"
)

// HeaderCSPNonce carries the request's Content-Security-Policy nonce: Core
// makes a fresh one per request, sends a policy allowing only scripts that
// carry it, and signs this header like the others.
const HeaderCSPNonce = "X-ApiCoreX-CSP-Nonce"

// CSPNonce is the nonce every <script> on this response must carry —
// <script nonce="…">, inline or with src. Empty when Core sends no policy (or
// the request did not come through Core). With templ, put it on the render
// context once: templ.WithNonce(ctx, plugin.CSPNonce(c)), and write
// nonce={ templ.GetNonce(ctx) } on each script. Inline event handlers
// (onclick="…") never run under the policy; attach them from a script.
//
// Only base64 characters are passed on, so the value is safe in an attribute
// even where a template does not escape it.
func CSPNonce(c *gin.Context) string {
	n := c.GetHeader(HeaderCSPNonce)
	if len(n) == 0 || len(n) > 64 {
		return ""
	}
	for i := 0; i < len(n); i++ {
		b := n[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '/' || b == '=' || b == '-' || b == '_') {
			return ""
		}
	}
	return n
}

// AddCSPNonce puts nonce on every <script> tag in a ready-made HTML page — a
// statically exported front end (Next.js, Vite) whose markup no template
// renders, served with plugin.CSPNonce(c). With an empty nonce the page is
// returned as it is.
func AddCSPNonce(html []byte, nonce string) []byte {
	if nonce == "" {
		return html
	}
	return bytes.ReplaceAll(html, []byte("<script"), []byte(`<script nonce="`+nonce+`"`))
}
