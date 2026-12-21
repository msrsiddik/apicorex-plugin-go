package plugin

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// HeaderStepUpAt is when the session's owner last proved who they are, in unix
// seconds: at sign-in, then whenever they confirm with a code at Identity's
// /auth/step-up. Core forwards it signed, like every X-ApiCoreX-* header.
// Absent when there is no proof to report, which includes someone else using
// the owner's device through a PIN switch.
const HeaderStepUpAt = "X-ApiCoreX-Step-Up-At"

// StepUpWindow is how long proof counts for a sensitive action unless a route
// asks for less: adding or removing a guardian, changing a phone, paying,
// approving a join request, revoking a device, deleting an account.
const StepUpWindow = 10 * time.Minute

// stepUpSkew allows for Identity's clock running a little ahead of this one.
const stepUpSkew = time.Minute

// StepUpPath is Identity's step-up API, through Core: GET for the session's
// state, POST …/start for a code, POST …/verify to confirm it.
const StepUpPath = "/auth/step-up"

// AccountStepUpPath is the same for a student's or guardian's account: the
// device's step-up key (fingerprint or screen lock) or a code to the
// account's phone.
const AccountStepUpPath = "/accounts/step-up"

// stepUpPathFor is where the caller confirms.
func stepUpPathFor(c *gin.Context) string {
	if UserType(c) == UserTypeAccount {
		return AccountStepUpPath
	}
	return StepUpPath
}

// StepUpAt is when the session last proved who it is; zero when Core reported
// nothing.
func StepUpAt(c *gin.Context) time.Time {
	v := c.GetHeader(HeaderStepUpAt)
	if v == "" {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(v, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// SteppedUpWithin reports whether the session proved who it is in the last d.
func SteppedUpWithin(c *gin.Context, d time.Duration) bool {
	at := StepUpAt(c)
	if at.IsZero() {
		return false
	}
	age := time.Since(at)
	return age <= d && age >= -stepUpSkew
}

// StepUpRequiredResponse is the 403 a sensitive route answers without fresh
// proof. The client confirms through Identity (StepUpPath) and repeats the
// request; nothing about the request itself was wrong.
type StepUpRequiredResponse struct {
	Error string `json:"error" example:"confirm it is you first"`
	Code  string `json:"code" example:"step_up_required"`
	// MaxAgeSeconds is how recent the proof must be for this route.
	MaxAgeSeconds int `json:"max_age_seconds" example:"600"`
	// StepUp is where to confirm.
	StepUp string `json:"step_up" example:"/auth/step-up"`
}

// RequireStepUp turns a request away with 403 step_up_required unless the
// session proved who it is in the last window (0 means StepUpWindow). Put it
// after authentication on the routes that would hurt most in the wrong hands.
//
// The check reads only Core's signed header, so it costs nothing per request;
// which is also why it depends on the header signature check
// running in enforce (Core asks for it, or APICOREX_HEADER_SIGNING):
// without it, a caller reaching this plugin directly could claim any time it
// likes.
func RequireStepUp(window time.Duration) gin.HandlerFunc {
	if window <= 0 {
		window = StepUpWindow
	}
	return func(c *gin.Context) {
		if SteppedUpWithin(c, window) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, StepUpRequiredResponse{
			Error:         "confirm it is you first",
			Code:          "step_up_required",
			MaxAgeSeconds: int(window.Seconds()),
			StepUp:        stepUpPathFor(c),
		})
	}
}
