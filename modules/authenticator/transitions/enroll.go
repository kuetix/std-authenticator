package transitions

// authenticator/enroll - TOTP ("Google Authenticator"-style) enrollment.
//
// BeginEnroll mints a secret and stakes it *pending* (Redis, pendingTTL)
// rather than trusting the caller to echo it back on confirm - a captured
// BeginEnroll response is not, by itself, enough to finish enrollment,
// because ConfirmEnroll looks the secret back up server-side by userId
// instead of accepting one from the request body.

import (
	"net/http"
	"strings"
	"time"

	"github.com/kuetix/engine/engine/domain"
	"github.com/kuetix/engine/engine/domain/interfaces"
	"github.com/kuetix/engine/engine/workflow"
)

type enrollTransitions struct {
	workflow.BaseServiceTransition
}

// NewEnrollTransitions is the DI constructor for the `authenticator/enroll`
// class.
func NewEnrollTransitions() interfaces.ServiceTransitions {
	return &enrollTransitions{}
}

// BeginEnroll mints a fresh secret for userId, stakes it in Redis for
// pendingTTL, and returns it three ways: the raw secret (manual entry),
// an otpauth:// URI, and that URI rendered as a scannable QR code PNG
// (data: URL, ready for an <img src>). Calling it again before confirming
// replaces the pending secret - only one enrollment attempt is live per
// user at a time.
func (t *enrollTransitions) BeginEnroll(userId string, issuer string, accountLabel string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = "Zmist"
	}
	accountLabel = strings.TrimSpace(accountLabel)
	if accountLabel == "" {
		accountLabel = userId
	}

	secret, err := generateSecret()
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	if err := savePending(userId, secret); err != nil {
		return failResult(http.StatusInternalServerError, err)
	}

	uri := otpauthURL(issuer, accountLabel, secret)
	qrDataURL, err := qrPNGDataURL(uri)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}

	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = map[string]interface{}{
		"secret":        secret,
		"otpauthUrl":    uri,
		"qrCodeDataUrl": qrDataURL,
		"expiresInSec":  int(pendingTTL / time.Second),
	}
	return
}

// ConfirmEnroll proves userId can generate a valid code with the secret
// BeginEnroll staked for them, then turns the authenticator on and mints
// one-time backup codes. Neither "no pending enrollment" nor "wrong code"
// is a server error - both are expected outcomes the caller branches on
// via `ok`, same convention as std-auth's auth/mfa.VerifyChallenge.
func (t *enrollTransitions) ConfirmEnroll(userId string, code string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}

	secret, found, err := loadPending(userId)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	if !found {
		r.Success = true
		r.StatusCode = http.StatusOK
		r.Response = map[string]interface{}{"ok": false, "code": "expired", "error": "enrollment expired or was never started - request a new QR code"}
		return
	}
	if _, ok := verifyTOTPAt(secret, code, time.Now()); !ok {
		r.Success = true
		r.StatusCode = http.StatusOK
		r.Response = map[string]interface{}{"ok": false, "code": "invalid", "error": "that code didn't match - check the time on your device and try again"}
		return
	}

	plainCodes, hashedCodes, err := generateBackupCodes(backupCodeCount)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	if err := activateSecret(userId, secret, hashedCodes); err != nil {
		return failResult(http.StatusInternalServerError, err)
	}

	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = map[string]interface{}{"ok": true, "backupCodes": plainCodes}
	return
}

// CancelEnroll discards a pending (not-yet-confirmed) enrollment, e.g. the
// user closed the "scan this QR code" dialog without finishing. Never
// touches an already-confirmed secret - use Disable for that.
func (t *enrollTransitions) CancelEnroll(userId string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}
	if err := clearPending(userId); err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = map[string]interface{}{"ok": true}
	return
}
