package transitions

// authenticator/verify - checks a caller-supplied code against a user's
// enrolled TOTP secret, falling back to a one-time backup code if the
// input isn't 6 digits. A login form only ever collects one "code" field
// regardless of which kind the user typed, so verifyCode auto-detects
// instead of needing two call sites wired into every login flow.
//
// IssueLoginChallenge / VerifyLoginChallenge exist for exactly one
// reason: a host app's userId is very often *derived deterministically*
// from something public (zmist's own is a UUIDv5 of the account email -
// see its user/user.Id action), so it is not a secret. A login flow that
// checked the password, then asked the client to come back with
// {userId, code} for the second factor, would let anyone who knows an
// email address skip straight to brute-forcing that account's TOTP/backup
// codes without ever supplying a password. Minting an opaque, unguessable
// challengeId server-side after the password check - and having the
// second call carry the code alongside *that* instead of the userId -
// closes that hole (this is exactly the shape std-auth's auth/mfa.
// IssueChallenge/VerifyChallenge already use for zmist's email-code 2FA;
// this package can't depend on std-auth without giving up being
// self-contained, so it mints its own).

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/kuetix/engine/engine/domain"
	"github.com/kuetix/engine/engine/domain/interfaces"
	"github.com/kuetix/engine/engine/workflow"
)

const (
	loginChallengeKeyPrefix = "authenticator:loginchallenge:"
	loginChallengeTTL       = 5 * time.Minute
	loginChallengeMaxTries  = 5
)

type verifyTransitions struct {
	workflow.BaseServiceTransition
}

// NewVerifyTransitions is the DI constructor for the `authenticator/verify`
// class.
func NewVerifyTransitions() interfaces.ServiceTransitions {
	return &verifyTransitions{}
}

type codeCheck struct {
	valid     bool
	reason    string // set when !valid
	method    string // "totp" | "backup", set when valid
	remaining int    // backup codes left, set when method == "backup"
}

// checkCode is VerifyCode's core, shared with VerifyLoginChallenge. It
// never returns a non-nil error for an expected outcome (not enrolled,
// wrong code, replayed code) - only an actual Redis failure does.
func checkCode(userId, code string) (codeCheck, error) {
	userId = strings.TrimSpace(userId)
	code = strings.TrimSpace(code)
	if userId == "" || code == "" {
		return codeCheck{reason: "missing_input"}, nil
	}

	secret, found, err := loadSecret(userId)
	if err != nil {
		return codeCheck{}, err
	}
	if !found {
		return codeCheck{reason: "not_enabled"}, nil
	}

	if isTOTPFormat(code) {
		step, ok := verifyTOTPAt(secret, code, time.Now())
		if !ok {
			return codeCheck{reason: "code_mismatch"}, nil
		}
		last, hasLast, err := lastUsedStep(userId)
		if err != nil {
			return codeCheck{}, err
		}
		if hasLast && step <= last {
			return codeCheck{reason: "already_used"}, nil
		}
		if err := markStepUsed(userId, step); err != nil {
			return codeCheck{}, err
		}
		return codeCheck{valid: true, method: "totp"}, nil
	}

	ok, err := consumeBackupCode(userId, code)
	if err != nil {
		return codeCheck{}, err
	}
	if !ok {
		return codeCheck{reason: "code_mismatch"}, nil
	}
	remaining, err := backupCodesRemaining(userId)
	if err != nil {
		return codeCheck{}, err
	}
	return codeCheck{valid: true, method: "backup", remaining: remaining}, nil
}

func (c codeCheck) toResponse() map[string]interface{} {
	if !c.valid {
		return map[string]interface{}{"valid": false, "reason": c.reason}
	}
	resp := map[string]interface{}{"valid": true, "method": c.method}
	if c.method == "backup" {
		resp["backupCodesRemaining"] = c.remaining
	}
	return resp
}

// VerifyCode never sets r.Error for an unenrolled user, a wrong code, or a
// replayed one - those are expected outcomes a caller branches on via
// `valid`/`reason`, not server errors.
func (t *verifyTransitions) VerifyCode(userId string, code string) (r domain.FlowStepResult) {
	c, err := checkCode(userId, code)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = c.toResponse()
	return
}

// IssueLoginChallenge stakes a fresh opaque challengeId to (userId,
// username, email) for loginChallengeTTL - call this once a host app's
// login flow has verified the password and found the account has an
// authenticator enrolled, in place of handing the client the userId
// directly. VerifyLoginChallenge resolves it back.
func (t *verifyTransitions) IssueLoginChallenge(userId string, username string, email string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}
	id, err := randomChallengeID()
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	client := rdb()
	defer client.Close()
	err = client.HSet(bg(), loginChallengeKey(id), map[string]interface{}{
		"userId":   userId,
		"username": username,
		"email":    email,
	}).Err()
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	client.Expire(bg(), loginChallengeKey(id), loginChallengeTTL)

	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = map[string]interface{}{"challengeId": id}
	return
}

// VerifyLoginChallenge resolves challengeId back to the userId/username/
// email IssueLoginChallenge staked for it, checks code against that
// user's authenticator, and - only on a valid code - returns them so the
// caller can mint a session, exactly like std-auth's
// auth/mfa.VerifyChallenge does for zmist's email-code login flow.
// Consumes the challenge (deletes it) once a code validates, so it can't
// be reused to mint a second session; a wrong code leaves it standing (up
// to loginChallengeMaxTries) so the user can retry without restarting
// login from the password step.
func (t *verifyTransitions) VerifyLoginChallenge(challengeId string, code string) (r domain.FlowStepResult) {
	challengeId = strings.TrimSpace(challengeId)
	r.Success = true
	r.StatusCode = http.StatusOK
	if challengeId == "" {
		r.Response = map[string]interface{}{"valid": false, "reason": "missing_input", "message": "missing sign-in challenge"}
		return
	}

	client := rdb()
	defer client.Close()
	fields, err := client.HGetAll(bg(), loginChallengeKey(challengeId)).Result()
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	if len(fields) == 0 {
		r.Response = map[string]interface{}{"valid": false, "reason": "expired", "message": "sign-in challenge expired - please log in again"}
		return
	}

	tries, err := client.Incr(bg(), loginChallengeKey(challengeId)+":tries").Result()
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	client.Expire(bg(), loginChallengeKey(challengeId)+":tries", loginChallengeTTL)
	if tries > loginChallengeMaxTries {
		client.Del(bg(), loginChallengeKey(challengeId), loginChallengeKey(challengeId)+":tries")
		r.Response = map[string]interface{}{"valid": false, "reason": "too_many_attempts", "message": "too many attempts - please log in again"}
		return
	}

	userId := fields["userId"]
	c, err := checkCode(userId, code)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	if !c.valid {
		msg := "that code didn't match - try again"
		if c.reason == "not_enabled" {
			msg = "authenticator is no longer enabled for this account"
		}
		r.Response = map[string]interface{}{"valid": false, "reason": c.reason, "message": msg}
		return
	}

	client.Del(bg(), loginChallengeKey(challengeId), loginChallengeKey(challengeId)+":tries")
	r.Response = map[string]interface{}{
		"valid":    true,
		"method":   c.method,
		"userId":   userId,
		"username": fields["username"],
		"email":    fields["email"],
	}
	return
}

func loginChallengeKey(id string) string { return loginChallengeKeyPrefix + id }

func randomChallengeID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
