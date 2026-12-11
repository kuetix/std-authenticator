package transitions

import (
	"testing"
	"time"
)

func TestLoginChallengeEndToEnd(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	secret, err := generateSecret()
	if err != nil {
		t.Fatalf("generateSecret: %v", err)
	}
	if err := activateSecret(userID, secret, nil); err != nil {
		t.Fatalf("activateSecret: %v", err)
	}

	v := &verifyTransitions{}
	issueR := v.IssueLoginChallenge(userID, "alice", "alice@example.com")
	issue, _ := issueR.Response.(map[string]interface{})
	challengeID, _ := issue["challengeId"].(string)
	if challengeID == "" {
		t.Fatalf("IssueLoginChallenge response missing challengeId: %+v", issue)
	}

	// Wrong code leaves the challenge standing.
	wrongR := v.VerifyLoginChallenge(challengeID, "000000")
	wrong, _ := wrongR.Response.(map[string]interface{})
	if wrong["valid"] != false {
		t.Fatalf("VerifyLoginChallenge with wrong code = %+v", wrong)
	}

	raw, _ := decodeSecret(secret)
	code := totpCode(raw, totpStep(time.Now()))

	okR := v.VerifyLoginChallenge(challengeID, code)
	ok, _ := okR.Response.(map[string]interface{})
	if ok["valid"] != true || ok["userId"] != userID || ok["email"] != "alice@example.com" || ok["username"] != "alice" {
		t.Fatalf("VerifyLoginChallenge with correct code = %+v", ok)
	}

	// The challenge is single-use - a second attempt, even with a
	// still-numerically-valid code, must fail because the challenge
	// itself is gone.
	reuseR := v.VerifyLoginChallenge(challengeID, code)
	reuse, _ := reuseR.Response.(map[string]interface{})
	if reuse["valid"] != false || reuse["reason"] != "expired" {
		t.Fatalf("reused challengeId = %+v, want valid=false reason=expired", reuse)
	}
}

func TestLoginChallengeUnknownUserIdIsNotASecretLeak(t *testing.T) {
	requireRedis(t)
	// A challenge for a userId with nothing enrolled must simply fail
	// closed (not_enabled), never a server error - a caller who somehow
	// obtained a bogus/unenrolled challenge learns nothing extra.
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	v := &verifyTransitions{}
	issueR := v.IssueLoginChallenge(userID, "bob", "bob@example.com")
	issue, _ := issueR.Response.(map[string]interface{})
	challengeID, _ := issue["challengeId"].(string)

	r := v.VerifyLoginChallenge(challengeID, "123456")
	resp, _ := r.Response.(map[string]interface{})
	if resp["valid"] != false || resp["reason"] != "not_enabled" {
		t.Fatalf("VerifyLoginChallenge for unenrolled user = %+v", resp)
	}
}

func TestLoginChallengeMaxAttempts(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	secret, err := generateSecret()
	if err != nil {
		t.Fatalf("generateSecret: %v", err)
	}
	if err := activateSecret(userID, secret, nil); err != nil {
		t.Fatalf("activateSecret: %v", err)
	}

	v := &verifyTransitions{}
	issueR := v.IssueLoginChallenge(userID, "carol", "carol@example.com")
	issue, _ := issueR.Response.(map[string]interface{})
	challengeID, _ := issue["challengeId"].(string)

	for i := 0; i < loginChallengeMaxTries; i++ {
		r := v.VerifyLoginChallenge(challengeID, "000000")
		resp, _ := r.Response.(map[string]interface{})
		if resp["reason"] == "too_many_attempts" {
			t.Fatalf("hit too_many_attempts too early, on attempt %d", i+1)
		}
	}
	r := v.VerifyLoginChallenge(challengeID, "000000")
	resp, _ := r.Response.(map[string]interface{})
	if resp["reason"] != "too_many_attempts" {
		t.Fatalf("expected too_many_attempts after %d tries, got %+v", loginChallengeMaxTries+1, resp)
	}
}
