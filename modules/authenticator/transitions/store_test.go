package transitions

import (
	"strings"
	"testing"
	"time"
)

func TestPendingLifecycle(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	if _, found, err := loadPending(userID); err != nil || found {
		t.Fatalf("loadPending before save: found=%v err=%v", found, err)
	}
	if err := savePending(userID, "SECRET123"); err != nil {
		t.Fatalf("savePending: %v", err)
	}
	got, found, err := loadPending(userID)
	if err != nil || !found || got != "SECRET123" {
		t.Fatalf("loadPending after save = %q found=%v err=%v", got, found, err)
	}
	if err := clearPending(userID); err != nil {
		t.Fatalf("clearPending: %v", err)
	}
	if _, found, err := loadPending(userID); err != nil || found {
		t.Fatalf("loadPending after clear: found=%v err=%v", found, err)
	}
}

func TestActivateAndDisable(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	if err := savePending(userID, "PENDINGSECRET"); err != nil {
		t.Fatalf("savePending: %v", err)
	}
	_, hashed, err := generateBackupCodes(3)
	if err != nil {
		t.Fatalf("generateBackupCodes: %v", err)
	}
	if err := activateSecret(userID, "REALSECRET", hashed); err != nil {
		t.Fatalf("activateSecret: %v", err)
	}

	secret, found, err := loadSecret(userID)
	if err != nil || !found || secret != "REALSECRET" {
		t.Fatalf("loadSecret after activate = %q found=%v err=%v", secret, found, err)
	}
	if _, found, _ := loadPending(userID); found {
		t.Fatalf("pending secret should be cleared once activated")
	}
	n, err := backupCodesRemaining(userID)
	if err != nil || n != 3 {
		t.Fatalf("backupCodesRemaining = %d err=%v, want 3", n, err)
	}

	if err := disableUser(userID); err != nil {
		t.Fatalf("disableUser: %v", err)
	}
	if _, found, _ := loadSecret(userID); found {
		t.Fatalf("secret should be gone after disable")
	}
	if n, _ := backupCodesRemaining(userID); n != 0 {
		t.Fatalf("backup codes should be gone after disable, got %d", n)
	}
}

func TestBackupCodesConsumeOnce(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	plain, hashed, err := generateBackupCodes(2)
	if err != nil {
		t.Fatalf("generateBackupCodes: %v", err)
	}
	if err := activateSecret(userID, "S", hashed); err != nil {
		t.Fatalf("activateSecret: %v", err)
	}

	ok, err := consumeBackupCode(userID, plain[0])
	if err != nil || !ok {
		t.Fatalf("first consume: ok=%v err=%v", ok, err)
	}
	ok, err = consumeBackupCode(userID, plain[0])
	if err != nil || ok {
		t.Fatalf("second consume of the same code should fail: ok=%v err=%v", ok, err)
	}
	// The other code is still good.
	ok, err = consumeBackupCode(userID, plain[1])
	if err != nil || !ok {
		t.Fatalf("consume of the untouched code: ok=%v err=%v", ok, err)
	}
	if n, _ := backupCodesRemaining(userID); n != 0 {
		t.Fatalf("expected 0 remaining, got %d", n)
	}

	// Case-insensitive, dash-optional input.
	plain2, hashed2, _ := generateBackupCodes(1)
	activateSecret(userID, "S", hashed2)
	noDash := plain2[0][:5] + plain2[0][6:] // strip the dash
	lower := strings.ToLower(noDash)
	ok, err = consumeBackupCode(userID, lower)
	if err != nil || !ok {
		t.Fatalf("case/format tolerant consume: ok=%v err=%v", ok, err)
	}
}

func TestAntiReplayMarker(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	if _, found, err := lastUsedStep(userID); err != nil || found {
		t.Fatalf("lastUsedStep before mark: found=%v err=%v", found, err)
	}
	if err := markStepUsed(userID, 42); err != nil {
		t.Fatalf("markStepUsed: %v", err)
	}
	step, found, err := lastUsedStep(userID)
	if err != nil || !found || step != 42 {
		t.Fatalf("lastUsedStep after mark = %d found=%v err=%v", step, found, err)
	}
}

func TestVerifyCodeEndToEnd_TOTPAndReplay(t *testing.T) {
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

	raw, _ := decodeSecret(secret)
	code := totpCode(raw, totpStep(time.Now()))

	v := &verifyTransitions{}
	r := v.VerifyCode(userID, code)
	resp, _ := r.Response.(map[string]interface{})
	if resp["valid"] != true {
		t.Fatalf("first VerifyCode = %+v, want valid=true", resp)
	}

	// Replaying the exact same code must now fail.
	r2 := v.VerifyCode(userID, code)
	resp2, _ := r2.Response.(map[string]interface{})
	if resp2["valid"] != false || resp2["reason"] != "already_used" {
		t.Fatalf("replayed VerifyCode = %+v, want valid=false reason=already_used", resp2)
	}
}

func TestVerifyCodeEndToEnd_NotEnabled(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	v := &verifyTransitions{}
	r := v.VerifyCode(userID, "123456")
	resp, _ := r.Response.(map[string]interface{})
	if resp["valid"] != false || resp["reason"] != "not_enabled" {
		t.Fatalf("VerifyCode for unenrolled user = %+v", resp)
	}
}
