package transitions

import (
	"testing"
	"time"
)

func TestBeginConfirmEnrollEndToEnd(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	e := &enrollTransitions{}
	beginR := e.BeginEnroll(userID, "", "")
	begin, _ := beginR.Response.(map[string]interface{})
	secret, _ := begin["secret"].(string)
	if secret == "" {
		t.Fatalf("BeginEnroll response missing secret: %+v", begin)
	}
	if uri, _ := begin["otpauthUrl"].(string); uri == "" {
		t.Fatalf("BeginEnroll response missing otpauthUrl: %+v", begin)
	}
	dataURL, _ := begin["qrCodeDataUrl"].(string)
	const pngPrefix = "data:image/png;base64,"
	if len(dataURL) < len(pngPrefix) || dataURL[:len(pngPrefix)] != pngPrefix {
		t.Fatalf("BeginEnroll qrCodeDataUrl doesn't look like a PNG data URL: %q", dataURL[:min(40, len(dataURL))])
	}

	// Wrong code is a normal (not error) rejection.
	badR := e.ConfirmEnroll(userID, "000000")
	bad, _ := badR.Response.(map[string]interface{})
	if bad["ok"] != false {
		t.Fatalf("ConfirmEnroll with wrong code = %+v, want ok=false", bad)
	}
	if badR.Error != nil {
		t.Fatalf("ConfirmEnroll with wrong code should not set r.Error: %v", badR.Error)
	}

	raw, err := decodeSecret(secret)
	if err != nil {
		t.Fatalf("decodeSecret: %v", err)
	}
	code := totpCode(raw, totpStep(time.Now()))

	okR := e.ConfirmEnroll(userID, code)
	ok, _ := okR.Response.(map[string]interface{})
	if ok["ok"] != true {
		t.Fatalf("ConfirmEnroll with correct code = %+v, want ok=true", ok)
	}
	codes, _ := ok["backupCodes"].([]string)
	if len(codes) != backupCodeCount {
		t.Fatalf("ConfirmEnroll returned %d backup codes, want %d", len(codes), backupCodeCount)
	}

	m := &manageTransitions{}
	statusR := m.Status(userID)
	status, _ := statusR.Response.(map[string]interface{})
	if status["enabled"] != true {
		t.Fatalf("Status after confirm = %+v, want enabled=true", status)
	}
	if status["backupCodesRemaining"] != backupCodeCount {
		t.Fatalf("Status backupCodesRemaining = %v, want %d", status["backupCodesRemaining"], backupCodeCount)
	}

	disableR := m.Disable(userID)
	disable, _ := disableR.Response.(map[string]interface{})
	if disable["ok"] != true {
		t.Fatalf("Disable = %+v", disable)
	}
	afterR := m.IsEnabled(userID)
	after, _ := afterR.Response.(map[string]interface{})
	if after["enabled"] != false {
		t.Fatalf("IsEnabled after Disable = %+v, want enabled=false", after)
	}
}

func TestConfirmEnrollWithoutBegin(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	e := &enrollTransitions{}
	r := e.ConfirmEnroll(userID, "123456")
	resp, _ := r.Response.(map[string]interface{})
	if resp["ok"] != false || resp["code"] != "expired" {
		t.Fatalf("ConfirmEnroll with no pending enrollment = %+v", resp)
	}
	if r.Error != nil {
		t.Fatalf("should not set r.Error: %v", r.Error)
	}
}

func TestCancelEnroll(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	e := &enrollTransitions{}
	e.BeginEnroll(userID, "", "")
	if _, found, _ := loadPending(userID); !found {
		t.Fatalf("expected a pending enrollment after BeginEnroll")
	}
	e.CancelEnroll(userID)
	if _, found, _ := loadPending(userID); found {
		t.Fatalf("expected no pending enrollment after CancelEnroll")
	}
}

func TestRegenerateBackupCodesRequiresEnabled(t *testing.T) {
	requireRedis(t)
	userID := testUserID(t)
	defer cleanupUser(t, userID)

	m := &manageTransitions{}
	r := m.RegenerateBackupCodes(userID)
	resp, _ := r.Response.(map[string]interface{})
	if resp["ok"] != false || resp["code"] != "not_enabled" {
		t.Fatalf("RegenerateBackupCodes for unenrolled user = %+v", resp)
	}
}
