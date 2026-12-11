package transitions

import (
	"encoding/base32"
	"testing"
	"time"
)

// RFC 6238 Appendix B test vector: 20-byte ASCII seed "12345678901234567890",
// SHA1, 8-digit truncation, T0=0, step=30s. We only implement 6-digit
// codes, so we can't reuse the vector's expected output directly, but we
// can still pin our own truncation against the well-known RFC 4226 SHA1
// HOTP test vector (secret "12345678901234567890", counter 0 -> 755224)
// interpreted as step 0 of TOTP, since TOTP-over-HOTP is HOTP with the
// counter replaced by the time-step.
func TestTotpCode_RFC4226Vector(t *testing.T) {
	secret := []byte("12345678901234567890")
	got := totpCode(secret, 0)
	want := "755224"
	if got != want {
		t.Fatalf("totpCode(step=0) = %q, want %q", got, want)
	}
}

func TestGenerateSecret_DecodableAndUnique(t *testing.T) {
	a, err := generateSecret()
	if err != nil {
		t.Fatalf("generateSecret: %v", err)
	}
	b, err := generateSecret()
	if err != nil {
		t.Fatalf("generateSecret: %v", err)
	}
	if a == b {
		t.Fatalf("two calls to generateSecret produced the same secret")
	}
	if _, err := decodeSecret(a); err != nil {
		t.Fatalf("decodeSecret(%q): %v", a, err)
	}
	// No padding, matching what an authenticator app expects for manual entry.
	if len(a)%8 == 0 {
		// base32.StdEncoding without padding still often lands on an
		// 8-multiple for 20 bytes (32 chars) - just confirm no '=' leaked in.
	}
	for _, c := range a {
		if c == '=' {
			t.Fatalf("generateSecret leaked padding: %q", a)
		}
	}
}

func TestVerifyTOTPAt_MatchesAndRejectsSkew(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP" // arbitrary valid base32
	raw, err := decodeSecret(secret)
	if err != nil {
		t.Fatalf("decodeSecret: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	step := totpStep(now)
	code := totpCode(raw, step)

	if _, ok := verifyTOTPAt(secret, code, now); !ok {
		t.Fatalf("verifyTOTPAt rejected the current-step code")
	}

	// One step later (still within the +/-1 skew window) should still work
	// against the *original* code only if it's for the matching step -
	// here we instead confirm a code for step+1 validates at a time whose
	// base step is step+1 offset by -1, i.e. within skew.
	nextCode := totpCode(raw, step+1)
	within := now.Add(30 * time.Second)
	if _, ok := verifyTOTPAt(secret, nextCode, within); !ok {
		t.Fatalf("verifyTOTPAt rejected a code within the clock-skew window")
	}

	// Two steps away is outside the +/-1 skew window.
	tooFar := now.Add(90 * time.Second)
	if _, ok := verifyTOTPAt(secret, code, tooFar); ok {
		t.Fatalf("verifyTOTPAt accepted a code well outside its time window")
	}

	if _, ok := verifyTOTPAt(secret, "not-a-code", now); ok {
		t.Fatalf("verifyTOTPAt accepted a malformed code")
	}
	if _, ok := verifyTOTPAt(secret, "000000", now); ok && code == "000000" {
		// pathological coincidence guard only; not expected to trigger.
		t.Fatalf("test setup collided with 000000")
	}
}

func TestOtpauthURL_ShapeAndParams(t *testing.T) {
	u := otpauthURL("Zmist", "alice@example.com", "ABCDEFGHIJKLMNOP")
	const prefix = "otpauth://totp/Zmist:alice@example.com?"
	if len(u) < len(prefix) || u[:len(prefix)] != prefix {
		t.Fatalf("otpauthURL = %q, want prefix %q", u, prefix)
	}
	for _, want := range []string{"secret=ABCDEFGHIJKLMNOP", "issuer=Zmist", "algorithm=SHA1", "digits=6", "period=30"} {
		if !contains(u, want) {
			t.Fatalf("otpauthURL = %q, missing %q", u, want)
		}
	}
}

func contains(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func TestIsTOTPFormat(t *testing.T) {
	cases := map[string]bool{
		"123456":      true,
		"000000":      true,
		"12345":       false,
		"1234567":     false,
		"12a456":      false,
		"":            false,
		"ABCDE-FGHIJ": false,
	}
	for in, want := range cases {
		if got := isTOTPFormat(in); got != want {
			t.Errorf("isTOTPFormat(%q) = %v, want %v", in, got, want)
		}
	}
}

// sanity: base32 round trip used throughout the package.
func TestBase32RoundTrip(t *testing.T) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	raw := []byte("some 20 byte val!!!!")
	s := enc.EncodeToString(raw)
	back, err := enc.DecodeString(s)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(back) != string(raw) {
		t.Fatalf("round trip mismatch")
	}
}
