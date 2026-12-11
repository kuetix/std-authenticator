package transitions

// ---- TOTP (RFC 6238) over HOTP (RFC 4226), hand-rolled: no vendored otp
// library, same "no new dependency for a self-contained algorithm" call
// zmist's zmap admin 2FA and std-push's aes128gcm sibling made. The QR
// *rendering* in qrcode.go is the one place this package does reach for a
// tiny external dependency - correctly implementing spec Reed-Solomon
// block interleaving from scratch is a much larger, much easier place to
// get subtly, silently wrong than 30 lines of HMAC-SHA1 truncation. ----

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	totpDigits      = 6
	totpPeriod      = 30 * time.Second
	totpSkewSteps   = 1  // accept the current 30s step +/- 1, to absorb clock drift
	totpSecretBytes = 20 // 160 bits, RFC 4226's recommendation
)

// generateSecret mints a fresh random base32 TOTP secret (no padding,
// upper case) - the encoding every authenticator app (Google Authenticator,
// Authy, 1Password, Microsoft Authenticator, ...) expects for manual entry
// and the `secret=` otpauth:// param.
func generateSecret() (string, error) {
	buf := make([]byte, totpSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

func decodeSecret(secretBase32 string) ([]byte, error) {
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secretBase32)))
}

func totpStep(at time.Time) uint64 {
	return uint64(at.Unix()) / uint64(totpPeriod/time.Second)
}

// totpCode computes the RFC 4226 HOTP value for secret at the given
// time-step, truncated to totpDigits.
func totpCode(secret []byte, step uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], step)
	mac := hmac.New(sha1.New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) | (uint32(sum[offset+1]) << 16) | (uint32(sum[offset+2]) << 8) | uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < totpDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", totpDigits, code%mod)
}

// verifyTOTPAt checks a 6-digit code against secretBase32 for the step
// containing at, plus totpSkewSteps to either side. On success it returns
// the exact step that matched, so callers can enforce anti-replay
// (RFC 6238 SS5.2's "note the last successfully used timestep, refuse
// reuse") - a code is single-use even though it stays numerically valid
// for the rest of its 30s window.
func verifyTOTPAt(secretBase32, code string, at time.Time) (step uint64, ok bool) {
	if !isTOTPFormat(code) {
		return 0, false
	}
	secret, err := decodeSecret(secretBase32)
	if err != nil {
		return 0, false
	}
	base := totpStep(at)
	for skew := -totpSkewSteps; skew <= totpSkewSteps; skew++ {
		s := uint64(int64(base) + int64(skew))
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

func isTOTPFormat(code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// otpauthURL builds the otpauth://totp/... URI that authenticator apps
// scan (as a QR code) or accept as manual entry. issuer additionally
// prefixes the label ("Issuer:account") - the convention that makes an
// app group entries and show a recognizable name instead of a bare secret.
func otpauthURL(issuer, account, secret string) string {
	issuer = strings.TrimSpace(issuer)
	account = strings.TrimSpace(account)
	label := account
	if issuer != "" {
		label = issuer + ":" + account
	}
	q := url.Values{
		"secret":    {secret},
		"algorithm": {"SHA1"},
		"digits":    {strconv.Itoa(totpDigits)},
		"period":    {strconv.Itoa(int(totpPeriod / time.Second))},
	}
	if issuer != "" {
		q.Set("issuer", issuer)
	}
	return (&url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + label,
		RawQuery: q.Encode(),
	}).String()
}
