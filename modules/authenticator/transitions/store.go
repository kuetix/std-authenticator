package transitions

// Redis layout, all keyed by the host app's userId (an opaque string -
// this package has no notion of what a "user" is beyond that key):
//
//   authenticator:pending:<userId>   STRING  base32 secret, TTL pendingTTL
//                                     - staked by BeginEnroll, consumed (or
//                                     replaced, or left to expire) by
//                                     ConfirmEnroll/CancelEnroll. Never the
//                                     enrolled secret itself.
//   authenticator:secret:<userId>    STRING  base32 secret, no TTL - only
//                                     ever written by ConfirmEnroll once
//                                     the caller proves they can generate
//                                     a valid code with it. Presence of
//                                     this key IS "enabled" - no separate
//                                     bool to drift out of sync with it.
//   authenticator:backup:<userId>    LIST    bcrypt hashes of unused
//                                     one-time backup codes.
//   authenticator:lastused:<userId>  STRING  last TOTP step successfully
//                                     verified, TTL 3*period - anti-replay
//                                     (see totp.go's verifyTOTPAt doc).

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

const (
	pendingKeyPrefix  = "authenticator:pending:"
	secretKeyPrefix   = "authenticator:secret:"
	backupKeyPrefix   = "authenticator:backup:"
	lastUsedKeyPrefix = "authenticator:lastused:"

	pendingTTL      = 10 * time.Minute
	backupCodeCount = 10
)

func pendingKey(userID string) string  { return pendingKeyPrefix + strings.TrimSpace(userID) }
func secretKey(userID string) string   { return secretKeyPrefix + strings.TrimSpace(userID) }
func backupKey(userID string) string   { return backupKeyPrefix + strings.TrimSpace(userID) }
func lastUsedKey(userID string) string { return lastUsedKeyPrefix + strings.TrimSpace(userID) }

func savePending(userID, secret string) error {
	client := rdb()
	defer client.Close()
	return client.Set(bg(), pendingKey(userID), secret, pendingTTL).Err()
}

func loadPending(userID string) (secret string, found bool, err error) {
	client := rdb()
	defer client.Close()
	v, err := client.Get(bg(), pendingKey(userID)).Result()
	if err == redis.Nil {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func clearPending(userID string) error {
	client := rdb()
	defer client.Close()
	return client.Del(bg(), pendingKey(userID)).Err()
}

func loadSecret(userID string) (secret string, found bool, err error) {
	client := rdb()
	defer client.Close()
	v, err := client.Get(bg(), secretKey(userID)).Result()
	if err == redis.Nil {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// activateSecret turns 2FA on: persists secret as the enrolled secret,
// replaces any backup codes with hashedCodes, and clears the pending
// enrollment + any stale anti-replay marker from a previous enrollment.
func activateSecret(userID, secret string, hashedCodes []string) error {
	client := rdb()
	defer client.Close()
	pipe := client.TxPipeline()
	pipe.Set(bg(), secretKey(userID), secret, 0)
	replaceBackupCodesPipe(pipe, userID, hashedCodes)
	pipe.Del(bg(), pendingKey(userID))
	pipe.Del(bg(), lastUsedKey(userID))
	_, err := pipe.Exec(bg())
	return err
}

// disableUser wipes every trace of the authenticator for userID: the
// enrolled secret, backup codes, a pending (unconfirmed) enrollment, and
// the anti-replay marker. Idempotent.
func disableUser(userID string) error {
	client := rdb()
	defer client.Close()
	pipe := client.TxPipeline()
	pipe.Del(bg(), secretKey(userID))
	pipe.Del(bg(), backupKey(userID))
	pipe.Del(bg(), pendingKey(userID))
	pipe.Del(bg(), lastUsedKey(userID))
	_, err := pipe.Exec(bg())
	return err
}

func replaceBackupCodes(userID string, hashedCodes []string) error {
	client := rdb()
	defer client.Close()
	pipe := client.TxPipeline()
	replaceBackupCodesPipe(pipe, userID, hashedCodes)
	_, err := pipe.Exec(bg())
	return err
}

func replaceBackupCodesPipe(pipe redis.Pipeliner, userID string, hashedCodes []string) {
	pipe.Del(bg(), backupKey(userID))
	if len(hashedCodes) == 0 {
		return
	}
	vals := make([]interface{}, len(hashedCodes))
	for i, h := range hashedCodes {
		vals[i] = h
	}
	pipe.RPush(bg(), backupKey(userID), vals...)
}

func backupCodesRemaining(userID string) (int, error) {
	client := rdb()
	defer client.Close()
	n, err := client.LLen(bg(), backupKey(userID)).Result()
	return int(n), err
}

// consumeBackupCode checks code against every stored hash; on a match it
// removes that one entry (one-time use) and reports success. Codes are
// bcrypt-hashed at rest, so this is an O(remaining codes) bcrypt compare
// per attempt - fine for a list that starts at backupCodeCount and only
// shrinks.
func consumeBackupCode(userID, code string) (bool, error) {
	norm := normalizeBackupCode(code)
	if norm == "" {
		return false, nil
	}
	client := rdb()
	defer client.Close()
	hashes, err := client.LRange(bg(), backupKey(userID), 0, -1).Result()
	if err != nil {
		return false, err
	}
	for _, h := range hashes {
		if bcrypt.CompareHashAndPassword([]byte(h), []byte(norm)) == nil {
			// LRem removes at most one matching element - safe even if,
			// implausibly, two stored hashes were identical.
			return true, client.LRem(bg(), backupKey(userID), 1, h).Err()
		}
	}
	return false, nil
}

func lastUsedStep(userID string) (step uint64, found bool, err error) {
	client := rdb()
	defer client.Close()
	v, err := client.Get(bg(), lastUsedKey(userID)).Result()
	if err == redis.Nil {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	n, perr := strconv.ParseUint(v, 10, 64)
	if perr != nil {
		return 0, false, nil
	}
	return n, true, nil
}

func markStepUsed(userID string, step uint64) error {
	client := rdb()
	defer client.Close()
	return client.Set(bg(), lastUsedKey(userID), strconv.FormatUint(step, 10), 3*totpPeriod).Err()
}

// generateBackupCodes mints n human-typeable one-time recovery codes
// ("XXXXX-XXXXX", 10 hex chars) and returns both the plaintext (shown to
// the caller exactly once, at mint time) and their bcrypt hashes (what
// actually gets persisted - see activateSecret/replaceBackupCodes).
func generateBackupCodes(n int) (plain []string, hashed []string, err error) {
	plain = make([]string, 0, n)
	hashed = make([]string, 0, n)
	for i := 0; i < n; i++ {
		buf := make([]byte, 5)
		if _, err = rand.Read(buf); err != nil {
			return nil, nil, err
		}
		raw := strings.ToUpper(hex.EncodeToString(buf))
		formatted := raw[:5] + "-" + raw[5:]
		hash, herr := bcrypt.GenerateFromPassword([]byte(formatted), bcrypt.DefaultCost)
		if herr != nil {
			return nil, nil, herr
		}
		plain = append(plain, formatted)
		hashed = append(hashed, string(hash))
	}
	return plain, hashed, nil
}

func normalizeBackupCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return ""
	}
	// Accept with or without the separating dash.
	if !strings.Contains(code, "-") && len(code) == 10 {
		code = code[:5] + "-" + code[5:]
	}
	if len(code) != 11 || code[5] != '-' {
		return ""
	}
	return code
}
