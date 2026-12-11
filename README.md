# kuetix/authenticator

TOTP authenticator-app two-factor auth (RFC 6238), compatible with Google
Authenticator, Authy, 1Password, Microsoft Authenticator, and any other
standard TOTP app. Ships as three Kuetix transition classes under the
`authenticator` namespace - no internal workflows; a host app calls these
directly from its own WSL.

## Why a separate package

Hand-rolled TOTP (HMAC-SHA1, ~30 lines) already existed ad hoc inside
zmist's ZMAP admin panel. This package extracts and hardens that into a
reusable, user-facing feature: a server-owned enroll/confirm handshake (the
client never round-trips the secret - see `enroll.go`), an actual scannable
QR code image (the ZMAP version only ever showed the raw secret for manual
entry), bcrypt-hashed one-time backup codes, and anti-replay on verify.

## Transitions

- **`authenticator/enroll`**
  - `BeginEnroll(userId, issuer, accountLabel)` - mints a secret, stakes it
    pending for 10 minutes, returns the secret (manual entry), an
    `otpauth://` URI, and that URI rendered as a QR code PNG (`data:` URL).
  - `ConfirmEnroll(userId, code)` - proves the caller can generate a valid
    code with the pending secret; on success turns 2FA on and returns 10
    one-time backup codes in plaintext (once - only their bcrypt hashes are
    persisted).
  - `CancelEnroll(userId)` - discards a pending, unconfirmed enrollment.
- **`authenticator/verify`**
  - `VerifyCode(userId, code)` - checks a 6-digit TOTP code, or falls back
    to a backup code if the input isn't 6 digits. Never sets an engine
    error for "not enrolled" / "wrong code" / "already used" - those are
    expected outcomes returned as `{valid: false, reason: "..."}` for the
    caller to branch on.
- **`authenticator/manage`**
  - `Status(userId)` / `IsEnabled(userId)` - whether 2FA is on, and how
    many backup codes remain.
  - `Disable(userId)` - wipes the secret, backup codes, and any pending
    enrollment.
  - `RegenerateBackupCodes(userId)` - invalidates old backup codes, mints a
    fresh set.

## Storage

Self-contained Redis, own client built from `REDIS_ADDR` /
`REDIS_PASSWORD` / `REDIS_DB` (same resolution as std-push and zmist's own
Redis clients) - no `std-redis` dependency. See `store.go`'s header comment
for the exact key layout.

## Security notes

- The enrolled secret is never returned by any transition after
  `ConfirmEnroll` succeeds - only `BeginEnroll`'s *pending* secret is ever
  shown, and only until confirmed or it expires.
- A TOTP code is single-use: `VerifyCode` records the last successfully
  matched time-step per user and refuses to accept it (or anything at or
  before it) again, even though the same 6 digits stay numerically valid
  for the rest of their 30s window.
- Backup codes are bcrypt-hashed at rest and consumed one at a time
  (`LREM` on match) - a leaked list of hashes can't be replayed even once.

## After editing transitions

```
cd /Users/anare/Projects/kuetix/packages/authenticator
kue update   # regenerates modules/{meta.go,di.go,modules.json}
go build ./...
go test ./...
```
