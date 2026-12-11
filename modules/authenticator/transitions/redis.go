package transitions

// Self-contained Redis access for the authenticator package. Everything it
// stores - pending enrollments, the confirmed secret, backup code hashes,
// the anti-replay marker - lives in Redis, and the package does its own
// client construction from the same REDIS_* env every other kuetix binary
// reads rather than depending on std-redis, so the package stays
// self-contained: a host app's workflows only ever reference
// authenticator/* transitions directly.

import (
	"context"
	"os"
	"strconv"

	"github.com/redis/go-redis/v9"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// rdb builds a fresh client from REDIS_ADDR / REDIS_PASSWORD / REDIS_DB -
// identical resolution to zmist/protocol's newBroadcastClient and
// std-push's rdb(). Callers Close() it.
func rdb() *redis.Client {
	db, _ := strconv.Atoi(os.Getenv("REDIS_DB"))
	return redis.NewClient(&redis.Options{
		Addr:     envOr("REDIS_ADDR", "127.0.0.1:6379"),
		Password: os.Getenv("REDIS_PASSWORD"),
		DB:       db,
	})
}

func bg() context.Context { return context.Background() }
