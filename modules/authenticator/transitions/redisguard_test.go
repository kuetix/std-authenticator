package transitions

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// requireRedis skips a test when no Redis is reachable, matching
// std-push's redisguard_test.go / zmist's snapshot_test.go convention.
// Point REDIS_ADDR at a scratch instance (e.g. the redis-stack container
// on :16379 zmist's own test suite uses) to avoid touching a real one.
func requireRedis(t *testing.T) *redis.Client {
	t.Helper()
	c := rdb()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.Ping(ctx).Err(); err != nil {
		c.Close()
		t.Skipf("redis not reachable (%s)", err)
	}
	return c
}

// testUserID returns a fresh, collision-proof id per test so accidentally
// running against a shared Redis never touches real data and never
// collides across parallel test runs.
func testUserID(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "test-authenticator-" + hex.EncodeToString(buf)
}

func cleanupUser(t *testing.T, userID string) {
	t.Helper()
	client := requireRedis(t)
	defer client.Close()
	client.Del(bg(), pendingKey(userID), secretKey(userID), backupKey(userID), lastUsedKey(userID))
}
