package relay

import (
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// TestAllUserKeysHonorsEnabled 验证禁用用户的公钥不再下发，重新启用后恢复。
func TestAllUserKeysHonorsEnabled(t *testing.T) {
	st := newTestStore(t)
	u, err := st.CreateUser("alice", "hash", "member")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForUnitTestOnly alice@test"
	if _, err := st.AddUserKey(u.ID, pub, "test"); err != nil {
		t.Fatalf("add key: %v", err)
	}

	keys, err := st.AllUserKeys()
	if err != nil {
		t.Fatalf("all keys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("enabled user: got %d keys, want 1", len(keys))
	}

	if err := st.SetUserEnabled(u.ID, false); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	keys, err = st.AllUserKeys()
	if err != nil {
		t.Fatalf("all keys after disable: %v", err)
	}
	if len(keys) != 0 {
		t.Fatalf("disabled user: got %d keys, want 0", len(keys))
	}

	if err := st.SetUserEnabled(u.ID, true); err != nil {
		t.Fatalf("re-enable user: %v", err)
	}
	keys, err = st.AllUserKeys()
	if err != nil {
		t.Fatalf("all keys after re-enable: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("re-enabled user: got %d keys, want 1", len(keys))
	}
}

// TestDisableUserInvalidatesSession 验证禁用用户会立即清除其 Web 登录态。
func TestDisableUserInvalidatesSession(t *testing.T) {
	st := newTestStore(t)
	u, err := st.CreateUser("bob", "hash", "member")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	const token = "session-token-for-test"
	if err := st.CreateSession(token, u.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if _, err := st.GetSession(token); err != nil {
		t.Fatalf("session should be valid: %v", err)
	}

	if err := st.SetUserEnabled(u.ID, false); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if _, err := st.GetSession(token); err == nil {
		t.Fatal("session still valid after disabling user")
	}

	// 重新启用不应恢复旧会话。
	if err := st.SetUserEnabled(u.ID, true); err != nil {
		t.Fatalf("re-enable user: %v", err)
	}
	if _, err := st.GetSession(token); err == nil {
		t.Fatal("old session revived after re-enabling user")
	}
}
