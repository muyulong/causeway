package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	xssh "golang.org/x/crypto/ssh"
)

// makeTestKey returns a generated ed25519 public key and its authorized_keys
// representation.
func makeTestKey(t *testing.T) (xssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := xssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("new public key: %v", err)
	}
	return sshPub, string(xssh.MarshalAuthorizedKey(sshPub))
}

func TestUserForKey(t *testing.T) {
	s, err := New(t.TempDir(), filepath.Join(t.TempDir(), "authorized_keys"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	aliceKey1, aliceLine1 := makeTestKey(t)
	aliceKey2, aliceLine2 := makeTestKey(t)
	bobKey, bobLine := makeTestKey(t)
	unknownKey, _ := makeTestKey(t)

	s.ApplyConfig(AgentConfig{Users: []AgentUser{
		{Name: "alice", Keys: []string{aliceLine1, aliceLine2}},
		{Name: "bob", Keys: []string{bobLine}},
	}})

	cases := []struct {
		name string
		key  xssh.PublicKey
		want string
	}{
		{"alice-first-key", aliceKey1, "alice"},
		{"alice-second-key", aliceKey2, "alice"},
		{"bob", bobKey, "bob"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := s.userForKey(tc.key)
			if !ok {
				t.Fatalf("userForKey(%s) not found, want %q", tc.name, tc.want)
			}
			if got != tc.want {
				t.Fatalf("userForKey(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}

	if u, ok := s.userForKey(unknownKey); ok {
		t.Fatalf("userForKey(unregistered) = %q, true; want false", u)
	}

	// Re-applying a config must rebuild the map rather than accumulate keys.
	s.ApplyConfig(AgentConfig{Users: []AgentUser{{Name: "carol", Keys: []string{bobLine}}}})
	if u, ok := s.userForKey(aliceKey1); ok {
		t.Fatalf("userForKey(alice) after rebuild = %q, true; want false", u)
	}
	if u, ok := s.userForKey(bobKey); !ok || u != "carol" {
		t.Fatalf("userForKey(bob) after rebuild = %q, %v; want carol, true", u, ok)
	}
}

func TestTruncateUTF8(t *testing.T) {
	// ASCII shorter than the limit is unchanged.
	if got := truncateUTF8("id", 4096); got != "id" {
		t.Fatalf("truncateUTF8 short = %q", got)
	}

	// A multi-byte rune straddling the cut is dropped entirely.
	long := strings.Repeat("a", 4095) + "中"
	got := truncateUTF8(long, 4096)
	if len(got) > 4096 {
		t.Fatalf("truncateUTF8 length = %d, want <= 4096", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncateUTF8 produced invalid UTF-8: %q", got)
	}
	if got != strings.Repeat("a", 4095) {
		t.Fatalf("truncateUTF8 did not drop the split rune")
	}

	// A rune ending exactly at the limit is preserved.
	exact := strings.Repeat("a", 4094) + "中" // 4097 bytes
	if got := truncateUTF8(exact, 4096); len(got) != 4094 || !utf8.ValidString(got) {
		t.Fatalf("truncateUTF8 exact-boundary = %d bytes", len(got))
	}
}
