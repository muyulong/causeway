package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeCrontab stores the crontab in $CRONTAB_FILE so tests never touch the
// real user crontab.
const fakeCrontab = `#!/bin/sh
case "$1" in
  -l)
    if [ -f "$CRONTAB_FILE" ]; then cat "$CRONTAB_FILE"; else
      echo "no crontab for test" >&2
      exit 1
    fi
    ;;
  -)
    cat > "$CRONTAB_FILE"
    ;;
  *)
    exit 2
    ;;
esac
`

func TestEnsureCronRebootDeduplicates(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	bin := filepath.Join(dataDir, "agent")
	state := filepath.Join(dir, "crontab.txt")
	fake := filepath.Join(dir, "crontab")
	if err := os.WriteFile(fake, []byte(fakeCrontab), 0o755); err != nil {
		t.Fatalf("write fake crontab: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CRONTAB_FILE", state)

	// Simulate repeated installs: two stale entries for the same binary plus
	// an unrelated user entry.
	stale := "@reboot sleep 5 && '" + bin + "' '-config' 'old' >> log 2>&1\n"
	other := "@daily /usr/local/bin/backup\n"
	if err := os.WriteFile(state, []byte(other+stale+stale), 0o600); err != nil {
		t.Fatalf("seed crontab: %v", err)
	}

	args := []string{"-config", filepath.Join(dataDir, "config.json")}
	for i := 0; i < 2; i++ {
		if err := ensureCronReboot(dataDir, bin, args); err != nil {
			t.Fatalf("ensureCronReboot #%d: %v", i+1, err)
		}
	}

	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatalf("read crontab: %v", err)
	}
	got := string(b)
	entries := 0
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, bin) {
			entries++
		}
	}
	if entries != 1 {
		t.Fatalf("agent autostart entries = %d, want 1:\n%s", entries, got)
	}
	if !strings.Contains(got, other) {
		t.Fatalf("unrelated cron entry was dropped:\n%s", got)
	}
	if !strings.Contains(got, "sleep 5") {
		t.Fatalf("autostart entry missing:\n%s", got)
	}
}
