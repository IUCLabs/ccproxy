package migrations

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/IUCLabs/golib/pg"
)

func readDir(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		out[e.Name()] = string(b)
	}
	if len(out) == 0 {
		t.Fatal("no .sql files in migrations/")
	}
	return out
}

func TestEmbeddedMatchesDirectory(t *testing.T) {
	onDisk := readDir(t)
	names, err := fs.Glob(FS, "*.sql")
	if err != nil {
		t.Fatalf("glob embedded: %v", err)
	}
	if len(names) != len(onDisk) {
		t.Fatalf("embedded %d files, migrations/ has %d", len(names), len(onDisk))
	}
	for _, name := range names {
		got, err := fs.ReadFile(FS, name)
		if err != nil {
			t.Fatalf("read embedded %s: %v", name, err)
		}
		if string(got) != onDisk[name] {
			t.Errorf("%s: embedded body differs from migrations/%s", name, name)
		}
	}
}

func TestFileNamesAreNumbered(t *testing.T) {
	for name := range readDir(t) {
		if len(name) < 6 || strings.Trim(name[:4], "0123456789") != "" || name[4] != '_' {
			t.Errorf("%s: want NNNN_description.sql", name)
		}
	}
}

// golib re-runs a file missing from schema_migrations, so every CREATE must
// tolerate the object already existing.
func TestMigrationsAreIdempotent(t *testing.T) {
	for name, body := range readDir(t) {
		for _, line := range strings.Split(body, "\n") {
			upper := strings.ToUpper(strings.TrimSpace(line))
			if !strings.HasPrefix(upper, "CREATE ") {
				continue
			}
			if !strings.Contains(upper, "IF NOT EXISTS") && !strings.Contains(upper, "CREATE OR REPLACE") {
				t.Errorf("%s: %q is not guarded with IF NOT EXISTS", name, strings.TrimSpace(line))
			}
		}
	}
}

// Replicas only serialise while they agree on the key, so renaming the lock
// during a rolling deploy would let two versions migrate at once.
func TestLockKeyIsStable(t *testing.T) {
	const deployedKey int64 = 3836662187318526805
	if got := pg.LockKey(LockName); got != deployedKey {
		t.Fatalf("LockKey(%q) = %d, want %d", LockName, got, deployedKey)
	}
}
