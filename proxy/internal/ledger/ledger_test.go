package ledger

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func dir(t *testing.T) string { t.Helper(); return t.TempDir() }

func instructionLike(p string) bool {
	return filepath.Base(p) == "CLAUDE.md"
}

func TestProvenanceSurvivesTheSession(t *testing.T) {
	store := dir(t)
	ws := filepath.Join(t.TempDir(), "repo")
	_ = os.MkdirAll(ws, 0o755)

	l := Open(store, ws)
	if l.Untrusted() {
		t.Fatal("a fresh workspace must start trusted")
	}
	l.RecordIngress([]string{"README.md", "CLAUDE.md"}, instructionLike)
	if err := l.Save(store); err != nil {
		t.Fatalf("save: %v", err)
	}

	next := Open(store, ws)
	if !next.Untrusted() {
		t.Fatal("a resumed session must inherit the previous session's provenance")
	}
	if got := next.Paths(); len(got) != 2 {
		t.Fatalf("both paths must survive, got %v", got)
	}
	if len(next.InstructionFiles) != 1 || next.InstructionFiles[0] != "CLAUDE.md" {
		t.Fatalf("the instruction file must be recorded separately, got %v", next.InstructionFiles)
	}
}

func TestLedgersAreKeyedByWorkspace(t *testing.T) {
	store := dir(t)
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	_ = os.MkdirAll(a, 0o755)
	_ = os.MkdirAll(b, 0o755)

	la := Open(store, a)
	la.RecordIngress([]string{"README.md"}, instructionLike)
	_ = la.Save(store)

	if Open(store, a).Untrusted() != true {
		t.Fatal("a should be untrusted")
	}
	if Open(store, b).Untrusted() {
		t.Fatal("b must not inherit a's provenance")
	}
	if Path(store, a) == Path(store, b) {
		t.Fatal("the two workspaces must not share a ledger file")
	}
}

func TestClearIsExplicitAndReopensOnNewIngress(t *testing.T) {
	store := dir(t)
	ws := filepath.Join(t.TempDir(), "w")
	_ = os.MkdirAll(ws, 0o755)

	l := Open(store, ws)
	l.RecordIngress([]string{"README.md"}, instructionLike)
	_ = l.Save(store)

	l = Open(store, ws)
	l.Clear("operator", time.Now().UTC())
	_ = l.Save(store)
	if Open(store, ws).Untrusted() {
		t.Fatal("a cleared ledger must not still be untrusted")
	}

	l = Open(store, ws)
	l.RecordIngress([]string{"docs/SETUP.md"}, instructionLike)
	if !l.Untrusted() {
		t.Fatal("new ingress must reopen a cleared ledger")
	}
}

func TestCorruptLedgerFailsClosed(t *testing.T) {
	store := dir(t)
	ws := filepath.Join(t.TempDir(), "w")
	_ = os.MkdirAll(ws, 0o755)
	_ = os.MkdirAll(store, 0o700)
	if err := os.WriteFile(Path(store, ws), []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	l := Open(store, ws)
	if !l.Corrupt || !l.Untrusted() {
		t.Fatalf("a corrupt ledger must be untrusted, got corrupt=%v untrusted=%v", l.Corrupt, l.Untrusted())
	}

	l.Clear("operator", time.Now().UTC())
	if l.Untrusted() {
		t.Fatal("clearing must lift the corrupt state too")
	}
}

func TestExportWritesAReadableCopy(t *testing.T) {
	store := dir(t)
	ws := filepath.Join(t.TempDir(), "w")
	_ = os.MkdirAll(ws, 0o755)
	l := Open(store, ws)
	l.RecordSource("evil.example")
	l.RecordIngress([]string{"README.md"}, instructionLike)
	if err := l.Export(ws); err != nil {
		t.Fatalf("export: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(ws, ".talos", "ledger.json"))
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	if len(b) == 0 || !contains(string(b), "evil.example") {
		t.Fatalf("the exported copy should name the source, got %s", b)
	}
}

func contains(h, n string) bool {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return true
		}
	}
	return false
}
