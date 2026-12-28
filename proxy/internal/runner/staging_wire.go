package runner

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"semantic-firewall-proxy/internal/sessiongrant"
)

var (
	stagerMu sync.Mutex
	stagers  = map[string]*Stager{}
)

func stageRoot() string {
	if d := os.Getenv("TALOS_STAGE_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "talos-stage")
	}
	return filepath.Join(home, ".talos", "stage")
}

func discoverGuarded(root string, limit int) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || len(out) >= limit {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__":
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if sessiongrant.IsExecutionBearing(rel) || sessiongrant.IsInstructionCarrier(rel) {
			out = append(out, rel)
		}
		return nil
	})
	return out
}

func stagerFor(sessionID, workspace string) *Stager {
	stagerMu.Lock()
	defer stagerMu.Unlock()
	if st, ok := stagers[sessionID]; ok {
		return st
	}
	st := NewStager(workspace, filepath.Join(stageRoot(), sessionID))
	targets := discoverGuarded(workspace, 5000)
	if err := st.Snapshot(targets); err != nil {

		return nil
	}
	stagers[sessionID] = st
	return st
}

func scanStaged(store *sessiongrant.Store, sessionID, workspace, token string, newFiles []string) {
	if store == nil || workspace == "" {
		return
	}
	g := store.Lookup(token)
	if g == nil {
		return
	}
	st := stagerFor(sessionID, workspace)
	if st == nil {
		return
	}
	targets := append([]string{}, discoverGuarded(workspace, 5000)...)
	targets = append(targets, StripGuarded(newFiles)...)
	events, err := st.Scan(targets, g)
	if err != nil {

		return
	}
	ReportStaged(events, sessionID)
}

func discardStaged(sessionID string) {
	stagerMu.Lock()
	st, ok := stagers[sessionID]
	delete(stagers, sessionID)
	stagerMu.Unlock()
	if ok {
		_ = st.Discard()
	}
}

var _ = strings.TrimSpace
