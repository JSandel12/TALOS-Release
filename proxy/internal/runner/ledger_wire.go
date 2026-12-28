package runner

import (
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"semantic-firewall-proxy/internal/ledger"
	"semantic-firewall-proxy/internal/sessiongrant"
)

var (
	ledgerMu   sync.Mutex
	ledgerSeen = map[string]bool{}
)

func ledgerDir() string {
	if d := os.Getenv("TALOS_LEDGER_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "talos-ledger")
	}
	return filepath.Join(home, ".talos", "ledger")
}

func recordLedger(store *sessiongrant.Store, sessionID, workspace, token string, newFiles []string) {
	if store == nil || workspace == "" {
		return
	}
	l := ledger.Open(ledgerDir(), workspace)

	ledgerMu.Lock()
	first := !ledgerSeen[sessionID]
	ledgerSeen[sessionID] = true
	ledgerMu.Unlock()

	if first && l.Untrusted() {
		if paths := l.Paths(); len(paths) > 0 {
			if err := store.RecordLocalIngress(token, paths, time.Now()); err != nil {

				log.Printf("ledger: could not seed provenance for %s: %v", sessionID, err)
			}
		}
	}

	if len(newFiles) > 0 {
		l.RecordIngress(newFiles, sessiongrant.IsInstructionCarrier)
		if err := l.Save(ledgerDir()); err != nil {
			log.Printf("ledger: save failed: %v", err)
		}

		if err := l.Export(workspace); err != nil {
			log.Printf("ledger: export failed: %v", err)
		}
	}
}

func forgetLedger(sessionID string) {
	ledgerMu.Lock()
	delete(ledgerSeen, sessionID)
	ledgerMu.Unlock()
}
