package answer

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

type request struct {
	Token string `json:"token"`
	Text  string `json:"text"`
}

func audit(event, session, reason string) {
	line := map[string]any{"event": event, "route": "answer", "ts": time.Now().UTC().Format(time.RFC3339)}
	if session != "" {
		line["session"] = session
	}
	if reason != "" {
		line["reason"] = reason
	}
	b, err := json.Marshal(line)
	if err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, string(b))
}

func newHandler(store *sessiongrant.Store) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/answer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req request
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}

		g := store.Lookup(req.Token)
		if g == nil {
			audit("answer_denied", "", "unknown token")
			http.Error(w, "unknown token", http.StatusForbidden)
			return
		}
		sess := g.SessionID
		needs, why := sessiongrant.AnswerNeedsApproval(g, req.Text)
		if needs {
			audit("answer_needs_approval", sess, why)
			w.Header().Set("X-Talos-Verdict", "approval")
			w.WriteHeader(http.StatusPreconditionRequired)
			_ = json.NewEncoder(w).Encode(map[string]string{"verdict": "approval", "reason": why})
			return
		}
		audit("answer_allowed", sess, "")
		w.Header().Set("X-Talos-Verdict", "allow")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"verdict": "allow"})
	})

	return mux
}

func Run(argv []string) {
	flag.CommandLine = flag.NewFlagSet("talos answer", flag.ExitOnError)
	addr := flag.String("addr", "127.0.0.1:8899", "listen address")
	grants := flag.String("grants", "", "path to the shared grants file")
	flag.CommandLine.Parse(argv)
	if *grants == "" {
		log.Fatal("talos-answer: --grants is required (one file, the same one the issuer and chokepoint read)")
	}
	store, err := sessiongrant.Open(*grants)
	if err != nil {
		log.Fatalf("talos-answer: %v", err)
	}

	srv := &http.Server{Addr: *addr, Handler: newHandler(store), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("talos-answer listening on %s (grants=%s) — every verdict is logged, no answer text is",
		*addr, *grants)
	if err := srv.ListenAndServe(); err != nil && !strings.Contains(err.Error(), "Server closed") {
		log.Fatalf("talos-answer: %v", err)
	}
}
