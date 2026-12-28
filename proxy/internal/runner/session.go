package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

var ErrNoCredential = errors.New("no valid session credential")

type session struct {
	Token     string              `json:"token"`
	SessionID string              `json:"session_id"`
	ExpiresAt time.Time           `json:"expires_at"`
	Workspace string              `json:"workspace"`
	Tools     []string            `json:"allowed_tools"`
	MCPTools  map[string][]string `json:"mcp_tools,omitempty"`
}

func (s *session) expired(now time.Time) bool {
	return !s.ExpiresAt.IsZero() && now.After(s.ExpiresAt)
}

func (s *session) toolDecision(tool string) (bool, string) {
	return sessiongrant.AllowedTool(s.Tools, s.MCPTools, tool)
}

func (s *session) toolAllowed(tool string) bool {
	ok, _ := s.toolDecision(tool)
	return ok
}

type sessionStore struct {
	byToken map[string]*session
}

func loadSessions(path string) (*sessionStore, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("credential file: %w", err)
	}
	var doc struct {
		Sessions []*session `json:"sessions"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("credential file: %w", err)
	}
	st := &sessionStore{byToken: map[string]*session{}}
	for _, s := range doc.Sessions {
		if s == nil || s.Token == "" || s.SessionID == "" {
			continue
		}
		st.byToken[s.Token] = s
	}
	return st, nil
}

func (st *sessionStore) authenticate(token string) (*session, error) {
	if st == nil || token == "" {
		return nil, ErrNoCredential
	}
	s, ok := st.byToken[token]
	if !ok {
		return nil, ErrNoCredential
	}
	if s.expired(time.Now()) {
		return nil, fmt.Errorf("%w: expired at %s", ErrNoCredential, s.ExpiresAt.Format(time.RFC3339))
	}
	return s, nil
}
