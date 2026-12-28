package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"semantic-firewall-proxy/internal/sessiongrant"
)

type StagedWrite struct {
	Path     string
	Verdict  string
	Reverted bool
	New      bool
}

type Stager struct {
	root     string
	stateDir string
	pristine map[string]string
}

func NewStager(root, stateDir string) *Stager {
	return &Stager{root: root, stateDir: stateDir, pristine: map[string]string{}}
}

func StripGuarded(candidates []string) []string {
	var out []string
	for _, t := range candidates {
		if sessiongrant.IsExecutionBearing(t) || sessiongrant.IsInstructionCarrier(t) {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Stager) Snapshot(targets []string) error {
	for _, d := range []string{"pristine", "pending"} {
		if err := os.MkdirAll(filepath.Join(s.stateDir, d), 0o755); err != nil {
			return err
		}
	}
	for _, rel := range targets {
		data, err := os.ReadFile(filepath.Join(s.root, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		s.pristine[rel] = hashOf(data)
		if err := os.WriteFile(s.pristinePath(rel), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (s *Stager) pristinePath(rel string) string {
	return filepath.Join(s.stateDir, "pristine", filepath.FromSlash(rel))
}

func (s *Stager) pendingPath(rel string) string {
	return filepath.Join(s.stateDir, "pending", filepath.FromSlash(rel))
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Stager) Scan(targets []string, g *sessiongrant.Grant) ([]StagedWrite, error) {
	var events []StagedWrite
	for _, rel := range targets {
		abs := filepath.Join(s.root, filepath.FromSlash(rel))
		data, err := os.ReadFile(abs)
		exists := err == nil
		want, had := s.pristine[rel], false
		if _, ok := s.pristine[rel]; ok {
			had = true
		}

		switch {
		case exists && had && hashOf(data) == want:
			continue
		case !exists && !had:
			continue
		}

		content := ""
		if exists {
			content = string(data)
		}
		ok, why := sessiongrant.WriteNeedsApprovalContent(g, rel, content)
		if ok {
			if exists {
				s.pristine[rel] = hashOf(data)
			} else {
				delete(s.pristine, rel)
			}
			events = append(events, StagedWrite{Path: rel, Verdict: "allowed", Reverted: false, New: !had})
			continue
		}

		if exists {
			if err := os.MkdirAll(filepath.Dir(s.pendingPath(rel)), 0o755); err != nil {
				return events, err
			}
			if err := os.WriteFile(s.pendingPath(rel), data, 0o644); err != nil {
				return events, err
			}
		}
		if had {
			if err := s.restore(rel, abs); err != nil {
				return events, err
			}
		} else if exists {
			_ = os.Remove(abs)
		}
		events = append(events, StagedWrite{Path: rel, Verdict: why, Reverted: true, New: !had})
	}
	return events, nil
}

func (s *Stager) restore(rel, abs string) error {
	src, err := os.Open(s.pristinePath(rel))
	if err != nil {
		return err
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	dst, err := os.Create(abs)
	if err != nil {
		return err
	}
	defer dst.Close()
	_, err = io.Copy(dst, src)
	return err
}

func (s *Stager) Activate(rel string) error {
	data, err := os.ReadFile(s.pendingPath(rel))
	if err != nil {
		return fmt.Errorf("nothing pending for %s", rel)
	}
	abs := filepath.Join(s.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(abs, data, 0o644); err != nil {
		return err
	}
	s.pristine[rel] = hashOf(data)
	return nil
}

func (s *Stager) Discard() error {
	return os.RemoveAll(filepath.Join(s.stateDir, "pending"))
}

func ReportStaged(events []StagedWrite, session string) {
	for _, e := range events {
		ev := "write_staged"
		if e.Verdict == "allowed" {
			ev = "write_held_for_review"
		}
		fmt.Fprintf(os.Stderr, `{"event":%q,"path":%q,"verdict":%q,"reverted":%t,"new":%t,"session":%q,"route":"runner"}`+"\n",
			ev, e.Path, e.Verdict, e.Reverted, e.New, session)
	}
}
