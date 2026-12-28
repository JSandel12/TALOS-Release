package supplychain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Manifest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func (m *Manifest) UnmarshalJSON(b []byte) error {
	var legacy string
	if err := json.Unmarshal(b, &legacy); err == nil {
		*m = Manifest{SHA256: legacy}
		return nil
	}
	type plain Manifest
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*m = Manifest(p)
	return nil
}

type Lock struct {
	MCPManifests map[string]Manifest `json:"mcp_manifests"`
	Models       map[string]string   `json:"models"`
}

type Mismatch struct {
	Subject string
	Path    string
	Pinned  string
	Actual  string
	Missing bool
}

func (m Mismatch) Error() string {
	what := m.Path
	if m.Subject != "" {
		what = fmt.Sprintf("manifest %q (%s)", m.Subject, m.Path)
	}
	if m.Missing {
		return fmt.Sprintf("MISSING  %s", what)
	}
	return fmt.Sprintf("CHANGED  %s (pinned %s, actual %s)", what, short(m.Pinned), short(m.Actual))
}

func short(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

type Report struct {
	Models    int
	Manifests int
	Problems  []Mismatch
}

func (r Report) OK() bool { return len(r.Problems) == 0 }

func (r Report) Err() error {
	switch len(r.Problems) {
	case 0:
		return nil
	case 1:
		return r.Problems[0]
	default:
		return fmt.Errorf("%d problems, first: %w", len(r.Problems), r.Problems[0])
	}
}

func Load(path string) (Lock, error) {
	var l Lock
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Lock{Models: map[string]string{}, MCPManifests: map[string]Manifest{}}, nil
	}
	if err != nil {
		return l, err
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return l, err
	}
	if l.Models == nil {
		l.Models = map[string]string{}
	}
	if l.MCPManifests == nil {
		l.MCPManifests = map[string]Manifest{}
	}
	return l, nil
}

func Save(path string, l Lock) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func Check(lockPath, root string) (Report, error) {
	l, err := Load(lockPath)
	if err != nil {
		return Report{}, fmt.Errorf("supply chain: cannot read lock %s: %w", lockPath, err)
	}

	rep := Report{Models: len(l.Models), Manifests: len(l.MCPManifests)}
	for rel, want := range l.Models {
		got, herr := hashFile(resolve(root, rel))
		switch {
		case os.IsNotExist(herr):
			rep.Problems = append(rep.Problems, Mismatch{Path: rel, Missing: true})
		case herr != nil:
			return Report{}, fmt.Errorf("supply chain: %s: %w", rel, herr)
		case got != want:
			rep.Problems = append(rep.Problems, Mismatch{Path: rel, Pinned: want, Actual: got})
		}
	}
	for name, m := range l.MCPManifests {
		if strings.TrimSpace(m.Path) == "" {
			return Report{}, fmt.Errorf("supply chain: manifest %q has no path recorded and cannot be verified; re-pin it", name)
		}
		got, herr := hashFile(resolve(root, m.Path))
		switch {
		case os.IsNotExist(herr):
			rep.Problems = append(rep.Problems, Mismatch{Subject: name, Path: m.Path, Missing: true})
		case herr != nil:
			return Report{}, fmt.Errorf("supply chain: manifest %q: %w", name, herr)
		case got != m.SHA256:
			rep.Problems = append(rep.Problems, Mismatch{Subject: name, Path: m.Path, Pinned: m.SHA256, Actual: got})
		}
	}

	sort.Slice(rep.Problems, func(i, j int) bool {
		if rep.Problems[i].Path != rep.Problems[j].Path {
			return rep.Problems[i].Path < rep.Problems[j].Path
		}
		return rep.Problems[i].Subject < rep.Problems[j].Subject
	})
	return rep, nil
}

func VerifyLock(lockPath, root string) error {
	rep, err := Check(lockPath, root)
	if err != nil {
		return err
	}
	return rep.Err()
}

func PinModels(lockPath, root string) (int, error) {
	models, err := VerifyModels(root)
	if err != nil {
		return 0, err
	}
	l, err := Load(lockPath)
	if err != nil {
		return 0, err
	}
	l.Models = models
	if err := Save(lockPath, l); err != nil {
		return 0, err
	}
	return len(models), nil
}

func PinManifest(lockPath, name, path, root string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("supply chain: -pin-manifest needs a name")
	}
	sum, err := hashFile(path)
	if err != nil {
		return "", err
	}
	stored := path
	if rel, rerr := filepath.Rel(root, path); rerr == nil && !strings.HasPrefix(rel, "..") {
		stored = filepath.ToSlash(rel)
	}
	l, err := Load(lockPath)
	if err != nil {
		return "", err
	}
	l.MCPManifests[name] = Manifest{Path: stored, SHA256: sum}
	if err := Save(lockPath, l); err != nil {
		return "", err
	}
	return sum, nil
}

func VerifyModels(root string) (map[string]string, error) {
	out := map[string]string{}
	base := filepath.Join(root, "ml_engine", "artifacts")
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isArtefact(d.Name()) || strings.Contains(p, "injection_head") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		sum, herr := hashFile(p)
		if herr != nil {
			return herr
		}
		out[filepath.ToSlash(rel)] = sum
		return nil
	})
	return out, err
}

func resolve(root, rel string) string {
	if filepath.IsAbs(rel) {
		return rel
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

var artefactExt = []string{".safetensors", ".onnx", ".pkl", ".bin", ".cbm", ".pt", ".json"}

func isArtefact(name string) bool {
	n := strings.ToLower(name)
	for _, e := range artefactExt {
		if strings.HasSuffix(n, e) {
			return true
		}
	}
	return false
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
