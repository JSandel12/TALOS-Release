package provenance

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

type Registry interface {
	Publish(rec ArtifactRecord) error
	Lookup(tenantID, contentID string) (ArtifactRecord, bool, error)
	AppendEdge(edge TransferEdge) error
	Edges() ([]TransferEdge, error)
	Close() error
}

func registryKey(tenantID, contentID string) string { return tenantID + "\x00" + contentID }

func mergeRecord(existing, incoming ArtifactRecord) ArtifactRecord {
	out := existing
	out.Taint = existing.Taint.Join(incoming.Taint)
	if out.DomainID == "" {
		out.DomainID = incoming.DomainID
	}
	if out.OriginAgent == "" {
		out.OriginAgent = incoming.OriginAgent
	}
	if len(out.SpawnPath) == 0 {
		out.SpawnPath = incoming.SpawnPath
	}
	if out.Lineage == "" {
		out.Lineage = incoming.Lineage
	}
	if out.Medium == "" {
		out.Medium = incoming.Medium
	}
	if out.Identity == "" {
		out.Identity = incoming.Identity
	}
	if incoming.FirstSeen.Before(out.FirstSeen) && !incoming.FirstSeen.IsZero() {
		out.FirstSeen = incoming.FirstSeen
	}
	return out
}

type MemoryRegistry struct {
	mu        sync.RWMutex
	artifacts map[string]ArtifactRecord
	edges     []TransferEdge
	closed    bool
}

func NewMemoryRegistry() *MemoryRegistry {
	return &MemoryRegistry{artifacts: make(map[string]ArtifactRecord)}
}

func (m *MemoryRegistry) Publish(rec ArtifactRecord) error {
	if err := validateRecord(rec); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("provenance: registry closed")
	}
	if rec.FirstSeen.IsZero() {
		rec.FirstSeen = time.Now().UTC()
	}
	k := registryKey(rec.TenantID, rec.ContentID)
	if prev, ok := m.artifacts[k]; ok {
		m.artifacts[k] = mergeRecord(prev, rec)
		return nil
	}
	m.artifacts[k] = rec
	return nil
}

func validateRecord(rec ArtifactRecord) error {
	if rec.TenantID == "" {
		return errors.New("provenance: record missing tenant")
	}
	if rec.ContentID == "" {
		return errors.New("provenance: record missing content id")
	}
	if rec.DomainID == "" {
		return errors.New("provenance: record missing domain id")
	}
	return nil
}

func (m *MemoryRegistry) Lookup(tenantID, contentID string) (ArtifactRecord, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.artifacts[registryKey(tenantID, contentID)]
	return rec, ok, nil
}

func (m *MemoryRegistry) AppendEdge(edge TransferEdge) error {
	if edge.TenantID == "" || edge.FromDomain == "" || edge.ToDomain == "" {
		return errors.New("provenance: edge missing tenant or domain")
	}
	if edge.At.IsZero() {
		edge.At = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("provenance: registry closed")
	}
	m.edges = append(m.edges, edge)
	return nil
}

func (m *MemoryRegistry) Edges() ([]TransferEdge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TransferEdge, len(m.edges))
	copy(out, m.edges)
	return out, nil
}

func (m *MemoryRegistry) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

type storeLine struct {
	Type     string          `json:"type"`
	Artifact *ArtifactRecord `json:"artifact,omitempty"`
	Edge     *TransferEdge   `json:"edge,omitempty"`
}

type FileRegistry struct {
	mu   sync.Mutex
	mem  *MemoryRegistry
	file *os.File
	path string
}

func OpenFileRegistry(path string) (*FileRegistry, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("provenance: open registry: %w", err)
	}
	fr := &FileRegistry{mem: NewMemoryRegistry(), file: f, path: path}
	if err := fr.replay(); err != nil {
		f.Close()
		return nil, err
	}
	return fr, nil
}

func (f *FileRegistry) replay() error {
	if _, err := f.file.Seek(0, 0); err != nil {
		return fmt.Errorf("provenance: seek registry: %w", err)
	}
	sc := bufio.NewScanner(f.file)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(raw) == 0 {
			continue
		}
		var l storeLine
		if err := json.Unmarshal(raw, &l); err != nil {
			return fmt.Errorf("provenance: corrupt registry line %d: %w", line, err)
		}
		switch l.Type {
		case "artifact":
			if l.Artifact != nil {
				if err := f.mem.Publish(*l.Artifact); err != nil {
					return fmt.Errorf("provenance: replay artifact line %d: %w", line, err)
				}
			}
		case "edge":
			if l.Edge != nil {
				if err := f.mem.AppendEdge(*l.Edge); err != nil {
					return fmt.Errorf("provenance: replay edge line %d: %w", line, err)
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("provenance: read registry: %w", err)
	}
	return nil
}

func (f *FileRegistry) append(l storeLine) error {
	if f.file == nil {
		return errors.New("provenance: registry closed")
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := f.file.Write(b); err != nil {
		return fmt.Errorf("provenance: append registry: %w", err)
	}
	if err := f.file.Sync(); err != nil {
		return fmt.Errorf("provenance: fsync registry: %w", err)
	}
	return nil
}

func (f *FileRegistry) Publish(rec ArtifactRecord) error {
	if err := validateRecord(rec); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if rec.FirstSeen.IsZero() {
		rec.FirstSeen = time.Now().UTC()
	}
	if err := f.append(storeLine{Type: "artifact", Artifact: &rec}); err != nil {
		return err
	}
	return f.mem.Publish(rec)
}

func (f *FileRegistry) Lookup(tenantID, contentID string) (ArtifactRecord, bool, error) {
	return f.mem.Lookup(tenantID, contentID)
}

func (f *FileRegistry) AppendEdge(edge TransferEdge) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if edge.At.IsZero() {
		edge.At = time.Now().UTC()
	}
	if err := f.append(storeLine{Type: "edge", Edge: &edge}); err != nil {
		return err
	}
	return f.mem.AppendEdge(edge)
}

func (f *FileRegistry) Edges() ([]TransferEdge, error) { return f.mem.Edges() }

func (f *FileRegistry) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.file == nil {
		return nil
	}
	err := f.file.Sync()
	if cerr := f.file.Close(); err == nil {
		err = cerr
	}
	f.file = nil
	_ = f.mem.Close()
	return err
}

func (f *FileRegistry) Path() string { return f.path }
