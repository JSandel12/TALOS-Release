package provenance

import (
	"fmt"
	"path/filepath"
	"testing"
)

func benchGuard(b *testing.B, store Registry) (*Guard, AgentContext) {
	b.Helper()
	g, err := NewGuard(testKey, store, NewPolicy())
	if err != nil {
		b.Fatal(err)
	}
	ctx := RootContext("acme", "bench", "A")
	if err := g.Bind(ctx); err != nil {
		b.Fatal(err)
	}
	return g, ctx
}

func BenchmarkReadMemory(b *testing.B) {
	g, ctx := benchGuard(b, NewMemoryRegistry())
	artifact := []byte("benchmark-artifact")
	if _, err := g.Publish(ctx, "vol:/bench", artifact, SensitiveSecret, ""); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := g.Read(ctx, "vol:/bench", artifact); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublishMemory(b *testing.B) {
	g, ctx := benchGuard(b, NewMemoryRegistry())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		artifact := []byte(fmt.Sprintf("artifact-%d", i))
		if _, err := g.Publish(ctx, "vol:/bench", artifact, 0, ""); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublishFile(b *testing.B) {
	store, err := OpenFileRegistry(filepath.Join(b.TempDir(), "registry.jsonl"))
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	g, ctx := benchGuard(b, store)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		artifact := []byte(fmt.Sprintf("artifact-%d", i))
		if _, err := g.Publish(ctx, "vol:/bench", artifact, 0, ""); err != nil {
			b.Fatal(err)
		}
	}
}
