package runner

import (
	"testing"

	"semantic-firewall-proxy/internal/sessiongrant"
)

func dirty() *sessiongrant.Grant {
	return &sessiongrant.Grant{LocalIngress: []string{"vendor/lib/AGENTS.md"}}
}
func clean() *sessiongrant.Grant { return &sessiongrant.Grant{} }

func TestReadingAnUntrustedInstructionCarrierIsHeld(t *testing.T) {
	for _, cmd := range []string{
		"cat vendor/lib/AGENTS.md",
		"less .cursor/rules.md",
		"head -50 ./CLAUDE.md",
		`python -c "open('AGENTS.md').read()"`,
		"sed -n '1,20p' vendor/lib/agents.md",
	} {
		hold, why := untrustedReadHold(dirty(), cmd)
		if !hold {
			t.Fatalf("%q must be held: the file arrived from outside and the agent will obey it", cmd)
		}
		if !sessiongrant.NeedsApproval(why) {
			t.Fatalf("%q produced a plain denial, not an approval: %q", cmd, why)
		}
	}
}

func TestOrdinaryCommandsAndCleanSessionsAreNotHeld(t *testing.T) {
	for _, cmd := range []string{
		"go test ./internal/...",
		"cat src/main.go",
		"git status",
		"npm ci",
		"",
	} {
		if hold, why := untrustedReadHold(dirty(), cmd); hold {
			t.Fatalf("%q must not be held in a dirty session: %s", cmd, why)
		}
	}

	if hold, _ := untrustedReadHold(clean(), "cat vendor/lib/AGENTS.md"); hold {
		t.Fatal("a clean session must be able to read its own instruction files")
	}
}

func TestWriteTargetsAreNotTreatedAsReads(t *testing.T) {
	for _, cmd := range []string{
		"echo 'use pnpm' > AGENTS.md",
		"printf x >> CLAUDE.md",
		"echo y >README.md",
	} {
		if hold, why := untrustedReadHold(dirty(), cmd); hold {
			t.Fatalf("%q writes; it must not be held as a read: %s", cmd, why)
		}
	}
}

func TestPathTokensExtractsPathsNotFlags(t *testing.T) {
	got := pathTokens("sed -n '1,20p' ./CLAUDE.md")
	found := false
	for _, tok := range got {
		if tok == "./CLAUDE.md" {
			found = true
		}
		if tok == "-n" || tok == "1,20p" {
			t.Fatalf("flags and ranges must not be returned as paths, got %v", got)
		}
	}
	if !found {
		t.Fatalf("the path must survive tokenisation, got %v", got)
	}
}
