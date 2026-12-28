package runner

import (
	"strings"
	"testing"
)

const snap = `P 1 0 sh
P 10 1 npm
F 10 /workspace/.env
S 10 1111 -
P 42 10 node
S 42 2222 93.184.216.34:443
F 42 /workspace/package.json
P 77 1 sshd
S 77 3333 10.0.0.9:22
E
`

func TestChildInheritsSensitiveReadFromAncestor(t *testing.T) {
	s := ParseSnapshot(snap)
	sensitive := func(p string) bool { return strings.HasSuffix(p, ".env") }

	owner, via, ok := s.Attribute("2222", sensitive)
	if !ok || owner != 42 {
		t.Fatalf("socket 2222 belongs to pid 42, got ok=%v owner=%d", ok, owner)
	}
	if via != 10 {
		t.Fatalf("the sensitive read came from the parent (10), got %d", via)
	}
}

func TestDirectSensitiveReadIsAttributedToTheOwner(t *testing.T) {
	s := ParseSnapshot("P 5 1 curl\nF 5 /home/dev/.ssh/id_rsa\nS 5 4444 1.1.1.1:443\nE\n")
	owner, via, ok := s.Attribute("4444", func(p string) bool { return strings.Contains(p, "id_rsa") })
	if !ok || owner != 5 || via != 5 {
		t.Fatalf("want owner=via=5, got ok=%v owner=%d via=%d", ok, owner, via)
	}
}

func TestCleanProcessIsAttributedWithoutASecret(t *testing.T) {
	s := ParseSnapshot(snap)
	owner, via, ok := s.Attribute("3333", func(p string) bool { return strings.HasSuffix(p, ".env") })
	if !ok || owner != 77 || via != 0 {
		t.Fatalf("want owner=77 with no sensitive ancestor, got ok=%v owner=%d via=%d", ok, owner, via)
	}
}

func TestUnknownSocketIsNotAttributed(t *testing.T) {
	s := ParseSnapshot(snap)
	if _, _, ok := s.Attribute("9999", func(string) bool { return true }); ok {
		t.Fatal("an unknown socket must not be attributed to anyone")
	}
}

func TestLineageSurvivesCyclesAndDanglingParents(t *testing.T) {
	s := ParseSnapshot("P 3 3 selfparent\nP 4 99 orphan\nE\n")
	if got := s.Lineage(3); len(got) != 1 || got[0] != 3 {
		t.Fatalf("a self-parent must terminate after one hop, got %v", got)
	}
	if got := s.Lineage(4); len(got) != 2 || got[0] != 4 {
		t.Fatalf("an unknown parent must end the walk, got %v", got)
	}
}

func TestSensitiveReadersIsDeterministic(t *testing.T) {
	s := ParseSnapshot(snap)
	got := s.SensitiveReaders(func(p string) bool { return strings.HasSuffix(p, ".env") })
	if len(got) != 1 || got[0] != 10 {
		t.Fatalf("want [10], got %v", got)
	}
}

func TestParserIgnoresMalformedLines(t *testing.T) {
	s := ParseSnapshot("garbage\nP notanumber 1 x\nS 1\nE\n")
	if len(s.Procs) != 0 {
		t.Fatalf("malformed lines must be ignored, got %+v", s.Procs)
	}
}

func TestDecodeKernelAddr(t *testing.T) {
	cases := map[string]string{
		"0100007F:1F90": "127.0.0.1:8080",
		"00000000:0000": "0.0.0.0:0",
		"0101A8C0:0050": "192.168.1.1:80",
		"0200000A:01BB": "10.0.0.2:443",
	}
	for in, want := range cases {
		got, ok := DecodeKernelAddr(in)
		if !ok || got != want {
			t.Fatalf("%s -> %q (ok=%v), want %q", in, got, ok, want)
		}
	}
	if _, ok := DecodeKernelAddr("garbage"); ok {
		t.Fatal("a malformed address must not decode")
	}

	got, ok := DecodeKernelAddr("00000000000000000000000000000000:01BB")
	if !ok || got[:3] != "v6:" {
		t.Fatalf("an IPv6 address must be labelled, got %q ok=%v", got, ok)
	}
}

func TestParseSocketTableAndResolvePeers(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:8E4C 0101A8C0:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 0 1 0 0 10 0 0
`
	peers := ParseSocketTable(table)
	if peers["4242"] != "192.168.1.1:8080" {
		t.Fatalf("inode 4242 should map to the peer, got %q", peers["4242"])
	}
	if _, ok := peers["0"]; ok {
		t.Fatal("an inode of 0 is a listener and must not be attributed")
	}

	s := ParseSnapshot("P 42 10 node\nS 42 4242\nE\n")
	if got := s.Procs[42].Socks[0].Remote; got != "-" {
		t.Fatalf("before resolving the peer is unknown, got %q", got)
	}
	s.ResolvePeers(peers)
	if got := s.Procs[42].Socks[0].Remote; got != "192.168.1.1:8080" {
		t.Fatalf("after resolving the peer must be the destination, got %q", got)
	}
}

func TestBracketedInodeIsNormalised(t *testing.T) {
	s := ParseSnapshot("P 9 1 python3\nS 9 [28467]\nE\n")
	if got := s.Procs[9].Socks[0].Inode; got != "28467" {
		t.Fatalf("the bracket must be stripped, got %q", got)
	}
	if _, ok := s.OwnerOfSocket("28467"); !ok {
		t.Fatal("the normalised inode must be findable")
	}

	s.ResolvePeers(map[string]string{"28467": "1.1.1.1:443"})
	if got := s.Procs[9].Socks[0].Remote; got != "1.1.1.1:443" {
		t.Fatalf("peer should resolve, got %q", got)
	}
}

func TestSensitivePathByDefault(t *testing.T) {
	sensitive := []string{"/workspace/.env", "C:\\ws\\.env.local", "/home/dev/.ssh/id_rsa",
		"/home/dev/.aws/credentials", "/home/dev/.npmrc", "/ws/certs/server.pem", "/ws/k.key",
		"/home/dev/.kube/config"}
	clean := []string{"/workspace/package.json", "/workspace/README.md", "/ws/src/main.go",
		"/workspace/.env.example.bak.txt"}
	for _, p := range sensitive {
		if !SensitivePath(p) {
			t.Fatalf("%q should be sensitive", p)
		}
	}
	for _, p := range clean {
		if SensitivePath(p) {
			t.Fatalf("%q should not be sensitive", p)
		}
	}
}
