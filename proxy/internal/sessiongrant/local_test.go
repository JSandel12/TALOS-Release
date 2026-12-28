package sessiongrant

import (
	"testing"
	"time"
)

func TestLoopbackAndHostAliasesAreRefused(t *testing.T) {
	for _, host := range []string{
		"localhost", "LOCALHOST", "localhost.", "127.0.0.1", "127.1.2.3", "::1", "[::1]",
		"0.0.0.0", "host.docker.internal", "gateway.docker.internal",
		"169.254.169.254", "metadata.google.internal", "",
	} {
		if why, local := LocalEndpoint(host); !local {
			t.Fatalf("%q must be refused as a destination (got allowed, reason empty)", host)
		} else if why == "" {
			t.Fatalf("%q must carry a reason", host)
		}
	}
}

func TestPrivateAndPublicHostsAreAllowed(t *testing.T) {
	for _, host := range []string{
		"10.0.0.5", "192.168.1.9", "172.16.4.4", "db.internal", "pypi.org", "registry.npmjs.org",
		"8.8.8.8", "2001:4860:4860::8888",
	} {
		if why, local := LocalEndpoint(host); local {
			t.Fatalf("%q must be allowed, refused because %q", host, why)
		}
	}
}

func TestIssueRefusesLocalDestinations(t *testing.T) {
	s := newStore(t)
	for _, d := range []string{"localhost", "127.0.0.1:6379", "host.docker.internal:5432", "169.254.169.254"} {
		g := &Grant{SessionID: "s", Workspace: "/w", Boundary: "docker+egress", Destinations: []string{d}}
		if _, err := s.Issue(g, time.Now()); err == nil {
			t.Fatalf("issuing a grant for %q must fail", d)
		}
	}

	g := &Grant{SessionID: "s", Workspace: "/w", Boundary: "docker+egress",
		Destinations: []string{"pypi.org", "127.0.0.1"}}
	if _, err := s.Issue(g, time.Now()); err == nil {
		t.Fatal("one bad entry must fail the whole grant")
	}
}
