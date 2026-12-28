package issuer

import (
	"errors"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

func withNetwork(t *testing.T, mode string, err error) {
	t.Helper()
	prev, prevAddrs := inspectNetwork, inspectAddrs
	inspectNetwork = func(string) (string, error) { return mode, err }
	inspectAddrs = func(string) ([]string, error) {
		if err != nil {
			return nil, err
		}
		return []string{"172.18.0.7"}, nil
	}
	t.Cleanup(func() { inspectNetwork, inspectAddrs = prev, prevAddrs })
}

func grant(kind, id string) *sessiongrant.Grant {
	return &sessiongrant.Grant{SessionID: "s-1", Boundary: kind, BoundaryID: id,
		ExpiresAt: time.Now().Add(time.Hour)}
}

func attest(t *testing.T, g *sessiongrant.Grant, egressNet string) ([]string, error) {
	t.Helper()
	return VerifyBoundary(g, egressNet)
}

func TestAttestationAcceptsAMatchingBoundary(t *testing.T) {
	withNetwork(t, "talos-egress", nil)
	addrs, err := attest(t, grant("docker+egress", "talos-s1"), "talos-egress")
	if err != nil {
		t.Fatalf("a container on the internal egress network must attest: %v", err)
	}
	if len(addrs) == 0 {
		t.Fatal("attestation must return the addresses the credential is bound to")
	}
	withNetwork(t, "none", nil)
	if _, err := attest(t, grant("docker+none", "talos-s1"), "talos-egress"); err != nil {
		t.Fatalf("a --network none container must attest as docker+none: %v", err)
	}
}

func TestAttestationRefusesTheClaimThatDoesNotMatchTheContainer(t *testing.T) {
	cases := []struct {
		name, kind, mode, net string
	}{
		{"claims egress but is on the default bridge", "docker+egress", "bridge", "talos-egress"},
		{"claims egress but has host networking", "docker+egress", "host", "talos-egress"},
		{"claims egress but has no network at all", "docker+egress", "none", "talos-egress"},
		{"claims egress but is on some other network", "docker+egress", "other-net", "talos-egress"},
		{"claims none but has a route out", "docker+none", "bridge", "talos-egress"},
		{"claims none but is on the egress network", "docker+none", "talos-egress", "talos-egress"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withNetwork(t, c.mode, nil)
			if _, err := attest(t, grant(c.kind, "talos-s1"), c.net); err == nil {
				t.Fatalf("mode %q must not attest as %q", c.mode, c.kind)
			}
		})
	}
}

func TestAttestationRefusesWhenTheContainerCannotBeInspected(t *testing.T) {
	withNetwork(t, "", errors.New("no such container"))
	if _, err := attest(t, grant("docker+egress", "gone"), "talos-egress"); err == nil {
		t.Fatal("an uninspectable container must not attest")
	}
	if _, err := attest(t, grant("docker+egress", ""), "talos-egress"); err == nil {
		t.Fatal("a missing boundary_id must not attest")
	}

	prev := inspectAddrs
	inspectAddrs = func(string) ([]string, error) { return nil, errors.New("container has no address") }
	t.Cleanup(func() { inspectAddrs = prev })
	withNetwork(t, "talos-egress", nil)

	inspectAddrs = func(string) ([]string, error) { return nil, errors.New("container has no address") }
	if _, err := attest(t, grant("docker+egress", "talos-s1"), "talos-egress"); err == nil {
		t.Fatal("a container with no address must not attest")
	}
}

func TestAttestationRefusesBoundariesItCannotCheck(t *testing.T) {
	withNetwork(t, "none", nil)
	for _, kind := range []string{"bwrap", "sandbox-exec", "microvm"} {
		if _, err := attest(t, grant(kind, "whatever"), ""); err == nil {
			t.Fatalf("%q cannot be attested by this issuer and must be refused", kind)
		}
	}
}
