package issuer

import (
	"fmt"
	"os/exec"
	"strings"

	"semantic-firewall-proxy/internal/sessiongrant"
)

var inspectNetwork = func(container string) (string, error) {
	out, err := exec.Command("docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}", container).Output()
	if err != nil {
		return "", fmt.Errorf("docker inspect %s: %w", container, err)
	}
	return strings.TrimSpace(string(out)), nil
}

var inspectAddrs = func(container string) ([]string, error) {
	out, err := exec.Command("docker", "inspect", "-f",
		"{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", container).Output()
	if err != nil {
		return nil, fmt.Errorf("docker inspect addrs %s: %w", container, err)
	}
	addrs := []string{}
	for _, f := range strings.Fields(string(out)) {
		if f != "" {
			addrs = append(addrs, f)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("container %q has no address: nothing to bind the credential to", container)
	}
	return addrs, nil
}

func VerifyBoundary(g *sessiongrant.Grant, egressNetwork string) ([]string, error) {
	if g.BoundaryID == "" {
		return nil, fmt.Errorf("boundary_id is required: name the container that is enforcing the boundary")
	}
	mode, err := inspectNetwork(g.BoundaryID)
	if err != nil {
		return nil, err
	}
	switch g.Boundary {
	case "docker+none":
		if mode != "none" {
			return nil, fmt.Errorf("claimed docker+none but container %q has NetworkMode=%q", g.BoundaryID, mode)
		}
	case "docker+egress":
		if mode == "none" {
			return nil, fmt.Errorf("claimed docker+egress but container %q has no network at all "+
				"(the proxy could not be reached, so this is not the attested mode)", g.BoundaryID)
		}
		if mode == "host" || mode == "bridge" || mode == "default" {
			return nil, fmt.Errorf("container %q is on NetworkMode=%q — an unattested route out of the session",
				g.BoundaryID, mode)
		}
		if egressNetwork != "" && mode != egressNetwork {
			return nil, fmt.Errorf("container %q is on NetworkMode=%q but the egress network is %q",
				g.BoundaryID, mode, egressNetwork)
		}
	default:

		return nil, fmt.Errorf("boundary %q cannot be attested by this issuer yet; "+
			"run a docker boundary or pass --allow-unverified for development", g.Boundary)
	}
	return inspectAddrs(g.BoundaryID)
}
