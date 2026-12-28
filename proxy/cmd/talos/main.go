package main

import (
	"fmt"
	"os"

	"semantic-firewall-proxy/internal/answer"
	"semantic-firewall-proxy/internal/egress"
	"semantic-firewall-proxy/internal/fwd"
	"semantic-firewall-proxy/internal/issuer"
	"semantic-firewall-proxy/internal/mcp"
	"semantic-firewall-proxy/internal/runner"
	"semantic-firewall-proxy/internal/server"
	"semantic-firewall-proxy/internal/verify"
)

const usage = `talos -- one binary, one process per role.

  talos issuer    mint and attest session grants
  talos runner    execute tool calls inside the boundary
  talos egress    the session's only route out (HTTP chokepoint, TLS inspection)
  talos fwd       non-HTTP forwarder
  talos answer    the human approval channel
  talos mcp       stdio MCP wrapper (per-tool grants, manifest pin, result taint)
  talos verify    verify pinned artefacts and MCP manifests
  talos server    Plane A: the detector reverse proxy and dashboard
  talos version   print the build version

Each command keeps its own flags: talos <command> -h.
`

var version = "dev"

func main() {
	os.Exit(dispatch(os.Args[1:]))
}

func dispatch(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(os.Stdout, usage)
		return 0
	case "version", "--version":
		fmt.Printf("talos %s\n", version)
		return 0
	case "issuer":
		issuer.Run(rest)
	case "runner":
		runner.Run(rest)
	case "egress":
		egress.Run(rest)
	case "fwd":
		fwd.Run(rest)
	case "answer":
		answer.Run(rest)
	case "verify":
		verify.Run(rest)
	case "server":
		server.Run(rest)
	case "mcp":
		return mcp.Run(rest)
	default:
		fmt.Fprintf(os.Stderr, "talos: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	return 0
}
