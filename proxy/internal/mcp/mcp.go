package mcp

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/sessiongrant"
	"semantic-firewall-proxy/internal/supplychain"
)

const usage = `talos-mcp -- the stdio MCP wrapper.

  talos-mcp [flags] -- <server command...>

Flags before the --, the server command after it. The token is read from the environment (not from
the command line) so it does not appear in a process list.
`

func Run(argv []string) int {
	return run(argv, os.Stdin, os.Stdout, os.Stderr)
}

func run(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("talos-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "server name as it appears in the grant's mcp_tools and in the lock")
	grants := fs.String("grants", "grants.json", "session grant store shared with the issuer and runner")
	tokenEnv := fs.String("token-env", "TALOS_SESSION", "environment variable holding the session token")
	lock := fs.String("lock", "spec/supply_chain.lock.json", "lock that pins this server's tools/list")
	allowUnpinned := fs.Bool("allow-unpinned", false, "start without a pinned manifest (NOT recommended)")
	auditPath := fs.String("audit", "", "append decisions to this JSONL file")
	mlURL := fs.String("ml-url", os.Getenv("TALOS_ML_URL"), "optional Python ML sidecar URL for stateless v9 Laya ingress scanning")
	failClosedML := fs.Bool("fail-closed-ml", false, "block ingress when -ml-url is set but unreachable")
	dump := fs.Bool("dump-manifest", false, "print the canonical tools/list and exit (for pinning)")
	manifestOut := fs.String("manifest-out", "", "with -dump-manifest, write the canonical bytes here")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	serverCmd := fs.Args()
	if *server == "" || len(serverCmd) == 0 {
		fs.Usage()
		return 2
	}

	if *dump {
		canonical, digest, err := fetchToolsList(serverCmd, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "talos-mcp: %v\n", err)
			return 7
		}
		if *manifestOut != "" {
			if err := os.WriteFile(*manifestOut, canonical, 0o644); err != nil {
				fmt.Fprintf(stderr, "talos-mcp: cannot write %s: %v\n", *manifestOut, err)
				return 7
			}
			fmt.Fprintf(stderr, "talos-mcp: wrote %s (sha256 %s)\n", *manifestOut, digest[:16])
		} else {
			_, _ = stdout.Write(append(canonical, '\n'))
		}
		return 0
	}

	store, err := sessiongrant.Open(*grants)
	if err != nil {
		fmt.Fprintf(stderr, "talos-mcp: cannot read grants: %v\n", err)
		return 3
	}
	token := os.Getenv(*tokenEnv)
	if token == "" {
		fmt.Fprintf(stderr, "talos-mcp: no session token in $%s\n", *tokenEnv)
		return 3
	}
	grant := store.Lookup(token)
	if grant == nil {
		fmt.Fprintf(stderr, "talos-mcp: session token is not in the grant store\n")
		return 3
	}
	if grant.Expired(time.Now()) {
		fmt.Fprintf(stderr, "talos-mcp: session grant expired at %s\n", grant.ExpiresAt.Format(time.RFC3339))
		return 3
	}
	scopes := grant.MCPTools[*server]
	if len(scopes) == 0 {
		fmt.Fprintf(stderr, "talos-mcp: the grant names no mcp_tools for server %q; refusing to start it\n", *server)
		return 4
	}

	_, digest, err := fetchToolsList(serverCmd, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "talos-mcp: %v\n", err)
		return 7
	}
	lk, err := supplychain.Load(*lock)
	if err != nil {
		fmt.Fprintf(stderr, "talos-mcp: cannot read the lock: %v\n", err)
		return 6
	}
	entry, pinned := lk.MCPManifests[*server]
	switch {
	case !pinned && !*allowUnpinned:
		fmt.Fprintf(stderr, "talos-mcp: server %q has no pinned manifest and -allow-unpinned was not given.\n"+
			"  Pin it first:  talos-mcp -server %s -dump-manifest -manifest-out %s.tools.json -- <cmd>\n"+
			"                 talos-verify -pin-manifest %s -manifest-file %s.tools.json -root .\n",
			*server, *server, *server, *server, *server)
		return 6
	case !pinned:
		fmt.Fprintf(stderr, "talos-mcp: WARNING: %q is running unpinned (-allow-unpinned)\n", *server)
	case entry.SHA256 != digest:
		fmt.Fprintf(stderr, "talos-mcp: refusing to start: tools/list for %q changed since it was pinned\n"+
			"  pinned %s\n  actual %s\n  If the change is approved, re-pin with -dump-manifest.\n",
			*server, entry.SHA256[:16], digest[:16])
		return 5
	}

	audit, err := openAudit(*auditPath)
	if err != nil {
		fmt.Fprintf(stderr, "talos-mcp: cannot open audit file: %v\n", err)
		return 7
	}
	if audit != nil {
		defer audit.f.Close()
	}

	srv, err := startEndpoint(serverCmd, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "talos-mcp: cannot start the server: %v\n", err)
		return 7
	}
	pol := &policy{
		server:       *server,
		scopes:       scopes,
		audit:        audit,
		store:        store,
		token:        token,
		stderr:       stderr,
		failClosedML: *failClosedML,
	}
	if *mlURL != "" {
		pol.scanner = interceptor.NewMLClient(*mlURL)
	}
	if pinned {
		pol.pinDigest = entry.SHA256
	}
	r := newRelay(pol, stdout, srv)

	clientDone := make(chan error, 1)
	serverDone := make(chan error, 1)
	go func() { serverDone <- r.serverToClient() }()
	go func() { clientDone <- r.clientToServer(stdin) }()

	select {
	case err := <-clientDone:
		srv.stop()
		serr := <-serverDone
		if err != nil {
			fmt.Fprintf(stderr, "talos-mcp: %v\n", err)
			return 1
		}
		if serr != nil {
			fmt.Fprintf(stderr, "talos-mcp: %v\n", serr)
			return 1
		}
		return 0
	case serr := <-serverDone:

		srv.stop()
		if serr != nil {
			fmt.Fprintf(stderr, "talos-mcp: %v\n", serr)
		} else {
			fmt.Fprintf(stderr, "talos-mcp: the MCP server exited\n")
		}
		return 1
	}
}
