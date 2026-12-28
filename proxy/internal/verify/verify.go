package verify

import (
	"flag"
	"fmt"
	"os"

	"semantic-firewall-proxy/internal/supplychain"
)

func Run(argv []string) {
	flag.CommandLine = flag.NewFlagSet("talos verify", flag.ExitOnError)
	root := flag.String("root", ".", "repository root that lock paths are relative to")
	lockPath := flag.String("lock", "spec/supply_chain.lock.json", "lock file")
	doPin := flag.Bool("pin", false, "record the current model hashes")
	doVerify := flag.Bool("verify", false, "verify models and MCP manifests (exit 1 on any mismatch)")
	pinName := flag.String("pin-manifest", "", "record an MCP server manifest under this name")
	manifestPath := flag.String("manifest-file", "", "manifest file hashed by -pin-manifest")
	flag.CommandLine.Parse(argv)

	switch {
	case *doPin:
		n, err := supplychain.PinModels(*lockPath, *root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "talos-verify: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("pinned %d model files -> %s\n", n, *lockPath)

	case *pinName != "":
		if *manifestPath == "" {
			fmt.Fprintln(os.Stderr, "talos-verify: -pin-manifest needs -manifest-file PATH")
			os.Exit(2)
		}
		sum, err := supplychain.PinManifest(*lockPath, *pinName, *manifestPath, *root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "talos-verify: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("pinned manifest %q = %s...\n", *pinName, sum[:16])

	case *doVerify:
		os.Exit(verify(*lockPath, *root))

	default:
		flag.Usage()
		os.Exit(2)
	}
}

func verify(lockPath, root string) int {
	rep, err := supplychain.Check(lockPath, root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "talos-verify: %v\n", err)
		return 2
	}
	for _, p := range rep.Problems {
		fmt.Printf("  %s\n", p.Error())
	}
	fmt.Printf("models: %d pinned, manifests: %d pinned, %d problem(s)\n",
		rep.Models, rep.Manifests, len(rep.Problems))
	if !rep.OK() {
		return 1
	}
	return 0
}
