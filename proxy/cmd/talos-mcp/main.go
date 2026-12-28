package main

import (
	"os"

	"semantic-firewall-proxy/internal/mcp"
)

func main() {
	os.Exit(mcp.Run(os.Args[1:]))
}
