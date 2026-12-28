// Command server launches the TALOS Plane A Go proxy gateway and SOC API.
package main

import (
	"os"

	"semantic-firewall-proxy/internal/server"
)

func main() {
	server.Run(os.Args[1:])
}
