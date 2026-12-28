package main

import (
	"os"

	"semantic-firewall-proxy/internal/fwd"
)

func main() {
	fwd.Run(os.Args[1:])
}
