package main

import (
	"os"

	"semantic-firewall-proxy/internal/egress"
)

func main() {
	egress.Run(os.Args[1:])
}
