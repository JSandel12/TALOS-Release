package main

import (
	"os"

	"semantic-firewall-proxy/internal/issuer"
)

func main() {
	issuer.Run(os.Args[1:])
}
