package main

import (
	"os"

	"semantic-firewall-proxy/internal/verify"
)

func main() {
	verify.Run(os.Args[1:])
}
