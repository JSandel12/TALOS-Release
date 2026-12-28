package main

import (
	"os"

	"semantic-firewall-proxy/internal/runner"
)

func main() {
	runner.Run(os.Args[1:])
}
