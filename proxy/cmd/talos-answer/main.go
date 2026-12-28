package main

import (
	"os"

	"semantic-firewall-proxy/internal/answer"
)

func main() {
	answer.Run(os.Args[1:])
}
