package main

import (
	"os"

	"github.com/omimibot/siftlog/internal/cli"
)

var exit = os.Exit

func main() { exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
