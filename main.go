package main

import (
	"os"

	"github.com/r-pufky/hab/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
