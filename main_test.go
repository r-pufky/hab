package main

import (
	"testing"

	"github.com/r-pufky/hab/cmd"
)

func TestMainSymbols(t *testing.T) {
	_ = main
	_ = cmd.Execute
}
