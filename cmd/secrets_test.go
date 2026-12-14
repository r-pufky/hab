package cmd

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestSecretsCommandSymbols(t *testing.T) {
	if secretsCmd == nil {
		t.Fatal("expected secretsCmd to be initialized")
	}

	hasSubcommand := func(parent *cobra.Command, name string) bool {
		for _, sub := range parent.Commands() {
			if sub.Name() == name {
				return true
			}
		}
		return false
	}

	for _, name := range []string{"load", "rotate", "encrypt", "decrypt"} {
		if !hasSubcommand(secretsCmd, name) {
			t.Fatalf("expected secrets subcommand %q to be registered", name)
		}
	}

	if secretsLoadCmd.Flags().Lookup("show-values") == nil {
		t.Fatal("expected show-values flag on secrets load")
	}

	_ = newSecretsManagerFromViper
}
