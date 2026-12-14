package cmd

import "testing"

func TestRootCommandSymbols(t *testing.T) {
	if rootCmd == nil {
		t.Fatal("expected rootCmd to be initialized")
	}
	if rootCmd.PersistentFlags().Lookup("config-dir") == nil {
		t.Fatal("expected persistent config-dir flag on rootCmd")
	}
	_ = Execute
}
