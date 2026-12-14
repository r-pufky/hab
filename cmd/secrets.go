package cmd

import (
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/r-pufky/hab/internal"
)

var secretsCmd = &cobra.Command{
	Use:   "secrets",
	Short: "Manage secrets.toml",
}

var showSecretValues bool

// TODO: additional sub-commands should use this; remove when implemented.
var secretsLoadCmd = &cobra.Command{
	Use:   "load",
	Short: "display loaded secrets",
	RunE: func(cmd *cobra.Command, args []string) error {
		sm, err := newSecretsManagerFromViper()
		if err != nil {
			return err
		}

		data, err := sm.Load()
		if err != nil {
			return err
		}
		defer internal.ClearByteTOML(data)

		internal.PrintSecretMap(cmd.OutOrStdout(), "", data, showSecretValues)
		return nil
	},
}

var secretsRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Rotate the password, salt, and nonce of the secret file",
	RunE: func(cmd *cobra.Command, args []string) error {
		sm, err := newSecretsManagerFromViper()
		if err != nil {
			return err
		}
		return sm.Rotate()
	},
}

var secretsEncryptCmd = &cobra.Command{
	Use:   "encrypt",
	Short: "Encrypt the secret file in place",
	RunE: func(cmd *cobra.Command, args []string) error {
		sm, err := newSecretsManagerFromViper()
		if err != nil {
			return err
		}
		return sm.Encrypt()
	},
}

var secretsDecryptCmd = &cobra.Command{
	Use:   "decrypt",
	Short: "Decrypt the secret file in place",
	RunE: func(cmd *cobra.Command, args []string) error {
		sm, err := newSecretsManagerFromViper()
		if err != nil {
			return err
		}
		return sm.Decrypt()
	},
}

func init() {
	rootCmd.AddCommand(secretsCmd)
	secretsCmd.AddCommand(
		secretsLoadCmd,
		secretsRotateCmd,
		secretsEncryptCmd,
		secretsDecryptCmd,
	)
	secretsLoadCmd.Flags().BoolVar(&showSecretValues, "show-values", false, "display plaintext secret values")
}

func newSecretsManagerFromViper() (*internal.SecretsManager, error) {
	dir := viper.GetString("config_dir")
	var store internal.OSFileStore
	return internal.NewSecretsManager(store, dir)
}
