package internal

import (
	"fmt"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

const (
	secretsFileName = "secrets.toml"
)

// SecretsManager provides encryption and loading of secret material.
type SecretsManager struct {
	SecretFile string
	Store      FileStore
	cm         CipherManager
	prompt     PromptProvider
}

// NewSecretsManager creates a SecretsManager using provided FileStore with a
// default CipherManager and DefaultPasswordPolicy.
func NewSecretsManager(store FileStore, configDir string) (*SecretsManager, error) {
	if store == nil {
		store = OSFileStore{}
	}
	if configDir == "" {
		configDir = "."
	}

	absDir, err := store.Abs(configDir)
	if err != nil {
		return nil, fmt.Errorf("resolve secrets directory: %w", err)
	}

	return &SecretsManager{
		SecretFile: filepath.Join(absDir, secretsFileName),
		Store:      store,
		cm:         *NewCipherManager(store),
		prompt:     *NewPromptProvider(),
	}, nil
}

// Load returns map containing data from TOML file. File decrypted if needed,
// Unencrypted files will always log a warning. The caller retains ownership of
// map and should clear() when finished.
func (s *SecretsManager) Load() (map[string]any, error) {
	encrypted, err := s.cm.IsEncrypted(s.SecretFile)
	if err != nil {
		return nil, err
	}

	var pw, rawTOML []byte
	defer func() {
		clear(rawTOML)
		clear(pw)
	}()

	if encrypted {
		if pw, err = s.prompt.ReadPassword(false); err != nil {
			return nil, err
		}
		if rawTOML, err = s.cm.DecryptFile(s.SecretFile, pw); err != nil {
			return nil, err
		}
	} else {
		// TODO fix logging when secrets manager more complete.
		// slog.Warn("SECRETS FILE IS UNENCRYPTED. THIS MESSAGE CANNOT BE REMOVED.")
		if rawTOML, err = s.Store.ReadFile(s.SecretFile); err != nil {
			return nil, err
		}
	}

	// TODO - strings are on the heap and immutable, need to find a better way to
	// ensure this is wiped (after secrets working).

	// Access top-level dynamic values using type assertions
	// if title, ok := data["title"].(string); ok {
	// 	fmt.Println("Title:", title)
	// }

	// Access nested TOML tables (e.g., [database])
	//if db, ok := data["database"].(map[string]any); ok {
	//	if port, ok := db["port"].(int64); ok { // Note: TOML integers decode as int64
	//		fmt.Println("Database Port:", port)
	//	}
	//}

	var secrets map[string]any
	if err := toml.Unmarshal(rawTOML, &secrets); err != nil {
		return nil, err
	}

	return secrets, nil
}
