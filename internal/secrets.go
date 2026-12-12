package internal

import (
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

const (
	secretsFileName = "secrets.toml"
)

// SecretsManager provides encryption and loading of secret material.
type SecretsManager struct {
	SecretFile string
	logger     *slog.Logger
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
		logger:     slog.Default(),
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
		s.logger.Warn("NOT ENCRYPTED", "path", s.SecretFile)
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

// ChangePassword prompts for the current and new passwords, decrypts file in
// memory and re-encrypts with a fresh salt and nonce, atomically replacing the
// file.
func (s *SecretsManager) ChangePassword() error {
	encrypted, err := s.cm.IsEncrypted(s.SecretFile)
	if err != nil {
		return err
	}
	if !encrypted {
		return fmt.Errorf("%w: cannot change password: %s", ErrNotEncrypted, s.SecretFile)
	}

	_, perm, err := s.Store.Stat(s.SecretFile)
	if err != nil {
		return err
	}

	var oldPW, newPW, plaintext []byte
	defer func() {
		clear(oldPW)
		clear(newPW)
		clear(plaintext)
	}()

	if oldPW, err = s.prompt.ReadPassword(false); err != nil {
		return err
	}
	if plaintext, err = s.cm.DecryptFile(s.SecretFile, oldPW); err != nil {
		return err
	}
	if newPW, err = s.prompt.ReadPassword(true); err != nil {
		return err
	}

	newEncrypted, err := s.cm.EncryptBytes(plaintext, newPW)
	if err != nil {
		return err
	}

	return s.Store.WriteAtomic(s.SecretFile, newEncrypted, perm)
}

// Encrypt encrypts SecretFile in place after confirming password.
func (s *SecretsManager) Encrypt() error {
	encrypted, err := s.cm.IsEncrypted(s.SecretFile)
	if err != nil {
		return err
	}
	if encrypted {
		return ErrDoubleEncryption
	}

	pw, err := s.prompt.ReadPassword(true)
	if err != nil {
		return err
	}
	defer clear(pw)

	return s.cm.EncryptFileInPlace(s.SecretFile, pw)
}

// Decrypt decrypts SecretFile in place.
func (s *SecretsManager) Decrypt() error {
	encrypted, err := s.cm.IsEncrypted(s.SecretFile)
	if err != nil {
		return err
	}
	if !encrypted {
		return fmt.Errorf("%w: %s", ErrNotEncrypted, s.SecretFile)
	}

	pw, err := s.prompt.ReadPassword(false)
	if err != nil {
		return err
	}
	defer clear(pw)

	return s.cm.DecryptFileInPlace(s.SecretFile, pw)
}
