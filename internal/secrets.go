package internal

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
)

const (
	secretsFileName = "secrets.toml"
)

// PVEAuth provides credentials for PVE API. The caller retains ownership of
// password and totp_secret and should call PVEAuth.Clear() when finished.
type PVEAuth struct {
	username    string
	password    []byte
	realm       string
	endpoint    string
	totp_secret []byte
	tls_verify  bool
	totp_enable bool
}

// Clear zeroes sensitive []byte fields and drops slice references.
func (a *PVEAuth) Clear() {
	if a == nil {
		return
	}
	clear(a.password)
	a.password = nil

	clear(a.totp_secret)
	a.totp_secret = nil
}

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
// map and should call ClearByteTOML(map) when finished.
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
		s.logger.Warn("SECRETS NOT ENCRYPTED", "path", s.SecretFile)
		if rawTOML, err = s.Store.ReadFile(s.SecretFile); err != nil {
			return nil, err
		}
	}

	return ParseByteTOML(rawTOML)
}

// Rotate prompts for the current and new passwords, decrypts file in memory
// and re-encrypts with a fresh salt and nonce, atomically replacing the file.
func (s *SecretsManager) Rotate() error {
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

// ParsePVEAuth loads authentication credentials from secrets store.
func (s *SecretsManager) ParsePVEAuth() (*PVEAuth, error) {
	parsed, err := s.Load()
	if err != nil {
		return nil, err
	}
	defer ClearByteTOML(parsed)

	var auth PVEAuth

	if v, ok := parsed["username"]; ok {
		s, ok := v.([]byte)
		if !ok {
			auth.Clear()
			return nil, errors.New("username must be a string")
		}
		auth.username = string(s)
	}

	if v, ok := parsed["password"]; ok {
		b, ok := v.([]byte)
		if !ok {
			auth.Clear()
			return nil, errors.New("password must be a string")
		}
		auth.password = bytes.Clone(b)
	}

	if v, ok := parsed["realm"]; ok {
		s, ok := v.([]byte)
		if !ok {
			auth.Clear()
			return nil, errors.New("realm must be a string")
		}
		auth.realm = string(s)
	}

	if v, ok := parsed["endpoint"]; ok {
		s, ok := v.([]byte)
		if !ok {
			auth.Clear()
			return nil, errors.New("endpoint must be a string")
		}
		auth.endpoint = string(s)
	}

	if v, ok := parsed["totp_secret"]; ok {
		b, ok := v.([]byte)
		if !ok {
			auth.Clear()
			return nil, errors.New("totp_secret must be a string")
		}
		auth.totp_secret = bytes.Clone(b)
	}

	if v, ok := parsed["tls_verify"]; ok {
		flag, ok := v.(bool)
		if !ok {
			auth.Clear()
			return nil, errors.New("tls_verify must be a bool")
		}
		auth.tls_verify = flag
	}

	if v, ok := parsed["totp_enable"]; ok {
		flag, ok := v.(bool)
		if !ok {
			auth.Clear()
			return nil, errors.New("totp_enable must be a bool")
		}
		auth.totp_enable = flag
	}

	return &auth, nil
}
