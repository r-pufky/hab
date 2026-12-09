// Vault mechanisms are used to wrap plaintext material (seeds) in an encrypted
// at rest state using post-quantum safe cryptography. This enables seeds to be
// rotated and underlying mechanism change without the need to re-encrypt all
// data.
//
// Mechanisms:
// * Password - use Argon2id w/ post-quantum cryptography.

package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/r-pufky/hab/internal/store"
	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

const (
	argon2SaltLen        = 16         // Argon2id salt length.
	argon2Time    uint32 = 3          // Argon2id iterations.
	argon2Memory  uint32 = 64 * 1024  // Argon2id memory cost in KiB.
	argon2Threads uint8  = 4          // Argon2id parallel threads.
	SeedFile             = "seed.enc" // Password seed file name.
)

var (
	ErrInvalidSeedDir = errors.New("invalid seed directory")
	ErrInvalidPrompt  = errors.New("password prompt not configured")
	ErrPassEmpty      = errors.New("password must not be empty")
	ErrPassMismatch   = errors.New("passwords do not match")
	ErrPassCipherLen  = errors.New("invalid cipher block length")
)

// PromptFn defines the prompt function signature as a type to inject
// non-interactively for testing.
type PromptFn func(label string) ([]byte, error)

// defaultPrompt displays the prompt on stderr and reads a password from stdin
// without echoing characters to the terminal.
func defaultPrompt(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	defer fmt.Fprintln(os.Stderr)

	return term.ReadPassword(int(os.Stdin.Fd()))
}

// Options configures a new Vault instance.
type VaultOptions struct {
	Token   []byte       // Optional initial token; if non-empty, Retain defaults to true.
	FS      store.Store  // Optional storage backend (defaults to local disk).
	SeedDir string       // Root directory for disk store (defaults to working directory).
	RNG     io.Reader    // Entropy source (defaults to crypto/rand.Reader).
	Logger  *slog.Logger // Logger backend (defaults to slog.Default()).
	Retain  bool         // Retain token in memory after unlock.
}

// Vault manages encrypted seed material on disk and in memory.
// TODO: re-order for packing.
type Vault struct {
	token    []byte       // Token used to derive vault key, affected by Retain.
	fs       store.Store  // Filesystem backing store to use.
	seedDir  string       // Root directory to store encrypted seed material.
	rng      io.Reader    // Random entropy reader source.
	logger   *slog.Logger // Logging backend to use.
	promptFn PromptFn     // Interactive prompt function signature for password.
	Retain   bool         // Retain token in memory after unlock.
}

// NewVault constructs a configured Vault instance.
func (v *Vault) NewVault(opts VaultOptions) (*Vault, error) {
	retain := opts.Retain

	var token []byte
	if len(opts.Token) > 0 {
		token = bytes.Clone(opts.Token)
		retain = true
	}

	var fs store.Store = &store.OSStore{}
	if opts.FS != nil {
		fs = opts.FS
	}

	seedDir := strings.TrimSpace(opts.SeedDir)
	if seedDir == "" {
		dir, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("%w (%q): %w", ErrInvalidSeedDir, dir, err)
		}
		seedDir = dir
	}

	rng := rand.Reader
	if opts.RNG != nil {
		rng = opts.RNG
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Vault{
		token:    token,
		Retain:   retain,
		fs:       fs,
		seedDir:  seedDir,
		rng:      rng,
		promptFn: defaultPrompt,
		logger:   logger,
	}, nil
}

// Lock wipes retained token.
func (v *Vault) Lock() {
	if len(v.token) > 0 {
		clear(v.token)
	}
	v.token = nil
}

// seedPath returns absolute path to seed file to use based on mechanism used.
func (v *Vault) seedPath() string {
	return filepath.Join(v.seedDir, SeedFile)
}

// promptPassword returns a user-entered password.
func (v *Vault) promptPassword(label string) ([]byte, error) {
	if v.promptFn == nil {
		return nil, ErrInvalidPrompt
	}

	pw, err := v.promptFn(label)
	if err != nil {
		clear(pw)
		return nil, fmt.Errorf("prompt for password: %w", err)
	}

	trimmed := bytes.TrimSpace(pw)
	if len(trimmed) == 0 {
		clear(pw)
		return nil, ErrPassEmpty
	}

	out := bytes.Clone(trimmed) // Clone to new memory buffer and wipe.
	clear(pw)
	return out, nil
}

// prompt returns a user-entered password, requiring confirmation when confirm
// is true.
func (v *Vault) prompt(confirm bool) ([]byte, error) {
	pw, err := v.promptPassword("Enter password: ")
	if err != nil {
		return nil, err
	}

	if !confirm {
		return pw, nil
	}

	confirmPW, err := v.promptPassword("Confirm password: ")
	if err != nil {
		clear(pw)
		return nil, err
	}

	if !bytes.Equal(pw, confirmPW) {
		clear(pw)
		clear(confirmPW)
		return nil, ErrPassMismatch
	}

	clear(confirmPW)
	return pw, nil
}

// deriveKey derives a fixed-length encryption key from given vault mechanism.
func (v *Vault) deriveKey(salt []byte, confirm bool) ([]byte, error) {
	if len(v.token) == 0 {
		pw, err := v.prompt(confirm)
		if err != nil {
			return nil, err
		}
		v.token = pw
	}

	key := argon2.IDKey(
		v.token,
		salt,
		argon2Time,
		argon2Memory,
		argon2Threads,
		envKeyLen,
	)

	if !v.Retain {
		v.Lock()
	}

	return key, nil
}

// encrypt seals plain text using a key derived from the vault token and a
// random salt+nonce via Argon2id + AES-256-GCM. Both salt and nonce are
// authenticated via GCM additional data (AAD) and prepended to the output to
// prevent tampering.
func (v *Vault) encrypt(plain []byte) ([]byte, error) {
	if v.rng == nil {
		v.rng = rand.Reader
	}

	salt := make([]byte, argon2SaltLen)
	if _, err := io.ReadFull(v.rng, salt); err != nil {
		return nil, fmt.Errorf("generate random salt: %w", err)
	}

	nonce := make([]byte, envNonceLen)
	if _, err := io.ReadFull(v.rng, nonce); err != nil {
		return nil, fmt.Errorf("generate random nonce: %w", err)
	}

	key, err := v.deriveKey(salt, false)
	if err != nil {
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher block: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM mode: %w", err)
	}

	aad := make([]byte, 0, len(salt)+len(nonce))
	aad = append(aad, salt...)
	aad = append(aad, nonce...)

	cipher := gcm.Seal(nil, nonce, plain, aad)

	out := make([]byte, 0, len(salt)+len(nonce)+len(cipher))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, cipher...)
	return out, nil
}

// decrypt opens a sealed payload produced by encrypt, verifying the salt and
// nonce via GCM additional authenticated data (AAD) to identify tampering.
func (v *Vault) decrypt(sealed []byte) ([]byte, error) {
	minHeaderLen := argon2SaltLen + envNonceLen
	if len(sealed) < minHeaderLen {
		return nil, fmt.Errorf("%w: got %d bytes, want at least %d", ErrPassCipherLen, len(sealed), minHeaderLen)
	}

	salt := sealed[:argon2SaltLen]
	key, err := v.deriveKey(salt, false)
	if err != nil {
		return nil, fmt.Errorf("derive decryption key: %w", err)
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher block: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM mode: %w", err)
	}

	minLen := minHeaderLen + gcm.Overhead()
	if len(sealed) < minLen {
		return nil, fmt.Errorf("%w: got %d bytes, want at least %d", ErrPassCipherLen, len(sealed), minLen)
	}

	nonce := sealed[argon2SaltLen:minHeaderLen]
	cipherBlob := sealed[minHeaderLen:]

	aad := make([]byte, 0, len(salt)+len(nonce))
	aad = append(aad, salt...)
	aad = append(aad, nonce...)

	plain, err := gcm.Open(nil, nonce, cipherBlob, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed: %w", err)
	}

	return plain, nil
}

// Load returns the ML-KEM-1024 decapsulation key used for encryption on
// targets. A new seed is generated if one does not exist and stored in
// seedDir. Prompts for a password if a vault token is not currently set.
func (v *Vault) Load() (*mlkem.DecapsulationKey1024, error) {
	seedPath := v.seedPath()

	var seed []byte
	defer func() {
		clear(seed)
	}()

	cipherBlob, err := v.fs.ReadFile(seedPath)
	if err == nil {
		seed, err = v.decrypt(cipherBlob)
		if err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		v.logger.Warn("Seed does not exist, creating", "path", seedPath)

		seed, err = generateSeed(v.rng)
		if err != nil {
			return nil, err
		}

		if err := v.saveConfirm(seed, true); err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("failed disk read %s: %w", seedPath, err)
	}

	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("failed to create decapsulation key: %w", err)
	}
	return dk, nil
}

// Save calls saveConfirm without prompting for a new password.
func (v *Vault) Save(seed []byte) error {
	return v.saveConfirm(seed, false)
}

// saveConfirm optionally prompts for a new password then validates, encrypts,
// and atomically writes the provided ML-KEM-1024 seed material to the
// configured storage backend.
func (v *Vault) saveConfirm(seed []byte, confirm bool) error {
	if confirm && len(v.token) == 0 {
		pw, err := v.prompt(confirm)
		if err != nil {
			return err
		}
		v.token = pw
	}

	if len(seed) != mlkem.SeedSize {
		return fmt.Errorf("invalid seed length: got %d bytes, want %d", len(seed), mlkem.SeedSize)
	}

	cipherBlob, err := v.encrypt(seed)
	if err != nil {
		return err
	}

	if !v.Retain {
		v.Lock()
	}

	seedPath := v.seedPath()
	if err := v.fs.WriteAtomic(seedPath, cipherBlob, 0o600); err != nil {
		return fmt.Errorf("failed disk write %s: %w", seedPath, err)
	}

	return nil
}

// SetPassword decrypts the existing seed using the current credentials,
// prompts for and confirms a new password, and re-encrypts atomically.
// Existing seed is not changed.
func (v *Vault) SetPassword() error {
	seedPath := v.seedPath()

	cipherBlob, err := v.fs.ReadFile(seedPath)
	if err != nil {
		return fmt.Errorf("failed disk read %s: %w", seedPath, err)
	}

	seed, err := v.decrypt(cipherBlob)
	if err != nil {
		return fmt.Errorf("failed decrypt existing seed: %w", err)
	}
	defer clear(seed)

	newPass, err := v.prompt(true)
	if err != nil {
		return err
	}

	prevRetain := v.Retain
	v.Lock()
	v.token = newPass
	v.Retain = true

	sealed, err := v.encrypt(seed)
	if !prevRetain {
		v.Lock()
		v.Retain = false
	}
	if err != nil {
		return fmt.Errorf("failed encrypt seed with new password: %w", err)
	}

	if err := v.fs.WriteAtomic(seedPath, sealed, 0o600); err != nil {
		return fmt.Errorf("failed disk write %s: %w", seedPath, err)
	}

	return nil
}

// EncryptFile encrypts the file at path using the active ML-KEM-1024 seed and
// atomically writes the sealed envelope back to disk. If the file already has
// a valid hab envelope header, it skips without error.
func (v *Vault) EncryptFile(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("encrypt file requires absolute path, got %q", path)
	}

	raw, err := v.fs.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read file %s: %w", path, err)
	}

	if isEncrypted(raw) {
		if v.logger != nil {
			v.logger.Debug("file already encrypted, skipping", "path", path)
		}
		return nil
	}

	dk, err := v.Load()
	if err != nil {
		return fmt.Errorf("load current seed: %w", err)
	}

	sealed, err := encryptMLKEM1024(raw, dk.EncapsulationKey(), v.rng)
	clear(raw)
	if err != nil {
		return fmt.Errorf("encrypt file %s: %w", path, err)
	}

	if err := v.fs.WriteAtomic(path, sealed, 0o600); err != nil {
		clear(sealed)
		return fmt.Errorf("write encrypted file %s: %w", path, err)
	}
	clear(sealed)

	if v.logger != nil {
		v.logger.Info("encrypted file", "path", path)
	}
	return nil
}

// DecryptFile decrypts the file at path using the active ML-KEM-1024 seed and
// atomically writes the data back to disk. The file is only processed if it
// has a valid hab envelope header.
func (v *Vault) DecryptFile(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("decrypt file requires absolute path, got %q", path)
	}

	raw, err := v.fs.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read file %s: %w", path, err)
	}

	if !isEncrypted(raw) {
		if v.logger != nil {
			v.logger.Debug("file not encrypted, skipping", "path", path)
		}
		return nil
	}

	dk, err := v.Load()
	if err != nil {
		clear(raw)
		return fmt.Errorf("load current seed: %w", err)
	}

	plain, err := decryptMLKEM1024(raw, dk)
	clear(raw)
	if err != nil {
		return fmt.Errorf("decrypt file %s: %w", path, err)
	}

	if err := v.fs.WriteAtomic(path, plain, 0o600); err != nil {
		clear(plain)
		return fmt.Errorf("write decrypted file %s: %w", path, err)
	}
	clear(plain)

	if v.logger != nil {
		v.logger.Info("decrypted file", "path", path)
	}
	return nil
}

// Rotate generates a new seed and re-encrypts vaulted files with an atomic
// transaction. All vaulted files using the current key must be provided or
// they will be unreadable after successful seed rotation.
//
// The current authentication token is used to store the new seed. Vaulted
// files are snapshotted into an in-memory store, re-encrypted, and atomically
// committed to disk. If any write commit fails original snapshot files are
// rolled back and the new seed removed.
func (v *Vault) Rotate(paths []string) error {
	seedPath := v.seedPath()
	tmpSeedPath := seedPath + ".tmp"

	// Always clear sensitive data on function exit.
	var (
		oldDK   *mlkem.DecapsulationKey1024
		newDK   *mlkem.DecapsulationKey1024
		newSeed []byte
	)
	defer func() {
		if oldDK != nil {
			clear(oldDK.Bytes())
			oldDK = nil
		}
		if newDK != nil {
			clear(newDK.Bytes())
			newDK = nil
		}
		if newSeed != nil {
			clear(newSeed)
			newSeed = nil
		}
	}()

	// Read vaulted files to memory.
	origStore := store.NewMemStore()
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("rotate requires absolute path, got %q", p)
		}

		raw, err := v.fs.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read original vault file %s: %w", p, err)
		}

		if err := origStore.WriteAtomic(p, raw, 0o600); err != nil {
			return fmt.Errorf("snapshot original vault file %s: %w", p, err)
		}
	}

	oldDK, err := v.Load()
	if err != nil {
		return fmt.Errorf("load current seed: %w", err)
	}

	// Generate and stage new seed in seed.enc.tmp.
	newSeed, err = generateSeed(v.rng)
	if err != nil {
		return fmt.Errorf("generate rotated seed: %w", err)
	}
	defer func() { clear(newSeed) }()

	newDK, err = mlkem.NewDecapsulationKey1024(newSeed)
	if err != nil {
		return fmt.Errorf("derive new decapsulation key: %w", err)
	}

	newSeedCipher, err := v.encrypt(newSeed)
	if err != nil {
		return fmt.Errorf("encrypt rotated seed: %w", err)
	}

	if err := v.fs.WriteAtomic(tmpSeedPath, newSeedCipher, 0o600); err != nil {
		return fmt.Errorf("write temporary seed %s: %w", tmpSeedPath, err)
	}

	cleanupTmpSeed := func() {
		if rmErr := v.fs.Remove(tmpSeedPath); rmErr != nil && v.logger != nil {
			v.logger.Warn("failed to clean up temporary seed", "path", tmpSeedPath, "err", rmErr)
		}
	}

	committed := false
	defer func() {
		if !committed {
			cleanupTmpSeed()
		}
	}()

	// Re-encrypt files with new key.
	newStore := store.NewMemStore()
	for _, p := range paths {
		encOld, err := origStore.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read snapshot vault file %s: %w", p, err)
		}

		plain, err := decryptMLKEM1024(encOld, oldDK)
		if err != nil {
			return fmt.Errorf("decrypt vault file %s with current seed: %w", p, err)
		}

		encNew, err := encryptMLKEM1024(plain, newDK.EncapsulationKey(), v.rng)
		clear(plain)
		if err != nil {
			return fmt.Errorf("re-encrypt vault file %s with new seed: %w", p, err)
		}

		if err := newStore.WriteAtomic(p, encNew, 0o600); err != nil {
			clear(encNew)
			return fmt.Errorf("stage re-encrypted vault file %s: %w", p, err)
		}
		clear(encNew)
	}

	// 3. Write files from memstore to disk and rollback on failure.
	for i, p := range paths {
		encNew, err := newStore.ReadFile(p)
		if err != nil {
			// Rollback previously changed files.
			rollbackErr := v.rollbackVaultFiles(origStore, paths[:i])
			return fmt.Errorf("read staged vault file %s: %w (rollback: %v)", p, err, rollbackErr)
		}

		if err := v.fs.WriteAtomic(p, encNew, 0o600); err != nil {
			// Rollback current file and previously changed files.
			clear(encNew)
			rollbackErr := v.rollbackVaultFiles(origStore, paths[:i+1])
			if rollbackErr != nil {
				return fmt.Errorf("write vault file %s: %w (rollback failed: %v)", p, err, rollbackErr)
			}
			return fmt.Errorf("write vault file %s: %w (rolled back)", p, err)
		}
		clear(encNew)
	}

	if err := v.fs.Rename(tmpSeedPath, seedPath); err != nil {
		// Rollback all files if new seed cannot be written.
		rollbackErr := v.rollbackVaultFiles(origStore, paths)
		if rollbackErr != nil {
			return fmt.Errorf("promote seed %s to %s: %w (rollback failed: %v)", tmpSeedPath, seedPath, err, rollbackErr)
		}
		return fmt.Errorf("promote seed %s to %s: %w (rolled back)", tmpSeedPath, seedPath, err)
	}

	committed = true
	if v.logger != nil {
		v.logger.Info("rotated vault seed and files", "count", len(paths), "seed_path", seedPath)
	}
	return nil
}

func (v *Vault) rollbackVaultFiles(origStore *store.MemStore, writtenPaths []string) error {
	var firstErr error
	for _, p := range writtenPaths {
		origData, err := origStore.ReadFile(p)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("read original snapshot for %s: %w", p, err)
			}
			continue
		}
		if err := v.fs.WriteAtomic(p, origData, 0o600); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("restore original vault file %s: %w", p, err)
			}
		}
	}
	return firstErr
}
