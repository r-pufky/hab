// Handle password auth.
//
// Wrap and unwrap seed material with a passphrase and prompt.

package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	passwordSaltLen = 16 // Argon2id salt length.

	argon2Time    uint32 = 3         // Argon2id iterations.
	argon2Memory  uint32 = 64 * 1024 // Argon2id memory cost in KiB.
	argon2Threads uint8  = 4         // Argon2id parallel threads.
)

var (
	errEmptyPassword          = errors.New("password must not be empty")
	errPasswordMismatch       = errors.New("passwords do not match")
	errInvalidPasswordBlobLen = errors.New("invalid password-wrapped seed length")
)

// derivePasswordKey derives a fixed-length encryption key from password and
// salt using Argon2id.
func derivePasswordKey(password, salt []byte) []byte {
	return argon2.IDKey(
		password,
		salt,
		argon2Time,
		argon2Memory,
		argon2Threads,
		envelopeKeyLen,
	)
}

// encryptPassword encrypts seed using a key derived from password via
// Argon2id and AES-256-GCM with fresh salt and nonce bytes read from rng.
func encryptPassword(seed, password []byte, rng io.Reader) ([]byte, error) {
	if len(password) == 0 {
		return nil, errEmptyPassword
	}

	salt := make([]byte, passwordSaltLen)
	if _, err := io.ReadFull(rng, salt); err != nil {
		return nil, fmt.Errorf("generate password salt: %w", err)
	}

	nonce := make([]byte, envelopeNonceLen)
	if _, err := io.ReadFull(rng, nonce); err != nil {
		return nil, fmt.Errorf("generate password nonce: %w", err)
	}

	key := derivePasswordKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher for password seed: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM for password seed: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, seed, nil)

	out := make([]byte, 0, len(salt)+len(nonce)+len(ciphertext))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// decryptPassword authenticates and decrypts a salt-prefixed AES-256-GCM seed
// blob using a key derived from password via Argon2id.
func decryptPassword(blob, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errEmptyPassword
	}

	minLen := passwordSaltLen + envelopeNonceLen + aes.BlockSize
	if len(blob) < minLen {
		return nil, errInvalidPasswordBlobLen
	}

	salt := blob[:passwordSaltLen]
	nonce := blob[passwordSaltLen : passwordSaltLen+envelopeNonceLen]
	ciphertext := blob[passwordSaltLen+envelopeNonceLen:]

	key := derivePasswordKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher for password seed: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM for password seed: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt password-wrapped seed: %w", err)
	}
	return plaintext, nil
}
