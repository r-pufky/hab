package internal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	magicHeader    = "PQENC"                        // Header custom identifier.
	version        = byte(1)                        // Header version.
	versionSize    = 1                              // Header version size (1 byte).
	prefixSize     = len(magicHeader) + versionSize // Header prefix size (6 bytes).
	kdfTimeSize    = 4                              // KDF time cost size (4 bytes).
	kdfMemorySize  = 4                              // KDF memory cost size (4 bytes).
	kdfThreadsSize = 1                              // KDF thread cost size (1 byte)
	saltSize       = 16                             // Salt 128bit size (16 bytes).
	nonceSize      = 12                             // Number used once 96bits AES-256-GCM size (12 bytes).
	keySize        = 32                             // Derived AES-256-bit key for post-quantum safety (32 bytes).
	gcmTagSize     = 16                             // AES-GCM authentication tag 128bit (16 bytes).

	headerSize = prefixSize + kdfTimeSize + kdfMemorySize + kdfThreadsSize + saltSize + nonceSize

	maxKDFTime   uint32 = 10         // DoS prevention: max KDF time passes during decryption.
	maxKDFMemory uint32 = 512 * 1024 // DoS prevention: max 512MiB memory during decryption.
)

var (
	ErrDoubleEncryption = errors.New("file already encrypted")
	ErrNotEncrypted     = errors.New("file not encrypted")
	ErrPassLength       = errors.New("password too short")
	ErrPassNumbers      = errors.New("not enough numbers in password")
	ErrPassSpecial      = errors.New("not enough special characters in password")
	ErrPassNormal       = errors.New("not enough normal characters in password")
)

// PasswordPolicy defines the password policy to use for Argon2id.
type PasswordPolicy struct {
	MinLen     int // Minimum password length.
	MinNumbers int // Minimum number characters.
	MinSpecial int // Minimum special characters.
	MinNormal  int // Minimum normal characters.
}

// DefaultPasswordPolicy returns minimum constraints for password.
// https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLen:     16,
		MinNumbers: 1,
		MinSpecial: 1,
		MinNormal:  1,
	}
}

// ValidatePassword raises error if password does not meet PasswordPolicy.
func ValidatePassword(password []byte, policy PasswordPolicy) error {
	if len(password) < policy.MinLen {
		return fmt.Errorf("%w: required %d, got: %d", ErrPassLength, policy.MinLen, len(password))
	}

	var numbers, special, normal int
	for len(password) > 0 {
		r, size := utf8.DecodeRune(password)
		switch {
		case unicode.IsNumber(r):
			numbers++
		case unicode.IsLetter(r):
			normal++
		default:
			special++
		}
		password = password[size:]
	}

	if numbers < policy.MinNumbers {
		return fmt.Errorf("%w: required %d, got: %d", ErrPassNumbers, policy.MinNumbers, numbers)
	}
	if special < policy.MinSpecial {
		return fmt.Errorf("%w: required %d, got: %d", ErrPassSpecial, policy.MinSpecial, special)
	}
	if normal < policy.MinNormal {
		return fmt.Errorf("%w: required %d, got: %d", ErrPassNormal, policy.MinNormal, normal)
	}

	return nil
}

// KDFParams defines Argon2id cost settings.
type KDFParams struct {
	Time    uint32
	Memory  uint32
	Threads uint8
}

// DefaultKDFParams returns OWASP-recommended production settings (64 MB RAM).
// https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    1,
		Memory:  64 * 1024,
		Threads: 4,
	}
}

// CipherManager performs post-quantum safe password encryption against any
// FileStore.
type CipherManager struct {
	Store  FileStore
	Params KDFParams
	Policy PasswordPolicy
}

// NewCipherManager creates a CipherManager using provided FileStore with
// DefaultKDFParams, and DefaultPasswordPolicy if unspecified.
func NewCipherManager(store FileStore) *CipherManager {
	if store == nil {
		store = OSFileStore{}
	}
	return &CipherManager{
		Store:  store,
		Params: DefaultKDFParams(),
		Policy: DefaultPasswordPolicy(),
	}
}

// buildAAD packs all header metadata into a slice so it can be prepended to
// the output file and cryptographically bound to the ciphertext as Additional
// Authenticated Data (AAD) to prevent tampering.
func buildAAD(params KDFParams, salt, nonce []byte) []byte {
	buf := new(bytes.Buffer)
	buf.WriteString(magicHeader)
	buf.WriteByte(version)
	binary.Write(buf, binary.BigEndian, params.Time)
	binary.Write(buf, binary.BigEndian, params.Memory)
	buf.WriteByte(params.Threads)
	buf.Write(salt)
	buf.Write(nonce)
	return buf.Bytes()
}

// parseHeader decodes the AAD header (skipping the 6-byte magic and version
// prefix) into KDF, salt, nonce values. It enforces non-zero values and upper
// bounds (maxKDFTime, maxKDFMemory) on KDF settings before key derivation to
// prevent CPU or memory denial-of-service attacks from tampered headers.
func parseHeader(aad []byte) (KDFParams, []byte, []byte, error) {
	r := bytes.NewReader(aad[prefixSize:])

	var params KDFParams
	if err := binary.Read(r, binary.BigEndian, &params.Time); err != nil {
		return params, nil, nil, err
	}
	if err := binary.Read(r, binary.BigEndian, &params.Memory); err != nil {
		return params, nil, nil, err
	}
	threads, err := r.ReadByte()
	if err != nil {
		return params, nil, nil, err
	}
	params.Threads = threads

	if params.Time == 0 || params.Time > maxKDFTime {
		return params, nil, nil, fmt.Errorf("invalid KDF time parameter: %d", params.Time)
	}
	if params.Memory == 0 || params.Memory > maxKDFMemory {
		return params, nil, nil, fmt.Errorf("invalid KDF memory parameter: %d", params.Memory)
	}
	if params.Threads == 0 {
		return params, nil, nil, fmt.Errorf("invalid KDF threads parameter: %d", params.Threads)
	}

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(r, salt); err != nil {
		return params, nil, nil, err
	}

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return params, nil, nil, err
	}

	return params, salt, nonce, nil
}

// IsEncrypted checks magic header, confirms supported version, and verifies
// minimum byte length to determine if the file is encrypted.
func (cm *CipherManager) IsEncrypted(filePath string) (bool, error) {
	size, _, err := cm.Store.Stat(filePath)
	if err != nil {
		return false, err
	}
	if size < int64(headerSize+gcmTagSize) {
		return false, nil
	}

	prefix, err := cm.Store.ReadPrefix(filePath, prefixSize)
	if err != nil {
		return false, err
	}

	return bytes.Equal(prefix[:len(magicHeader)], []byte(magicHeader)) &&
		prefix[len(magicHeader)] == version, nil
}

// EncryptBytes validates password against PasswordPolicy, derives an
// encryption key with Argon2id + AES-256-GCM (with AAD). The caller retains
// ownership of password and plaintext and should clear() them when finished.
func (cm *CipherManager) EncryptBytes(plaintext, password []byte) ([]byte, error) {
	if err := ValidatePassword(password, cm.Policy); err != nil {
		return nil, err
	}

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	aad := buildAAD(cm.Params, salt, nonce)

	key := argon2.IDKey(password, salt, cm.Params.Time, cm.Params.Memory, cm.Params.Threads, keySize)
	defer clear(key) // Clear derived 256-bit key after encryption.

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	output := make([]byte, len(aad), len(aad)+len(plaintext)+gcm.Overhead())
	copy(output, aad)
	return gcm.Seal(output, nonce, plaintext, aad), nil
}

// EncryptFileInPlace encrypts filePath using Argon2id + AES-256-GCM (with AAD)
// and replaces it atomically. The caller retains ownership of password and
// should clear(password) when finished.
func (cm *CipherManager) EncryptFileInPlace(filePath string, password []byte) error {
	encrypted, err := cm.IsEncrypted(filePath)
	if err != nil {
		return err
	}
	if encrypted {
		return ErrDoubleEncryption
	}

	_, perm, err := cm.Store.Stat(filePath)
	if err != nil {
		return err
	}

	plaintext, err := cm.Store.ReadFile(filePath)
	if err != nil {
		return err
	}
	defer clear(plaintext) // Clear plaintext buffer after encryption.

	output, err := cm.EncryptBytes(plaintext, password)
	if err != nil {
		return err
	}

	return cm.Store.WriteAtomic(filePath, output, perm)
}

// DecryptFile verifies AAD integrity, decrypts and returns contents from
// filePath. The caller retains ownership of password/returned plaintext and
// should clear() when finished.
func (cm *CipherManager) DecryptFile(filePath string, password []byte) ([]byte, error) {
	encrypted, err := cm.IsEncrypted(filePath)
	if err != nil {
		return nil, err
	}
	if !encrypted {
		// Update to check multiple versions when more are added.
		return nil, fmt.Errorf("%w: not in PQENC v1 format", ErrNotEncrypted)
	}

	if err := ValidatePassword(password, cm.Policy); err != nil {
		return nil, err
	}

	data, err := cm.Store.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	aad := data[:headerSize]
	ciphertext := data[headerSize:]

	params, salt, nonce, err := parseHeader(aad)
	if err != nil {
		return nil, err
	}

	key := argon2.IDKey(password, salt, params.Time, params.Memory, params.Threads, keySize)
	defer clear(key) // Clear derived 256-bit key after decryption.

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decryption or header authentication failed: %w", err)
	}

	return plaintext, nil
}

// DecryptFileInPlace verifies AAD integrity, decrypts filePath, and replaces
// it atomically. The caller retains ownership of password and should
// clear(password) when finished.
func (cm *CipherManager) DecryptFileInPlace(filePath string, password []byte) error {
	_, perm, err := cm.Store.Stat(filePath)
	if err != nil {
		return err
	}

	plaintext, err := cm.DecryptFile(filePath, password)
	if err != nil {
		return err
	}
	defer clear(plaintext) // Clear plaintext buffer after writing to store.

	return cm.Store.WriteAtomic(filePath, plaintext, perm)
}
