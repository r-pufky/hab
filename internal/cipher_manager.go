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
	minPassLen          = 16         // Minimum acceptable password length.
)

var ErrPassLen = errors.New("password too short")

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
}

// NewCipherManager creates a CipherManager using OSFileStore and
// DefaultKDFParams if unspecified.
func NewCipherManager(store FileStore) *CipherManager {
	if store == nil {
		store = OSFileStore{}
	}
	return &CipherManager{
		Store:  store,
		Params: DefaultKDFParams(),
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

// EncryptFileInPlace encrypts filePath using Argon2id + AES-256-GCM (with AAD)
// and replaces it atomically. The caller retains ownership of password and
// should clear(password) when finished.
func (cm *CipherManager) EncryptFileInPlace(filePath string, password []byte) error {
	if len(password) < minPassLen {
		return fmt.Errorf("%w: required %d, got: %d", ErrPassLen, minPassLen, len(password))
	}

	if encrypted, err := cm.IsEncrypted(filePath); err == nil && encrypted {
		return fmt.Errorf("file is already encrypted")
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

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	aad := buildAAD(cm.Params, salt, nonce)

	key := argon2.IDKey(password, salt, cm.Params.Time, cm.Params.Memory, cm.Params.Threads, keySize)
	defer clear(key) // Clear derived 256-bit key after encryption.

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	output := make([]byte, len(aad), len(aad)+len(plaintext)+gcm.Overhead())
	copy(output, aad)
	output = gcm.Seal(output, nonce, plaintext, aad)

	return cm.Store.WriteAtomic(filePath, output, perm)
}

// DecryptFileInPlace verifies AAD integrity, decrypts filePath, and replaces
// it atomically. The caller retains ownership of password and should
// clear(password) when finished.
func (cm *CipherManager) DecryptFileInPlace(filePath string, password []byte) error {
	if len(password) < minPassLen {
		return fmt.Errorf("%w: required %d, got: %d", ErrPassLen, minPassLen, len(password))
	}

	encrypted, err := cm.IsEncrypted(filePath)
	if err != nil {
		return err
	}
	if !encrypted {
		return fmt.Errorf("file is not in PQENC v1 format")
	}

	_, perm, err := cm.Store.Stat(filePath)
	if err != nil {
		return err
	}

	data, err := cm.Store.ReadFile(filePath)
	if err != nil {
		return err
	}

	aad := data[:headerSize]
	ciphertext := data[headerSize:]

	params, salt, nonce, err := parseHeader(aad)
	if err != nil {
		return err
	}

	key := argon2.IDKey(password, salt, params.Time, params.Memory, params.Threads, keySize)
	defer clear(key) // Clear derived 256-bit key after encryption.

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return fmt.Errorf("decryption or header authentication failed: %w", err)
	}
	defer clear(plaintext) // Clear plaintext buffer after writing to store.

	return cm.Store.WriteAtomic(filePath, plaintext, perm)
}
