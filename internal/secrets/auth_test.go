package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"
)

type errReader struct {
	failAfter int
	readCount int
	err       error
}

func (r *errReader) Read(p []byte) (int, error) {
	r.readCount++
	if r.readCount > r.failAfter {
		return 0, r.err
	}
	for i := range p {
		p[i] = byte(r.readCount*31 + i)
	}
	return len(p), nil
}

func TestDerivePassKey(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key1 := derivePassKey([]byte("passphrase-a"), salt)
	key2 := derivePassKey([]byte("passphrase-a"), salt)
	keyDiffPW := derivePassKey([]byte("passphrase-b"), salt)
	keyDiffSalt := derivePassKey([]byte("passphrase-a"), []byte("fedcba9876543210"))

	if len(key1) != envelopeKeyLen {
		t.Fatalf("derivePassKey=%d, want %d", len(key1), envelopeKeyLen)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatal("derivePassKey is not deterministic for identical password and salt")
	}
	if bytes.Equal(key1, keyDiffPW) {
		t.Fatal("derivePassKey produced identical keys for different passwords")
	}
	if bytes.Equal(key1, keyDiffSalt) {
		t.Fatal("derivePassKey produced identical keys for different salts")
	}
}

func TestEncryptPass(t *testing.T) {
	plain := []byte("ml-kem-1024-seed-material-32-bytes!!")
	pass := []byte("correct-horse-battery-staple")
	wantErr := errors.New("rng failure")

	t.Run("empty password", func(t *testing.T) {
		_, err := encryptPass(plain, nil, rand.Reader)
		if !errors.Is(err, errPassEmpty) {
			t.Fatalf("encryptPass(nil) error=%v, want %v", err, errPassEmpty)
		}

		_, err = encryptPass(plain, []byte{}, rand.Reader)
		if !errors.Is(err, errPassEmpty) {
			t.Fatalf("encryptPass('') error=%v, want %v", err, errPassEmpty)
		}
	})

	t.Run("salt rng error", func(t *testing.T) {
		rng := &errReader{failAfter: 0, err: wantErr}
		_, err := encryptPass(plain, pass, rng)
		if !errors.Is(err, wantErr) {
			t.Fatalf("encryptPass(salt rng fail) error=%v, want %v", err, wantErr)
		}
	})

	t.Run("nonce rng error", func(t *testing.T) {
		rng := &errReader{failAfter: 1, err: wantErr}
		_, err := encryptPass(plain, pass, rng)
		if !errors.Is(err, wantErr) {
			t.Fatalf("encryptPass(nonce rng fail) error=%v, want %v", err, wantErr)
		}
	})

	t.Run("short rng read", func(t *testing.T) {
		short := strings.NewReader("ab")
		_, err := encryptPass(plain, pass, short)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("encryptPass(short rng) error=%v, want %v", err, io.ErrUnexpectedEOF)
		}
	})

	t.Run("round trip and AAD integrity", func(t *testing.T) {
		enc1, err := encryptPass(plain, pass, rand.Reader)
		if err != nil {
			t.Fatalf("encryptPass #1 unexpected error: %v", err)
		}

		enc2, err := encryptPass(plain, pass, rand.Reader)
		if err != nil {
			t.Fatalf("encryptPass #2 unexpected error: %v", err)
		}

		if bytes.Equal(enc1, enc2) {
			t.Fatal("encryptPass produced identical output for two calls with random salt/nonce")
		}

		gotPlain, err := decryptPass(enc1, pass)
		if err != nil {
			t.Fatalf("decryptPass unexpected error: %v", err)
		}
		if !bytes.Equal(gotPlain, plain) {
			t.Fatalf("decrypted plain=%x, want %x", gotPlain, plain)
		}

		// Tampering with salt must fail authentication.
		tamperedSalt := bytes.Clone(enc1)
		tamperedSalt[0] ^= 0xff
		if _, err := decryptPass(tamperedSalt, pass); err == nil {
			t.Fatal("decryptPass succeeded with tampered salt, want error")
		}

		// Tampering with nonce must fail authentication.
		tamperedNonce := bytes.Clone(enc1)
		tamperedNonce[argon2SaltLen] ^= 0xff
		if _, err := decryptPass(tamperedNonce, pass); err == nil {
			t.Fatal("decryptPass succeeded with tampered nonce, want error")
		}
	})
}

func TestDecryptPass(t *testing.T) {
	plain := []byte("ml-kem-1024-seed-material-32-bytes!!")
	pass := []byte("correct-horse-battery-staple")
	wrongPass := []byte("wrong-password-attempt")

	sealed, err := encryptPass(plain, pass, rand.Reader)
	if err != nil {
		t.Fatalf("TestDecryptPass(encryptPass) setup failed: %v", err)
	}

	gcmOverhead := 16
	if block, err := aes.NewCipher(make([]byte, 32)); err == nil {
		if gcm, err := cipher.NewGCM(block); err == nil {
			gcmOverhead = gcm.Overhead()
		}
	}
	minValidLen := argon2SaltLen + envelopeNonceLen + gcmOverhead

	t.Run("empty password", func(t *testing.T) {
		for _, badPass := range [][]byte{nil, {}} {
			if _, err := decryptPass(sealed, badPass); !errors.Is(err, errPassEmpty) {
				t.Fatalf("decryptPass(pass=%q) error=%v, want %v", badPass, err, errPassEmpty)
			}
		}
	})

	t.Run("truncated payloads", func(t *testing.T) {
		shortInputs := map[string][]byte{
			"nil":               nil,
			"empty":             {},
			"shorter than salt": sealed[:max(0, argon2SaltLen-1)],
			"header only":       sealed[:argon2SaltLen+envelopeNonceLen],
			"below gcm tag min": sealed[:minValidLen-1],
		}

		for name, in := range shortInputs {
			t.Run(name, func(t *testing.T) {
				if _, err := decryptPass(in, pass); err == nil {
					t.Fatalf("decryptPass(%s) succeeded, want error", name)
				}
			})
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		if _, err := decryptPass(sealed, wrongPass); err == nil {
			t.Fatal("decryptPass with wrong password succeeded, want error")
		}
	})

	t.Run("tampered bytes across frame", func(t *testing.T) {
		tamperCases := map[string]int{
			"salt first byte":    0,
			"salt last byte":     argon2SaltLen - 1,
			"nonce first byte":   argon2SaltLen,
			"nonce last byte":    argon2SaltLen + envelopeNonceLen - 1,
			"ciphertext body":    argon2SaltLen + envelopeNonceLen,
			"gcm auth tag bytes": len(sealed) - 1,
		}

		for name, idx := range tamperCases {
			t.Run(name, func(t *testing.T) {
				corrupted := bytes.Clone(sealed)
				corrupted[idx] ^= 0x01
				if _, err := decryptPass(corrupted, pass); err == nil {
					t.Fatalf("decryptPass with %s bit flip succeeded, want error", name)
				}
			})
		}
	})

	t.Run("valid round trip", func(t *testing.T) {
		got, err := decryptPass(sealed, pass)
		if err != nil {
			t.Fatalf("decryptPass unexpected error: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("decrypted bytes=%x, want %x", got, plain)
		}
	})
}
