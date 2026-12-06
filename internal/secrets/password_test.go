package secrets

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

type failingReader struct {
	err error
}

func (r failingReader) Read([]byte) (int, error) {
	return 0, r.err
}

type shortThenFailReader struct {
	remaining int
	err       error
}

func (r *shortThenFailReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, r.err
	}
	n := min(len(p), r.remaining)
	for i := range n {
		p[i] = byte(i + 1)
	}
	r.remaining -= n
	if r.remaining == 0 {
		return n, r.err
	}
	return n, nil
}

func TestDerivePasswordKey(t *testing.T) {
	salt := []byte("0123456789abcdef")
	k1 := derivePasswordKey([]byte("passphrase-a"), salt)
	k2 := derivePasswordKey([]byte("passphrase-a"), salt)
	kDifferentPW := derivePasswordKey([]byte("passphrase-b"), salt)
	kDifferentSalt := derivePasswordKey([]byte("passphrase-a"), []byte("fedcba9876543210"))

	if len(k1) != envelopeKeyLen {
		t.Fatalf("\nderivePasswordKey Got: %d, Want: %d", len(k1), envelopeKeyLen)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("derivePasswordKey is not deterministic for identical password and salt")
	}
	if bytes.Equal(k1, kDifferentPW) {
		t.Fatal("derivePasswordKey produced identical keys for different passwords")
	}
	if bytes.Equal(k1, kDifferentSalt) {
		t.Fatal("derivePasswordKey produced identical keys for different salts")
	}
}

func TestEncryptAndDecrypt(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	password := []byte("correct-horse-battery-staple")
	wantPasswordLen := passwordSaltLen + envelopeNonceLen

	blob, err := encryptPassword(seed, password, rand.Reader)
	if err != nil {
		t.Fatalf("\nEncrypt: %v\n", err)
	}
	if len(blob) <= wantPasswordLen {
		t.Fatalf("\nencrypted blob too short Got: %d bytes, Want: %d bytes", len(blob), wantPasswordLen)
	}
	if bytes.Contains(blob, seed) {
		t.Fatal("encrypted blob leaked plaintext seed bytes")
	}

	gotSeed, err := decryptPassword(blob, password)
	if err != nil {
		t.Fatalf("\ndecryptPassword: %v\n", err)
	}
	if !bytes.Equal(gotSeed, seed) {
		t.Fatalf("\ndecrypted seed Got: %q, Want: %q", gotSeed, seed)
	}
}

func TestEncryptErrors(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	pw := []byte("valid-passphrase")

	t.Run("empty password", func(t *testing.T) {
		_, err := encryptPassword(seed, nil, rand.Reader)
		if !errors.Is(err, errEmptyPassword) {
			t.Fatalf("\berr Got: %v, Want: %v\n", err, errEmptyPassword)
		}
	})

	t.Run("salt entropy failure", func(t *testing.T) {
		wantErr := errors.New("salt rng down")
		_, err := encryptPassword(seed, pw, failingReader{err: wantErr})
		if !errors.Is(err, wantErr) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, wantErr)
		}
	})

	t.Run("nonce entropy failure after salt", func(t *testing.T) {
		wantErr := errors.New("nonce rng down")
		rng := &shortThenFailReader{remaining: passwordSaltLen, err: wantErr}
		_, err := encryptPassword(seed, pw, rng)
		if !errors.Is(err, wantErr) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, wantErr)
		}
	})
}

func TestDecryptPasswordErrors(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	pw := []byte("valid-passphrase")

	blob, err := encryptPassword(seed, pw, rand.Reader)
	if err != nil {
		t.Fatalf("\nsetup failed: %v\n", err)
	}

	t.Run("empty password", func(t *testing.T) {
		_, err := decryptPassword(blob, []byte{})
		if !errors.Is(err, errEmptyPassword) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, errEmptyPassword)
		}
	})

	t.Run("truncated blob", func(t *testing.T) {
		_, err := decryptPassword(blob[:10], pw)
		if !errors.Is(err, errInvalidPasswordBlobLen) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, errInvalidPasswordBlobLen)
		}
	})

	t.Run("wrong password fails authentication", func(t *testing.T) {
		_, err := decryptPassword(blob, []byte("wrong-passphrase"))
		if err == nil {
			t.Fatal("expected error for wrong password, got nil")
		}
		if !strings.Contains(err.Error(), "decrypt password-wrapped seed:") {
			t.Fatalf("\nerr Got: %q, Want: decrypt password-wrapped seed:", err.Error())
		}
	})

	t.Run("tampered ciphertext fails authentication", func(t *testing.T) {
		tampered := append([]byte(nil), blob...)
		tampered[len(tampered)-1] ^= 0xff

		if _, err := decryptPassword(tampered, pw); err == nil {
			t.Fatal("expected error for tampered ciphertext, got nil")
		}
	})
}
