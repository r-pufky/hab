package internal

import (
	"bytes"
	"errors"
	"testing"
)

// fastTestParams uses minimal Argon2id memory so unit tests complete fast.
func fastTestParams() KDFParams {
	return KDFParams{
		Time:    1,
		Memory:  64, // 64 KB
		Threads: 1,
	}
}

func TestPasswordLengthValidation(t *testing.T) {
	store := NewMemFileStore()
	cm := NewCipherManager(store)
	cm.Params = fastTestParams()

	original := []byte("sensitive content for length validation")

	invalidCases := []struct {
		name     string
		password []byte
	}{
		{name: "nil_password", password: nil},
		{name: "empty_slice", password: []byte{}},
		{name: "single_byte", password: []byte("a")},
		{name: "minimum_boundary", password: bytes.Repeat([]byte("x"), minPassLen-1)},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			path := "/virtual/" + tc.name + ".txt"
			_ = store.WriteAtomic(path, original, 0600)

			if err := cm.EncryptFileInPlace(path, tc.password); !errors.Is(err, ErrPassLen) {
				t.Fatalf("EncryptFileInPlace: expected ErrPassLen, got %v", err)
			}
			if err := cm.DecryptFileInPlace(path, tc.password); !errors.Is(err, ErrPassLen) {
				t.Fatalf("DecryptFileInPlace: expected ErrPassLen, got %v", err)
			}

			got, _ := store.ReadFile(path)
			if !bytes.Equal(got, original) {
				t.Fatalf("expected original file to remain untouched")
			}
		})
	}

	t.Run("exact_sixteen_bytes_succeeds", func(t *testing.T) {
		path := "/virtual/exact_16.txt"
		_ = store.WriteAtomic(path, original, 0600)

		exactPass := bytes.Repeat([]byte("k"), minPassLen)

		if err := cm.EncryptFileInPlace(path, exactPass); err != nil {
			t.Fatalf("expected 16-byte password to encrypt, got %v", err)
		}
		if err := cm.DecryptFileInPlace(path, exactPass); err != nil {
			t.Fatalf("expected 16-byte password to decrypt, got %v", err)
		}

		got, _ := store.ReadFile(path)
		if !bytes.Equal(got, original) {
			t.Fatalf("mismatch after boundary round-trip: got %q, want %q", got, original)
		}
	})
}

func TestV1LifecycleAndTamperDetection(t *testing.T) {
	store := NewMemFileStore()
	cm := NewCipherManager(store)
	cm.Params = fastTestParams()

	path := "/virtual/secret.txt"
	original := []byte("top secret post-quantum payload")
	password := []byte("correct-horse-battery-staple")

	if err := store.WriteAtomic(path, original, 0640); err != nil {
		t.Fatalf("seed write failed: %v", err)
	}

	// Verify initial unencrypted state.
	enc, err := cm.IsEncrypted(path)
	if err != nil || enc {
		t.Fatalf("expected unencrypted, got enc=%v, err=%v", enc, err)
	}

	// Encrypt in-place.
	if err := cm.EncryptFileInPlace(path, password); err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if enc, _ := cm.IsEncrypted(path); !enc {
		t.Fatalf("expected file to be detected as encrypted")
	}

	// Double-encryption must be rejected.
	if err := cm.EncryptFileInPlace(path, password); err == nil {
		t.Fatalf("expected error when encrypting an already-encrypted file")
	}

	cipherData, err := store.ReadFile(path)
	if err != nil {
		t.Fatalf("read ciphertext failed: %v", err)
	}
	if cipherData[len(magicHeader)] != version {
		t.Fatalf("expected version %d, got %d", version, cipherData[len(magicHeader)])
	}

	// Wrong password must fail and leave ciphertext intact.
	wrongPassword := []byte("wrong-password")

	if err := cm.DecryptFileInPlace(path, wrongPassword); err == nil {
		t.Fatalf("expected error on wrong password")
	}
	afterWrongPass, _ := store.ReadFile(path)
	if !bytes.Equal(afterWrongPass, cipherData) {
		t.Fatalf("ciphertext was modified after failed decryption")
	}

	// Out-of-bounds KDF Time parameter must fail immediately without hanging.
	tamperedDoS := append([]byte(nil), cipherData...)
	tamperedDoS[prefixSize+1] ^= 0xFF // Corrupts Time uint32 to > 16,000,000.
	_ = store.WriteAtomic(path, tamperedDoS, 0640)

	if err := cm.DecryptFileInPlace(path, password); err == nil {
		t.Fatalf("expected error on out-of-bounds KDF parameter")
	}

	// In-bounds AAD tampering (flipping a bit in the salt) must fail GCM authentication.
	tamperedSalt := append([]byte(nil), cipherData...)
	saltOffset := prefixSize + kdfTimeSize + kdfMemorySize + kdfThreadsSize
	tamperedSalt[saltOffset] ^= 0xFF
	_ = store.WriteAtomic(path, tamperedSalt, 0640)

	if err := cm.DecryptFileInPlace(path, password); err == nil {
		t.Fatalf("expected AAD authentication failure on tampered salt")
	}

	// estore valid ciphertext and decrypt properly.
	if err := store.WriteAtomic(path, cipherData, 0640); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if err := cm.DecryptFileInPlace(path, password); err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	// Verify decrypted plaintext, unencrypted status, and preserved file permissions.
	if enc, _ := cm.IsEncrypted(path); enc {
		t.Fatalf("expected file to be unencrypted after decryption")
	}
	decrypted, _ := store.ReadFile(path)
	if !bytes.Equal(decrypted, original) {
		t.Fatalf("mismatch: got %q, want %q", decrypted, original)
	}
	_, perm, _ := store.Stat(path)
	if perm != 0640 {
		t.Fatalf("expected perm 0640, got %v", perm)
	}
}

func TestUnsupportedVersionRejected(t *testing.T) {
	store := NewMemFileStore()
	cm := NewCipherManager(store)

	path := "/virtual/unsupported_v2.txt"
	fakeData := make([]byte, 128)
	copy(fakeData, magicHeader)
	fakeData[len(magicHeader)] = byte(2)

	_ = store.WriteAtomic(path, fakeData, 0600)

	if enc, _ := cm.IsEncrypted(path); enc {
		t.Fatalf("expected unsupported version 2 to return IsEncrypted=false")
	}
	if err := cm.DecryptFileInPlace(path, []byte("any-password")); err == nil {
		t.Fatalf("expected error decrypting unsupported version")
	}
}
