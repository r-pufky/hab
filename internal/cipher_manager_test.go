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
		Memory:  64,
		Threads: 1,
	}
}

// loosePasswordPolicy uses minimal password policy for testing other components.
func loosePasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLen:     12,
		MinNumbers: 0,
		MinSpecial: 0,
		MinNormal:  0,
	}
}

func TestValidatePassword(t *testing.T) {
	defaultPolicy := DefaultPasswordPolicy()

	tests := []struct {
		name     string
		password []byte
		policy   PasswordPolicy
		wantErr  error
	}{
		{
			name:     "valid default policy",
			password: []byte("correct-horse-battery-staple1"),
			policy:   defaultPolicy,
			wantErr:  nil,
		},
		{
			name:     "valid exact minimum length and counts",
			password: []byte("Abcdefghijk1"),
			policy: PasswordPolicy{
				MinLen:     12,
				MinNumbers: 1,
				MinSpecial: 0,
				MinNormal:  11,
			},
			wantErr: nil,
		},
		{
			name:     "valid multi-byte utf8 characters",
			password: []byte("Pässwörd12345!"),
			policy:   defaultPolicy,
			wantErr:  nil,
		},
		{
			name:     "valid all policy minimums set to zero with empty password",
			password: []byte(""),
			policy:   PasswordPolicy{},
			wantErr:  nil,
		},
		{
			name:     "valid nil password slice with zero policy",
			password: nil,
			policy:   PasswordPolicy{},
			wantErr:  nil,
		},
		{
			name:     "empty password fails length check under default policy",
			password: []byte(""),
			policy:   defaultPolicy,
			wantErr:  ErrPassLength,
		},
		{
			name:     "one byte shorter than min length",
			password: []byte("Password123456!"),
			policy:   defaultPolicy,
			wantErr:  ErrPassLength,
		},
		{
			name:     "missing required number",
			password: []byte("correct-horse-battery-staple"),
			policy:   defaultPolicy,
			wantErr:  ErrPassNumbers,
		},
		{
			name:     "fewer numbers than min numbers",
			password: []byte("correct-horse-battery-staple1"),
			policy: PasswordPolicy{
				MinLen:     12,
				MinNumbers: 2,
				MinSpecial: 1,
				MinNormal:  1,
			},
			wantErr: ErrPassNumbers,
		},
		{
			name:     "missing required special character",
			password: []byte("correcthorsebatterystaple1"),
			policy:   defaultPolicy,
			wantErr:  ErrPassSpecial,
		},
		{
			name:     "fewer special characters than min special",
			password: []byte("correcthorsebatterystaple1!"),
			policy: PasswordPolicy{
				MinLen:     12,
				MinNumbers: 1,
				MinSpecial: 2,
				MinNormal:  1,
			},
			wantErr: ErrPassSpecial,
		},
		{
			name: "invalid utf8 byte falls into default special branch",
			password: []byte{
				'A', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', '1', '2', '3', '4',
				'5', 0xff, // invalid UTF-8 ➔ RuneError ➔ default branch (special).
			},
			policy:  defaultPolicy,
			wantErr: nil,
		},
		{
			name:     "missing required normal letter character",
			password: []byte("1234567890!@#$%^"),
			policy:   defaultPolicy,
			wantErr:  ErrPassNormal,
		},
		{
			name:     "fewer normal characters than min normal",
			password: []byte("A1!456789012"),
			policy: PasswordPolicy{
				MinLen:     12,
				MinNumbers: 1,
				MinSpecial: 1,
				MinNormal:  2,
			},
			wantErr: ErrPassNormal,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePassword(tc.password, tc.policy)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("ValidatePassword() unexpected error: %v", err)
				}
				return
			}

			if err == nil {
				t.Fatalf("ValidatePassword() expected error %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidatePassword() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestV1LifecycleAndTamperDetection(t *testing.T) {
	store := NewMemFileStore()
	cm := NewCipherManager(store)
	cm.Params = fastTestParams()
	cm.Policy = loosePasswordPolicy()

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

	// Restore valid ciphertext and decrypt properly.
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
