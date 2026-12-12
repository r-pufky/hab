package internal

import (
	"errors"
	"testing"
)

func TestDefaultPrompt(t *testing.T) {
	// No test - wrapped builtins.
}

func TestPassword_ReadPasswordWithLabel(t *testing.T) {
	t.Run("nil promptFn returns ErrInvalidPrompt", func(t *testing.T) {
		p := &PromptProvider{promptFn: nil}

		got, err := p.readPasswordWithLabel("Enter password: ")
		if !errors.Is(err, ErrInvalidPrompt) {
			t.Fatalf("expected ErrInvalidPrompt, got %v", err)
		}
		if got != nil {
			t.Fatalf("expected nil slice, got %x", got)
		}
	})

	t.Run("promptFn error wraps error and zeroes returned slice", func(t *testing.T) {
		promptErr := errors.New("tty read interrupted")
		raw := []byte("partial-secret")

		p := &PromptProvider{
			promptFn: func(label string) ([]byte, error) {
				if label != "Custom prompt: " {
					t.Errorf("got label = %q, want %q", label, "Custom prompt: ")
				}
				return raw, promptErr
			},
		}

		got, err := p.readPasswordWithLabel("Custom prompt: ")
		if !errors.Is(err, promptErr) {
			t.Fatalf("expected wrapped %v, got %v", promptErr, err)
		}
		if got != nil {
			t.Fatalf("expected nil slice on error, got %x", got)
		}
		for i, b := range raw {
			if b != 0 {
				t.Fatalf("raw buffer not zeroed at index %d: got %d", i, b)
			}
		}
	})

	t.Run("returned pw slice is isolated from func", func(t *testing.T) {
		raw := []byte("  correct-horse-battery-staple  ")
		p := &PromptProvider{
			promptFn: func(string) ([]byte, error) {
				return raw, nil
			},
		}

		got, err := p.readPasswordWithLabel("Enter password: ")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) == 0 {
			t.Fatal("expected non-empty returned password slice")
		}
		// raw should be zeroed; mutating must not affect raw.
		got[0] ^= 0xff
		if raw[0] != 0 {
			t.Fatalf("expected raw[0] to remain zeroed, got %d", raw[0])
		}
	})

	t.Run("trims pw whitespace, clones output, and zeroes raw buffer", func(t *testing.T) {
		raw := []byte("  \tcorrect-horse-battery-staple\n ")
		p := &PromptProvider{
			promptFn: func(string) ([]byte, error) {
				return raw, nil
			},
		}

		got, err := p.readPasswordWithLabel("Enter password: ")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != "correct-horse-battery-staple" {
			t.Fatalf("got %q, want %q", string(got), "correct-horse-battery-staple")
		}

		for i, b := range raw {
			if b != 0 {
				t.Fatalf("raw buffer not zeroed at index %d: got %d", i, b)
			}
		}
	})
}

func TestPassword_ReadPassword(t *testing.T) {
	t.Run("no confirm prompts once and returns trimmed pw", func(t *testing.T) {
		var labels []string
		raw := []byte("  correct-horse-battery-staple\n")

		p := &PromptProvider{
			promptFn: func(label string) ([]byte, error) {
				labels = append(labels, label)
				return raw, nil
			},
		}

		got, err := p.ReadPassword(false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != "correct-horse-battery-staple" {
			t.Fatalf("got %q, want %q", string(got), "correct-horse-battery-staple")
		}
		if len(labels) != 1 || labels[0] != "Enter password: " {
			t.Fatalf("got prompt labels %v, want [\"Enter password: \"]", labels)
		}
		for i, b := range raw {
			if b != 0 {
				t.Fatalf("raw buffer not zeroed at index %d: got %d", i, b)
			}
		}
	})

	t.Run("confirm matching pw succeeds and wipes temporary buffers", func(t *testing.T) {
		var labels []string
		raw1 := []byte("  correct-horse-battery-staple  ")
		raw2 := []byte("\tcorrect-horse-battery-staple\n")

		p := &PromptProvider{
			promptFn: func(label string) ([]byte, error) {
				labels = append(labels, label)
				if len(labels) == 1 {
					return raw1, nil
				}
				return raw2, nil
			},
		}

		got, err := p.ReadPassword(true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != "correct-horse-battery-staple" {
			t.Fatalf("got %q, want %q", string(got), "correct-horse-battery-staple")
		}
		if len(labels) != 2 || labels[0] != "Enter password: " || labels[1] != "Confirm password: " {
			t.Fatalf("got prompt labels %v, want [\"Enter password: \", \"Confirm password: \"]", labels)
		}
		for i, b := range raw1 {
			if b != 0 {
				t.Fatalf("raw1 not zeroed at index %d: got %d", i, b)
			}
		}
		for i, b := range raw2 {
			if b != 0 {
				t.Fatalf("raw2 not zeroed at index %d: got %d", i, b)
			}
		}
	})

	t.Run("confirm mismatch returns ErrPassMismatch and wipes both buffers", func(t *testing.T) {
		raw1 := []byte("correct-horse-battery-staple-one")
		raw2 := []byte("correct-horse-battery-staple-two")
		calls := 0

		p := &PromptProvider{
			promptFn: func(string) ([]byte, error) {
				calls++
				if calls == 1 {
					return raw1, nil
				}
				return raw2, nil
			},
		}

		got, err := p.ReadPassword(true)
		if !errors.Is(err, ErrPassMismatch) {
			t.Fatalf("expected ErrPassMismatch, got %v", err)
		}
		if got != nil {
			t.Fatalf("expected nil slice on mismatch, got %x", got)
		}
		for i, b := range raw1 {
			if b != 0 {
				t.Fatalf("raw1 not zeroed at index %d: got %d", i, b)
			}
		}
		for i, b := range raw2 {
			if b != 0 {
				t.Fatalf("raw2 not zeroed at index %d: got %d", i, b)
			}
		}
	})

	t.Run("confirm error on second prompt wipes first pw buffer", func(t *testing.T) {
		confirmErr := errors.New("eof on confirm")
		raw1 := []byte("correct-horse-battery-staple")
		raw2 := []byte("correct-horse-battery-incorrect")
		calls := 0

		p := &PromptProvider{
			promptFn: func(string) ([]byte, error) {
				calls++
				if calls == 1 {
					return raw1, nil
				}
				return raw2, confirmErr
			},
		}

		got, err := p.ReadPassword(true)
		if !errors.Is(err, confirmErr) {
			t.Fatalf("expected wrapped %v, got %v", confirmErr, err)
		}
		if got != nil {
			t.Fatalf("expected nil slice on confirm error, got %x", got)
		}
		for i, b := range raw1 {
			if b != 0 {
				t.Fatalf("raw1 not zeroed at index %d: got %d", i, b)
			}
		}
		for i, b := range raw2 {
			if b != 0 {
				t.Fatalf("raw2 not zeroed at index %d: got %d", i, b)
			}
		}
	})
}
