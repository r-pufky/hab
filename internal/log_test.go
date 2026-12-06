package internal

import (
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    slog.Level
		wantErr bool
	}{
		{name: "empty defaults to fatal", input: "", want: LevelFatal},
		{name: "whitespace defaults to fatal", input: "   ", want: LevelFatal},
		{name: "fatal lowercase", input: "fatal", want: LevelFatal},
		{name: "fatal uppercase with spaces", input: "  FATAL  ", want: LevelFatal},
		{name: "error level", input: "error", want: slog.LevelError},
		{name: "warn alias", input: "warn", want: slog.LevelWarn},
		{name: "warning alias", input: "WARNING", want: slog.LevelWarn},
		{name: "info level", input: "info", want: slog.LevelInfo},
		{name: "debug level", input: "debug", want: slog.LevelDebug},
		{name: "invalid level", input: "trace", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseLogLevel(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("\nParseLogLevel(%q) expected error, got nil (level %v)\n", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("\nParseLogLevel(%q) unexpected error: %v\n", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("\nParseLogLevel(%q) = %v, want %v\n", tc.input, got, tc.want)
			}
		})
	}
}

func TestNewLoggerAndDynamicLevelVar(t *testing.T) {
	nilDefaultsLogger := NewLogger(nil, nil)
	if nilDefaultsLogger == nil {
		t.Fatal("NewLogger(nil, nil) returned nil")
	}

	var buf bytes.Buffer
	var levelVar slog.LevelVar
	levelVar.Set(LevelFatal)

	logger := NewLogger(&buf, &levelVar)

	logger.Error("err suppressed")
	logger.Warn("warn suppressed")
	logger.Info("info suppressed")
	logger.Debug("debug suppressed")
	if buf.Len() != 0 {
		t.Fatalf("\nexpected empty buffer at LevelFatal, got %q\n", buf.String())
	}

	buf.Reset()
	levelVar.Set(slog.LevelWarn)
	logger.Debug("debug hidden")
	logger.Info("info hidden")
	logger.Warn("warn visible")
	logger.Error("error visible")
	out := buf.String()
	if strings.Contains(out, "debug hidden") || strings.Contains(out, "info hidden") {
		t.Fatalf("\nunexpected info/debug logs at Warn level: %q\n", out)
	}
	if !strings.Contains(out, "warn visible") || !strings.Contains(out, "error visible") {
		t.Fatalf("\nexpected warn and error logs at Warn level, got %q\n", out)
	}

	buf.Reset()
	levelVar.Set(slog.LevelDebug)
	logger.Debug("debug visible", "key", "val")
	if !strings.Contains(buf.String(), "debug visible") || !strings.Contains(buf.String(), "key=val") {
		t.Fatalf("\nexpected debug log with attribute at Debug level, got %q\n", buf.String())
	}
}

func TestLogFatalSubprocess(t *testing.T) {
	cases := []struct {
		name         string
		mode         string
		wantContains []string
	}{
		{
			name:         "with custom logger and key-value args",
			mode:         "custom",
			wantContains: []string{"FATAL", "unrecoverable failure", "node=hv1", "code=42"},
		},
		{
			name:         "with nil logger and non-string key",
			mode:         "nil-logger",
			wantContains: []string{"FATAL", "fallback fatal", "123=abc"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestLogFatalHelperProcess$")
			cmd.Env = append(os.Environ(),
				"GO_WANT_LOG_FATAL_HELPER=1",
				"HAB_LOG_FATAL_MODE="+tc.mode,
			)

			var stderr bytes.Buffer
			cmd.Stderr = &stderr

			err := cmd.Run()
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("\nexpected *exec.ExitError from LogFatal, got %T (%v)\n", err, err)
			}
			if exitErr.ExitCode() != 1 {
				t.Fatalf("\nexpected exit code 1, got %d\n", exitErr.ExitCode())
			}

			got := stderr.String()
			for _, want := range tc.wantContains {
				if !strings.Contains(got, want) {
					t.Fatalf("\nstderr %q missing %q\n", got, want)
				}
			}
		})
	}
}

func TestLogFatalHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_LOG_FATAL_HELPER") != "1" {
		return
	}

	switch os.Getenv("HAB_LOG_FATAL_MODE") {
	case "custom":
		var levelVar slog.LevelVar
		levelVar.Set(LevelFatal)
		logger := NewLogger(os.Stderr, &levelVar)
		LogFatal(logger, "unrecoverable failure", "node", "hv1", "code", 42)
	case "nil-logger":
		LogFatal(nil, "fallback fatal", 123, "abc")
	}
}
