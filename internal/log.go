package internal

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// LevelFatal unconditionally fails; rest are tunable.
const LevelFatal = slog.Level(12)

func ParseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "fatal":
		return LevelFatal, nil
	case "error":
		return slog.LevelError, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	default:
		return LevelFatal, fmt.Errorf("invalid log level %q (use fatal, error, warn, info, or debug)", s)
	}
}

func NewLogger(w io.Writer, levelVar *slog.LevelVar) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	var lvl slog.Leveler = LevelFatal
	if levelVar != nil {
		lvl = levelVar
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl}))
}

// LogFatal always writes regardless of handler level and exits with code 1.
func LogFatal(logger *slog.Logger, msg string, args ...any) {
	if logger == nil {
		logger = NewLogger(os.Stderr, nil)
	}
	attrs := make([]slog.Attr, 0, len(args)/2)
	for i := 0; i+1 < len(args); i += 2 {
		key, ok := args[i].(string)
		if !ok {
			key = fmt.Sprint(args[i])
		}
		attrs = append(attrs, slog.Any(key, args[i+1]))
	}
	slog.NewLogLogger(logger.Handler(), LevelFatal).Printf("FATAL %s %v", msg, attrs)
	os.Exit(1)
}
