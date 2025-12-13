// Package logger provides structured logging for the IPsec client.
package logger

import (
	"context"
	"io"
	"log/slog"
	"os"
	"sync"
)

// Level represents a logging level.
type Level = slog.Level

// Logging levels.
const (
	LevelDebug = slog.LevelDebug
	LevelInfo  = slog.LevelInfo
	LevelWarn  = slog.LevelWarn
	LevelError = slog.LevelError
)

// Logger is the interface for structured logging.
type Logger interface {
	Debug(msg string, args ...any)
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
	With(args ...any) Logger
	WithGroup(name string) Logger
	Enabled(level Level) bool
}

// logger wraps slog.Logger to implement our Logger interface.
type logger struct {
	sl *slog.Logger
}

// Options configures the logger.
type Options struct {
	Level     Level
	Format    string // "json" or "text"
	Output    io.Writer
	AddSource bool
}

// DefaultOptions returns sensible default options.
func DefaultOptions() Options {
	return Options{
		Level:     LevelInfo,
		Format:    "text",
		Output:    os.Stderr,
		AddSource: false,
	}
}

// New creates a new Logger with the given options.
func New(opts Options) Logger {
	handlerOpts := &slog.HandlerOptions{
		Level:     opts.Level,
		AddSource: opts.AddSource,
	}

	var handler slog.Handler
	if opts.Format == "json" {
		handler = slog.NewJSONHandler(opts.Output, handlerOpts)
	} else {
		handler = slog.NewTextHandler(opts.Output, handlerOpts)
	}

	return &logger{sl: slog.New(handler)}
}

// NewNop creates a no-op logger that discards all output.
func NewNop() Logger {
	return &logger{sl: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func (l *logger) Debug(msg string, args ...any) {
	l.sl.Debug(msg, args...)
}

func (l *logger) Info(msg string, args ...any) {
	l.sl.Info(msg, args...)
}

func (l *logger) Warn(msg string, args ...any) {
	l.sl.Warn(msg, args...)
}

func (l *logger) Error(msg string, args ...any) {
	l.sl.Error(msg, args...)
}

func (l *logger) With(args ...any) Logger {
	return &logger{sl: l.sl.With(args...)}
}

func (l *logger) WithGroup(name string) Logger {
	return &logger{sl: l.sl.WithGroup(name)}
}

func (l *logger) Enabled(level Level) bool {
	return l.sl.Enabled(context.Background(), level)
}

// Global logger instance
var (
	globalLogger Logger = New(DefaultOptions())
	globalMu     sync.RWMutex
)

// SetDefault sets the global default logger.
func SetDefault(l Logger) {
	globalMu.Lock()
	defer globalMu.Unlock()
	globalLogger = l
}

// Default returns the global default logger.
func Default() Logger {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return globalLogger
}

// Debug logs at debug level using the default logger.
func Debug(msg string, args ...any) {
	Default().Debug(msg, args...)
}

// Info logs at info level using the default logger.
func Info(msg string, args ...any) {
	Default().Info(msg, args...)
}

// Warn logs at warn level using the default logger.
func Warn(msg string, args ...any) {
	Default().Warn(msg, args...)
}

// Error logs at error level using the default logger.
func Error(msg string, args ...any) {
	Default().Error(msg, args...)
}

// With returns a new logger with additional attributes.
func With(args ...any) Logger {
	return Default().With(args...)
}

// ParseLevel parses a level string into a Level.
func ParseLevel(s string) Level {
	switch s {
	case "debug", "DEBUG":
		return LevelDebug
	case "info", "INFO":
		return LevelInfo
	case "warn", "WARN", "warning", "WARNING":
		return LevelWarn
	case "error", "ERROR":
		return LevelError
	default:
		return LevelInfo
	}
}

// Contextual logging support

type contextKey struct{}

// WithContext returns a new context with the logger attached.
func WithContext(ctx context.Context, l Logger) context.Context {
	return context.WithValue(ctx, contextKey{}, l)
}

// FromContext retrieves the logger from context, or returns the default.
func FromContext(ctx context.Context) Logger {
	if l, ok := ctx.Value(contextKey{}).(Logger); ok {
		return l
	}
	return Default()
}

// Component logger helpers

// NewComponent creates a logger for a specific component.
func NewComponent(component string) Logger {
	return Default().With("component", component)
}

// Common component loggers
func IKE() Logger      { return NewComponent("ike") }
func ESP() Logger      { return NewComponent("esp") }
func Crypto() Logger   { return NewComponent("crypto") }
func Auth() Logger     { return NewComponent("auth") }
func NetStack() Logger { return NewComponent("netstack") }
func Proxy() Logger    { return NewComponent("proxy") }
func Client() Logger   { return NewComponent("client") }
