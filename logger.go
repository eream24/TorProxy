package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Level is a log severity.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func ParseLevel(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return LevelDebug
	case "warn", "warning":
		return LevelWarn
	case "error":
		return LevelError
	default:
		return LevelInfo
	}
}

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelWarn:
		return "WARN "
	case LevelError:
		return "ERROR"
	default:
		return "INFO "
	}
}

// Event is one log entry, kept in a ring buffer so the console UI can show
// the most recent activity.
type Event struct {
	Time   time.Time
	Level  Level
	Source string
	Msg    string
}

// Logger writes events to Data/torproxy.log, to stdout (optional) and keeps
// the last events in memory for the status panel. It is safe for concurrent
// use from every goroutine.
type Logger struct {
	mu       sync.Mutex
	min      Level
	file     *os.File
	ring     []Event
	ringCap  int
	errCount int
	lastErr  string
	toStdout bool
}

func NewLogger(min Level, path string) *Logger {
	l := &Logger{min: min, ringCap: 400}
	if path != "" {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			l.file = f
		}
	}
	return l
}

// SetStdout controls whether log lines are also echoed to the console.
// When the full-screen status panel is active, stdout echo is disabled and
// the panel shows the events instead.
func (l *Logger) SetStdout(b bool) {
	l.mu.Lock()
	l.toStdout = b
	l.mu.Unlock()
}

func (l *Logger) logf(lv Level, src, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	msg = strings.ReplaceAll(msg, "\n", " | ")
	if len(msg) > 600 {
		msg = msg[:600] + "..."
	}
	ev := Event{Time: time.Now(), Level: lv, Source: src, Msg: msg}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ring = append(l.ring, ev)
	if len(l.ring) > l.ringCap {
		l.ring = l.ring[len(l.ring)-l.ringCap:]
	}
	if lv >= LevelError {
		l.errCount++
		l.lastErr = msg
	}
	if lv < l.min {
		return
	}
	line := ev.Time.Format("2006-01-02 15:04:05.000") + " " + lv.String() + " [" + src + "] " + msg
	if l.file != nil {
		fmt.Fprintln(l.file, line)
	}
	if l.toStdout {
		fmt.Println(line)
	}
}

func (l *Logger) Debug(src, format string, a ...any) { l.logf(LevelDebug, src, format, a...) }
func (l *Logger) Info(src, format string, a ...any)  { l.logf(LevelInfo, src, format, a...) }
func (l *Logger) Warn(src, format string, a ...any)  { l.logf(LevelWarn, src, format, a...) }
func (l *Logger) Error(src, format string, a ...any) { l.logf(LevelError, src, format, a...) }

// Snapshot returns the last n events (oldest first).
func (l *Logger) Snapshot(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.ring) {
		n = len(l.ring)
	}
	out := make([]Event, n)
	copy(out, l.ring[len(l.ring)-n:])
	return out
}

// Errors returns the total error count and the last error message.
func (l *Logger) Errors() (int, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.errCount, l.lastErr
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}
