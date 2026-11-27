package client

import (
	"fmt"
	"log"
	"sync"
	"time"
)

const defaultClientLogCapacity = 500

// LogEntry represents a structured client audit or connection lifecycle event.
type LogEntry struct {
	Time      time.Time `json:"time"`
	Level     string    `json:"level"`
	Component string    `json:"component"`
	Message   string    `json:"message"`
}

// LogBuffer retains a bounded ring buffer of client events ordered oldest-to-newest internally
// and exposes newest-first snapshots.
type LogBuffer struct {
	mu           sync.RWMutex
	entries      []LogEntry
	capacity     int
	mirrorStdLog bool
}

// NewLogBuffer creates a LogBuffer storing up to capacity entries (500 when <= 0).
func NewLogBuffer(capacity int, mirrorStdLog bool) *LogBuffer {
	if capacity <= 0 {
		capacity = defaultClientLogCapacity
	}
	return &LogBuffer{
		entries:      make([]LogEntry, 0, capacity),
		capacity:     capacity,
		mirrorStdLog: mirrorStdLog,
	}
}

// Logf appends one structured entry to the buffer.
func (b *LogBuffer) Logf(level, component, format string, args ...any) {
	if b == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	entry := LogEntry{
		Time:      time.Now().UTC(),
		Level:     level,
		Component: component,
		Message:   msg,
	}

	b.mu.Lock()
	if len(b.entries) >= b.capacity {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = entry
	} else {
		b.entries = append(b.entries, entry)
	}
	mirror := b.mirrorStdLog
	b.mu.Unlock()

	if mirror {
		log.Printf("[%s] [%s] %s", level, component, msg)
	}
}

// Info logs an informational event.
func (b *LogBuffer) Info(component, format string, args ...any) {
	b.Logf("INFO", component, format, args...)
}

// Warn logs a warning event.
func (b *LogBuffer) Warn(component, format string, args ...any) {
	b.Logf("WARN", component, format, args...)
}

// Error logs an error event.
func (b *LogBuffer) Error(component, format string, args ...any) {
	b.Logf("ERROR", component, format, args...)
}

// Entries returns up to limit recent entries sorted newest-first.
func (b *LogBuffer) Entries(limit int) []LogEntry {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	n := len(b.entries)
	if n == 0 {
		return []LogEntry{}
	}
	if limit > 0 && limit < n {
		n = limit
	}

	out := make([]LogEntry, 0, n)
	for i := len(b.entries) - 1; i >= len(b.entries)-n; i-- {
		out = append(out, b.entries[i])
	}
	return out
}
