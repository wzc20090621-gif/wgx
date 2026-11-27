package server

import (
	"fmt"
	"log"
	"sync"
	"time"
)

const defaultLogCapacity = 500

// LogEntry represents a structured audit or runtime log event emitted by wgx-server.
type LogEntry struct {
	Time      time.Time `json:"time"`
	Level     string    `json:"level"`
	Component string    `json:"component"`
	Message   string    `json:"message"`
}

// LogBuffer stores a bounded ring buffer of recent LogEntry events in chronological order
// and optionally mirrors entries to Go's standard logger.
type LogBuffer struct {
	mu           sync.RWMutex
	entries      []LogEntry
	capacity     int
	mirrorStdLog bool
}

// NewLogBuffer creates a LogBuffer retaining up to capacity entries (default 500 if <= 0).
func NewLogBuffer(capacity int, mirrorStdLog bool) *LogBuffer {
	if capacity <= 0 {
		capacity = defaultLogCapacity
	}
	return &LogBuffer{
		entries:      make([]LogEntry, 0, capacity),
		capacity:     capacity,
		mirrorStdLog: mirrorStdLog,
	}
}

// Logf appends a formatted log entry to the buffer.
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

// Info records an informational audit event.
func (b *LogBuffer) Info(component, format string, args ...any) {
	b.Logf("INFO", component, format, args...)
}

// Warn records a warning audit event.
func (b *LogBuffer) Warn(component, format string, args ...any) {
	b.Logf("WARN", component, format, args...)
}

// Error records an error audit event.
func (b *LogBuffer) Error(component, format string, args ...any) {
	b.Logf("ERROR", component, format, args...)
}

// Entries returns up to limit recent entries ordered newest-first. If limit <= 0, all stored entries are returned.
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
