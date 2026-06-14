// Package approvals implements an auto-populated YAML "approval queue".
//
// Every non-system Docker request the proxy sees is recorded into a YAML file
// as a list item with approve_always: false. An operator hand-edits the file
// and flips the entries they want to standing-allow to true; the next matching
// request is then allowed without a rule or a desktop dialog. Edits are picked
// up live (no restart) and writes are append-only so operator comments and
// hand edits above are never rewritten.
//
// All IO failures are non-fatal and fail closed: a request is only ever
// auto-approved when a matching entry is positively present with
// approve_always: true. A missing, unreadable, or malformed file results in
// "not approved", never a panic and never an accidental allow.
package approvals

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Entry is one recorded Docker request in the approval queue. The first six
// fields form the matching key: an entry matches a request iff all six are
// equal. The remaining fields are informational and operator-editable.
type Entry struct {
	Action  string `yaml:"action"`            // e.g. "start", "exec", "pull", "volume.remove"
	Target  string `yaml:"target"`            // "container", "image", "volume", "network", ...
	Image   string `yaml:"image,omitempty"`   // container image, or image ref for image ops
	Name    string `yaml:"name,omitempty"`    // resource id/name (volume/network/...); empty for containers
	User    string `yaml:"user,omitempty"`    // exec user, often empty
	Command string `yaml:"command,omitempty"` // normalized command string, often empty

	// ApproveAlways is intentionally NOT omitempty: a false value must still be
	// written so the operator can see and flip the toggle.
	ApproveAlways bool   `yaml:"approve_always"`
	Description   string `yaml:"description,omitempty"` // human "docker ..." style command
	FirstSeen     string `yaml:"first_seen,omitempty"`  // RFC3339 timestamp of first sighting
}

// Store is a concurrency-safe handle to a YAML approval-queue file.
//
// It is safe for use by multiple goroutines. A single process is assumed: there
// is no cross-process file lock, so two proxy instances pointed at the same file
// could interleave appends. That is out of scope for the single-instance
// deployment this proxy targets.
type Store struct {
	mu   sync.Mutex
	path string

	// stat cache for live reload: re-parse only when mtime or size changes.
	cachedModTime time.Time
	cachedSize    int64
	lastByteNL    bool // does the file currently end in '\n'?

	cache map[string]bool // matchKey -> approve_always, from the last good parse
}

// New returns a Store backed by the YAML file at path. The file need not exist
// yet; it is created on the first recorded entry.
func New(path string) *Store {
	return &Store{path: path}
}

// Record ensures an entry for this request exists (appending it with
// approve_always: false if newly seen) and returns whether the matching entry
// currently has approve_always: true. All IO errors are non-fatal: they are
// logged and reported as not-approved (fail closed).
func (s *Store) Record(e Entry) (approveAlways bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.loadIfChanged(); err != nil {
		log.Printf("WARN: approvals: cannot load %s, failing closed: %v", s.path, err)
		return false
	}

	key := matchKey(e)
	if approve, ok := s.cache[key]; ok {
		return approve
	}

	// Newly seen: append a default-false entry so the operator can flip it.
	e.ApproveAlways = false
	if e.FirstSeen == "" {
		e.FirstSeen = time.Now().UTC().Format(time.RFC3339)
	}
	if err := s.append(e); err != nil {
		log.Printf("WARN: approvals: cannot record entry to %s: %v", s.path, err)
		return false
	}
	s.cache[key] = false
	return false
}

// matchKey builds a collision-resistant identity from the six key fields. NUL
// cannot appear in any of these Docker fields, so it is a safe separator. Empty
// and absent fields are treated identically (omitempty drops empties on
// round-trip), which keeps a re-parsed entry matching the live request.
func matchKey(e Entry) string {
	return strings.Join([]string{e.Action, e.Target, e.Image, e.Name, e.User, e.Command}, "\x00")
}

// loadIfChanged re-parses the file into s.cache when its mtime or size differs
// from the last parse. The caller must hold s.mu. On read/parse failure it keeps
// the previous cache and returns the error so the caller fails closed.
func (s *Store) loadIfChanged() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			// Normal before the first record is written.
			s.cache = map[string]bool{}
			s.cachedModTime = time.Time{}
			s.cachedSize = 0
			s.lastByteNL = false
			return nil
		}
		return fmt.Errorf("stat approvals file: %w", err)
	}

	if s.cache != nil && info.ModTime().Equal(s.cachedModTime) && info.Size() == s.cachedSize {
		return nil // unchanged since last parse
	}
	return s.reload(info)
}

// reload reads and parses the whole file into a fresh cache. On a YAML parse
// error it deliberately leaves the previous cache and stat markers untouched so
// a half-saved file is retried on the next call (and this call fails closed).
func (s *Store) reload(info os.FileInfo) error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("read approvals file: %w", err)
	}

	var entries []Entry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("parse approvals file: %w", err)
	}

	next := make(map[string]bool, len(entries))
	for _, e := range entries {
		next[matchKey(e)] = e.ApproveAlways // last duplicate wins
	}

	s.cache = next
	s.cachedModTime = info.ModTime()
	s.cachedSize = info.Size()
	s.lastByteNL = len(data) == 0 || data[len(data)-1] == '\n'
	return nil
}

// append writes a single entry as a YAML list item at the end of the file,
// creating the file if needed. It never rewrites existing bytes, so operator
// comments and hand edits above are preserved. The caller must hold s.mu.
func (s *Store) append(e Entry) error {
	block, err := renderListItem(e)
	if err != nil {
		return err
	}

	// Ensure the previous content ends in a newline so "- " starts a new line.
	if s.cachedSize > 0 && !s.lastByteNL {
		block = append([]byte("\n"), block...)
	}

	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("open approvals file: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(block); err != nil {
		return fmt.Errorf("append approvals entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync approvals file: %w", err)
	}

	// Refresh the stat cache so our own write does not trigger a reparse.
	if info, err := os.Stat(s.path); err == nil {
		s.cachedModTime = info.ModTime()
		s.cachedSize = info.Size()
		s.lastByteNL = true
	}
	return nil
}

// renderListItem marshals one Entry and turns the resulting mapping into a YAML
// sequence item by prefixing the first line with "- " and indenting the rest.
func renderListItem(e Entry) ([]byte, error) {
	raw, err := yaml.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("marshal entry: %w", err)
	}

	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	var b strings.Builder
	for i, line := range lines {
		if i == 0 {
			b.WriteString("- ")
		} else {
			b.WriteString("  ")
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}
