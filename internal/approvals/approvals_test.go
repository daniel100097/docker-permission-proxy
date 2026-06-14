package approvals

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func tempStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "approvals.yaml")
	return New(path), path
}

func readEntries(t *testing.T, path string) []Entry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var entries []Entry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatalf("parse %s: %v\n%s", path, err, data)
	}
	return entries
}

func sampleEntry() Entry {
	return Entry{Action: "start", Target: "container", Image: "nginx:latest", Description: "docker container start web"}
}

func TestRecord_AppendsNewEntry(t *testing.T) {
	s, path := tempStore(t)

	if approved := s.Record(sampleEntry()); approved {
		t.Fatal("a brand new entry must default to not-approved")
	}

	entries := readEntries(t, path)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	got := entries[0]
	if got.Action != "start" || got.Target != "container" || got.Image != "nginx:latest" {
		t.Fatalf("entry key not round-tripped: %+v", got)
	}
	if got.ApproveAlways {
		t.Fatal("new entry must be approve_always: false")
	}
	if got.FirstSeen == "" {
		t.Fatal("new entry should record first_seen")
	}
	// The toggle must be written even though it is false.
	if data, _ := os.ReadFile(path); !bytes.Contains(data, []byte("approve_always: false")) {
		t.Fatalf("file must contain the visible false toggle:\n%s", data)
	}
}

func TestRecord_IdempotentAndDistinct(t *testing.T) {
	s, path := tempStore(t)

	s.Record(sampleEntry())
	s.Record(sampleEntry()) // same tuple → no second append
	if entries := readEntries(t, path); len(entries) != 1 {
		t.Fatalf("re-recording the same tuple must not duplicate: got %d", len(entries))
	}

	other := sampleEntry()
	other.Image = "redis:7"
	s.Record(other)
	if entries := readEntries(t, path); len(entries) != 2 {
		t.Fatalf("a distinct tuple must append: got %d", len(entries))
	}
}

func TestRecord_HonorsApproveAlwaysTrue(t *testing.T) {
	s, path := tempStore(t)
	s.Record(sampleEntry())

	// Operator flips the toggle by hand.
	flipped := []Entry{{Action: "start", Target: "container", Image: "nginx:latest", ApproveAlways: true}}
	writeYAML(t, path, flipped)

	if approved := s.Record(sampleEntry()); !approved {
		t.Fatal("flipped entry must be honored as approved")
	}
}

func TestRecord_LiveExternalEdit_SameContentMtimeBump(t *testing.T) {
	s, path := tempStore(t)
	s.Record(sampleEntry())
	if s.Record(sampleEntry()) {
		t.Fatal("precondition: should still be unapproved")
	}

	// Rewrite with the toggle flipped, then force a strictly later mtime in case
	// the edit lands within the same coarse-granularity second (size also changes
	// here, but assert the Store reloads on the same instance).
	writeYAML(t, path, []Entry{{Action: "start", Target: "container", Image: "nginx:latest", ApproveAlways: true}})
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	if !s.Record(sampleEntry()) {
		t.Fatal("external edit must be reflected live without a new Store")
	}
}

func TestRecord_MalformedFileFailsClosedThenRecovers(t *testing.T) {
	s, path := tempStore(t)
	if err := os.WriteFile(path, []byte("this: : not: valid: yaml: ["), 0o644); err != nil {
		t.Fatalf("write malformed: %v", err)
	}

	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)

	if approved := s.Record(sampleEntry()); approved {
		t.Fatal("a malformed file must fail closed (not approved)")
	}
	if !strings.Contains(logBuf.String(), "approvals") {
		t.Fatalf("expected a WARN log about approvals, got: %q", logBuf.String())
	}

	// Once the file is valid again, the next call must reparse and honor it.
	writeYAML(t, path, []Entry{{Action: "start", Target: "container", Image: "nginx:latest", ApproveAlways: true}})
	if !s.Record(sampleEntry()) {
		t.Fatal("after the file is fixed the bad parse must not be cached")
	}
}

func TestRecord_CreatesMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "approvals.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	s := New(path)
	s.Record(sampleEntry())
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("Record should create the file: %v", err)
	}
	if entries := readEntries(t, path); len(entries) != 1 {
		t.Fatalf("expected 1 entry in created file, got %d", len(entries))
	}
}

func TestRecord_AppendsWhenNoTrailingNewline(t *testing.T) {
	s, path := tempStore(t)
	// A valid single-item file deliberately missing the trailing newline.
	if err := os.WriteFile(path, []byte("- action: start\n  target: container\n  image: nginx:latest\n  approve_always: true"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	other := sampleEntry()
	other.Image = "redis:7"
	s.Record(other)

	entries := readEntries(t, path)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries after newline-safe append, got %d", len(entries))
	}
	// The pre-existing hand-edited approval must be intact and honored.
	if !s.Record(sampleEntry()) {
		t.Fatal("the existing approve_always:true entry must survive the append")
	}
}

func TestRecord_PreservesCommentsAndUserEdits(t *testing.T) {
	s, path := tempStore(t)
	original := "# my approval queue\n\n- action: start\n  target: container\n  image: nginx:latest\n  approve_always: true  # I trust this\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	other := sampleEntry()
	other.Image = "redis:7"
	s.Record(other)

	data, _ := os.ReadFile(path)
	if !bytes.Contains(data, []byte("# my approval queue")) {
		t.Fatalf("leading comment must be preserved:\n%s", data)
	}
	if !bytes.Contains(data, []byte("# I trust this")) {
		t.Fatalf("inline comment must be preserved:\n%s", data)
	}
	if !bytes.Contains(data, []byte("redis:7")) {
		t.Fatalf("new entry must be appended:\n%s", data)
	}
}

func TestRecord_ConcurrentNoDuplicates(t *testing.T) {
	s, path := tempStore(t)

	images := []string{"a", "b", "c", "d", "e"}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e := sampleEntry()
			e.Image = images[i%len(images)]
			s.Record(e)
		}(i)
	}
	wg.Wait()

	entries := readEntries(t, path)
	if len(entries) != len(images) {
		t.Fatalf("expected %d unique entries, got %d:\n%+v", len(images), len(entries), entries)
	}
}

func writeYAML(t *testing.T, path string, entries []Entry) {
	t.Helper()
	data, err := yaml.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}
