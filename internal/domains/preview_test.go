package domains

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMergeAndReplacement(t *testing.T) {
	old := []string{"medal.tv", "api.medal.tv", "cdn.medal.tv"}
	for _, merge := range []bool{false, true} {
		d, err := Preview(old, []string{"NEW.example", "medal.tv"}, merge)
		if err != nil || !slices.Equal(d.Added, []string{"new.example"}) || (len(d.Removed) == 0) != merge {
			t.Fatal(d, err)
		}
		if merge && !slices.Equal(old, d.Domains[:3]) {
			t.Fatal("lost custom domain")
		}
	}
}
func TestPreserveInvalidAndLockedList(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "domains.txt"))
	if _, err := s.Replace("medal.tv"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Replace("a.org\nnot-valid"); err == nil {
		t.Fatal("partial replacement")
	}
	unlock, err := s.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Add("new.example"); err == nil {
		t.Fatal("lock ignored")
	}
	unlock()
	if data, err := s.Load(); err != nil || len(data) != 1 || data[0] != "medal.tv" {
		t.Fatal(data, err)
	}
	if err := os.WriteFile(s.path, []byte("bad!\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("new.example"); err == nil {
		t.Fatal("overwrote corrupt file")
	}
	for _, raw := range []string{"https://user:pass@example.com/", "foo.example:0", "token://example.org", "999.10.0.1"} {
		if _, ok := Normalize(raw); ok {
			t.Error(raw)
		}
	}
}
