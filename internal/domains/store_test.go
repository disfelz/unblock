package domains

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultListEmbedded(t *testing.T) {
	list := DefaultList()
	if len(list) < 70 {
		t.Fatalf("expected embedded list-general.txt domains, got %d", len(list))
	}
	want := map[string]bool{"discord.com": false, "cloudflare.com": false, "7tv.app": false, "workers.dev": false}
	for _, d := range list {
		if _, ok := want[d]; ok {
			want[d] = true
		}
	}
	for d, found := range want {
		if !found {
			t.Errorf("embedded default list missing %s", d)
		}
	}
}

func TestParseTextAndNormalize(t *testing.T) {
	raw := "\xef\xbb\xbf# comment\nhttps://YouTube.com/watch?v=1\n*.googlevideo.com, .discord.gg:443\nnot_a_domain 192.168.1.1\nyoutube.com # dup\n"
	valid, invalid := ParseText(raw)
	if len(valid) != 3 || valid[0] != "youtube.com" || valid[1] != "googlevideo.com" || valid[2] != "discord.gg" {
		t.Fatalf("unexpected valid domains: %v", valid)
	}
	if len(invalid) != 2 {
		t.Fatalf("expected 2 invalid entries, got %v", invalid)
	}
}

func TestStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "domains.txt"))

	initial, err := store.Load()
	if err != nil || len(initial) != len(DefaultList()) {
		t.Fatalf("initial load failed: len=%d err=%v", len(initial), err)
	}

	addRes, err := store.Add("youtube.com\ndiscord.com\nhttps://instagram.com/reel/1")
	if err != nil {
		t.Fatal(err)
	}
	if addRes.Added != 2 || addRes.Duplicates != 1 || addRes.Total != len(initial)+2 {
		t.Fatalf("unexpected add result: %+v", addRes)
	}

	afterRemove, err := store.Remove("youtube.com")
	if err != nil || len(afterRemove) != len(initial)+1 {
		t.Fatalf("unexpected remove result: len=%d err=%v", len(afterRemove), err)
	}

	importPath := filepath.Join(dir, "custom.txt")
	if err := os.WriteFile(importPath, []byte("chatgpt.com\nopenai.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	impRes, err := store.ImportFile(importPath, false)
	if err != nil || impRes.Added != 2 || impRes.Total != len(initial)+3 {
		t.Fatalf("unexpected merge import: %+v %v", impRes, err)
	}

	repRes, err := store.ImportFile(importPath, true)
	if err != nil || repRes.Total != 2 {
		t.Fatalf("unexpected replace import: %+v %v", repRes, err)
	}

	reset, err := store.ResetDefault()
	if err != nil || len(reset) != len(DefaultList()) {
		t.Fatalf("reset failed: len=%d err=%v", len(reset), err)
	}
}
