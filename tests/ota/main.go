// Build an offline pair of real Wails apps. Test credentials live in memory
// during this process only. The test HTTP transport is a Go build overlay.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/disfelz/unblock/internal/releaseauth"
	"github.com/disfelz/unblock/internal/signing"
	"github.com/disfelz/unblock/internal/updater"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func write(file string, data []byte) { must(os.WriteFile(file, data, 0600)) }

func main() {
	if len(os.Args) != 2 || runtime.GOOS != "windows" {
		log.Fatal("run on Windows: go run ./tests/ota <new-scratch-directory>")
	}
	root, err := os.Getwd()
	must(err)
	out, err := filepath.Abs(os.Args[1])
	must(err)
	must(os.Mkdir(out, 0700))
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	k, c, err := signing.Issue("UNBLOCK isolated test only")
	must(err)
	write(filepath.Join(out, "test.cer"), c.Raw)
	flags := "-H windowsgui -s -w -X github.com/disfelz/unblock/internal/updater.publicKeys=" + base64.StdEncoding.EncodeToString(pk) +
		" -X github.com/disfelz/unblock/internal/updater.projectSigners=" + releaseauth.Fingerprint(c)
	// The pair shares one instance lock, isolated from the user's running app.
	entry := filepath.Join(root, "main.go")
	src, err := os.ReadFile(entry)
	must(err)
	lock := []byte("6c9d74d4-17c5-40f7-a213-76ec2a430d13")
	if bytes.Count(src, lock) != 1 {
		log.Fatal("could not isolate Wails instance lock")
	}
	testMain := filepath.Join(out, "main.go")
	write(testMain, bytes.Replace(src, lock, []byte("61715639-9b48-4eb6-9255-ce23bedbecdf"), 1))
	for _, v := range []string{"0.0.1", "0.0.2"} {
		dir := filepath.Join(out, v)
		must(os.Mkdir(dir, 0700))
		source := filepath.Join(dir, "version.go")
		write(source, []byte("package version\nconst Current = \""+v+"\"\n"))
		overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{
			entry: testMain,
			filepath.Join(root, "internal", "version", "version.go"):         source,
			filepath.Join(root, "internal", "updater", "fixture_windows.go"): filepath.Join(root, "tests", "ota", "transport.go.txt"),
		}})
		must(err)
		target := filepath.Join(dir, "unsigned.exe")
		file := filepath.Join(dir, "overlay.json")
		write(file, overlay)
		cmd := exec.Command("go", "build", "-trimpath", "-tags", "desktop,production", "-overlay", file, "-ldflags", flags, "-o", target, ".")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		must(cmd.Run())
		signed := filepath.Join(dir, "UNBLOCK.exe")
		must(signing.Sign(context.Background(), target, signed, k, c))
		fmt.Println("Signed and verified test build", v)
	}
	data, err := os.ReadFile(filepath.Join(out, "0.0.2", "UNBLOCK.exe"))
	must(err)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, err := z.Create("UNBLOCK.exe")
	must(err)
	_, err = w.Write(data)
	must(err)
	must(z.Close())
	signed, err := updater.Sign("0.0.2", buf.Bytes(), sk)
	must(err)
	write(filepath.Join(out, updater.Asset), buf.Bytes())
	write(filepath.Join(out, updater.Metadata), signed)
}
