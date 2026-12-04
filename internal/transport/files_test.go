package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestFilesOverLoopbackSSH(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX test shell unavailable")
	}
	local := t.TempDir()
	remote := filepath.ToSlash(local)
	if runtime.GOOS == "windows" {
		remote = "/" + strings.ToLower(remote[:1]) + remote[2:]
	}
	cfg := startFileFixture(t, shell)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	c, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	data := bytes.Repeat([]byte{0, 255, '\n', 'a'}, 40000)
	var increments []int64
	if err := c.WriteFile(ctx, remote+"/a'b", data, "0600", func(n, total int64) {
		if total != int64(len(data)) {
			t.Errorf("progress total: %d", total)
		}
		increments = append(increments, n)
	}); err != nil {
		t.Fatal(err)
	}
	if len(increments) < 2 || increments[len(increments)-1] != int64(len(data)) {
		t.Fatal("missing progress")
	}
	got, err := c.ReadFile(ctx, remote+"/a'b", len(data))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("roundtrip: %v", err)
	}
	if _, err := c.ReadFile(ctx, remote+"/a'b", 23); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("limit: %v", err)
	}
	if _, err := c.ReadFile(ctx, remote+"/missing", 23); !errors.Is(err, ErrFileMissing) {
		t.Fatalf("missing: %v", err)
	}
	if err := c.WriteFile(ctx, remote+"/tampered", data, "0600", nil); err == nil || !strings.Contains(err.Error(), "код 57") {
		t.Fatalf("corrupt digest accepted or misclassified: %v", err)
	}
	if _, err := os.Stat(filepath.Join(local, "tampered")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("bad file published")
	}
	if err := c.WriteFile(ctx, remote+"/fallback", data, "0600", nil); err != nil {
		t.Fatal(err)
	}
	lease := filepath.Join(local, "lease")
	if err := os.Mkdir(lease, 0700); err != nil {
		t.Fatal(err)
	}
	marker := []byte(`{"nonce":"fixture"}`)
	if err := os.WriteFile(filepath.Join(lease, "lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lease, "owner.json"), marker, 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteOwnedFile(ctx, remote+"/owned", data, "0700", nil, remote+"/lease", marker); err != nil {
		t.Fatalf("BusyBox-style owned upload: %v", err)
	}
	if err := c.WriteOwnedFile(ctx, remote+"/not-owned", data, "0700", nil, remote+"/lease", []byte("different-owner")); err == nil || !strings.Contains(err.Error(), "код 53") {
		t.Fatalf("owner mismatch was not classified: %v", err)
	}
	if err := c.WriteOwnedFile(ctx, remote+"/no-lock", data, "0700", nil, remote+"/missing-lease", marker); err == nil || !strings.Contains(err.Error(), "код 51") {
		t.Fatalf("missing lock was not classified: %v", err)
	}
	if _, err := os.Stat(filepath.Join(local, "not-owned")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("file written without matching ownership")
	}
	cancelled, stop := context.WithCancel(ctx)
	defer stop()
	if err := c.WriteFile(cancelled, remote+"/cancelled", bytes.Repeat(data, 80), "0600", func(int64, int64) { stop() }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		temp, err := filepath.Glob(filepath.Join(local, "*.tmp.*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(temp) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("remote session did not clean temporary file")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(local, "cancelled")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled file published")
	}
}

func startFileFixture(t *testing.T, shell string) Config {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	setup := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	setup.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_, channels, requests, err := ssh.NewServerConn(raw, setup)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					channel, requests, err := incoming.Accept()
					if err != nil {
						return
					}
					go serveFileFixture(shell, channel, requests)
				}
			}()
		}
	}()
	return Config{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Username: "fixture", Password: "fixture-only", Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
}

func serveFileFixture(shell string, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	for request := range requests {
		var command struct{ Value string }
		if request.Type != "exec" || ssh.Unmarshal(request.Payload, &command) != nil {
			request.Reply(false, nil)
			continue
		}
		request.Reply(true, nil)
		code := 0
		if strings.Contains(command.Value, "/lease/lock'") {
			// Emulate the applet's short flags and check an open fd is passed.
			command.Value = "flock() { [ \"$*\" = '-n -x 9' ] && : <&9; };\n" + command.Value
		}
		if strings.Contains(command.Value, "/tampered'") {
			command.Value = "sha256sum() { printf '0000  -\\n'; };\n" + command.Value
		}
		if strings.Contains(command.Value, "/fallback'") {
			command.Value = "command() { return 1; };\n" + command.Value
		}
		proc := exec.Command(shell, "-c", command.Value)
		proc.Stdin = ch
		proc.Stdout = ch
		proc.Stderr = io.Discard
		if err := proc.Run(); err != nil {
			code = 1
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() > 0 {
				code = exit.ExitCode()
			}
		}
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
		return
	}
}
