package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{"": "''", "a b": "'a b'", "a'b": "'a'\"'\"'b'", "$(echo x)": "'$(echo x)'"} {
		if got := ShellQuote(in); got != want {
			t.Errorf("%q => %q; want %q", in, got, want)
		}
	}
}

func TestPinnedSSHAndBoundedSession(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{}
	var auth atomic.Int32
	server.PasswordCallback = func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		auth.Add(1)
		if c.User() != "tester" || string(p) != "fixture-password" {
			return nil, errors.New("rejected")
		}
		return nil, nil
	}
	server.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, chans, reqs, err := ssh.NewServerConn(conn, server)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for incoming := range chans {
					ch, requests, err := incoming.Accept()
					if err != nil {
						return
					}
					go func() {
						defer ch.Close()
						for req := range requests {
							var cmd struct{ Value string }
							if req.Type != "exec" || ssh.Unmarshal(req.Payload, &cmd) != nil || cmd.Value != "sh -s" {
								req.Reply(false, nil)
								continue
							}
							req.Reply(true, nil)
							data, err := io.ReadAll(ch)
							if err != nil {
								return
							}
							switch string(data) {
							case "hang":
								<-requests
							case "large":
								io.WriteString(ch, strings.Repeat("x", (1<<20)+1))
							default:
								ch.Write(data)
							}
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}()
				}
			}()
		}
	}()
	defer func() { listener.Close(); <-stopped }()
	cfg := Config{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Username: "tester", Password: "fixture-password", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if key, err := ObserveKey(ctx, cfg); err != nil || key != ssh.FingerprintSHA256(signer.PublicKey()) || auth.Load() != 0 {
		t.Fatal("host key observation authenticated or returned wrong key")
	}
	if bad, err := Dial(ctx, cfg); err == nil {
		bad.Close()
		t.Fatal("accepted wrong key")
	}
	if auth.Load() != 0 {
		t.Fatal("auth attempted before validating host key")
	}
	cfg.Fingerprint = ssh.FingerprintSHA256(signer.PublicKey())
	c, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	res, err := c.Run(ctx, "sh -s", strings.NewReader("read-only probe"))
	if err != nil || res.ExitCode != 0 || res.Stdout != "read-only probe" {
		t.Fatalf("probe result: %+v %v", res, err)
	}
	if _, err := c.Run(ctx, "sh -s", strings.NewReader("large")); err == nil {
		t.Fatal("unbounded output accepted")
	}
	short, done := context.WithTimeout(ctx, 150*time.Millisecond)
	defer done()
	if _, err := c.Run(short, "sh -s", strings.NewReader("hang")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancellation: %v", err)
	}
}
