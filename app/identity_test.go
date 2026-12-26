package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
	"golang.org/x/crypto/ssh"
)

// A different device at the same address must not be sent the saved password,
// even when the changed key is explicitly acknowledged in the bridge.
func TestInspectChangedHostNoPassword(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	server := ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		attempts.Add(1)
		return nil, errors.New("rejected")
	}}
	server.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			_, _, _, _ = ssh.NewServerConn(conn, &server)
			conn.Close()
		}
	}()
	defer func() { listener.Close(); <-stopped }()
	a := fixture(t)
	cfg := transport.Config{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Username: "root", Fingerprint: "SHA256:" + strings.Repeat("A", 43), Password: "synthetic-pass", Remember: true}
	if err = a.library.saveInspection(cfg, &orchestrator.InspectionResult{Passport: &probe.DevicePassport{IsRoot: true}}); err != nil {
		t.Fatal(err)
	}
	view, err := a.Library()
	if err != nil || !view.Routers[0].Remembered {
		t.Fatal("missing saved password", err)
	}
	connection := view.Routers[0].config()
	res, err := a.InspectRouter(connection, nil)
	if err != nil || res.HostKeyChanged == nil || res.HostKeyChanged.NewFingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatal("expected changed key", err)
	}
	if _, err = a.InspectRouter(connection, res.HostKeyChanged); err == nil {
		t.Fatal("accepted change without fresh password")
	}
	stale := *res.HostKeyChanged
	stale.NewFingerprint = cfg.Fingerprint
	connection.Password = "fresh-test"
	if _, err = a.InspectRouter(connection, &stale); err == nil {
		t.Fatal("accepted stale confirmation")
	}
	if attempts.Load() != 0 {
		t.Fatal("authentication attempted before key was confirmed")
	}
}
