package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	RouterID    string `json:"router_id,omitempty"`
	Remember    bool   `json:"remember,omitempty"`
	Name        string `json:"name,omitempty"`
	UseLegacy   bool   `json:"use_legacy,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Fingerprint string `json:"fingerprint"`
	LegacyRSA   bool   `json:"legacyRSA"`
}

type ExecResult struct {
	Stdout   string
	ExitCode int
}

type Client struct {
	client      *ssh.Client
	Fingerprint string
	LegacyRSA   bool
}

func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if !validFingerprint(cfg.Fingerprint) {
		return nil, errors.New("введите проверенный отпечаток ключа SSH в формате SHA256")
	}
	return dial(ctx, cfg, cfg.LegacyRSA, func(fingerprint string, _ bool) error {
		if fingerprint != cfg.Fingerprint {
			return errors.New("отпечаток ключа SSH не совпал")
		}
		return nil
	})
}

func validFingerprint(value string) bool {
	digest, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(value, "SHA256:"))
	return err == nil && len(digest) == 32 && strings.HasPrefix(value, "SHA256:")
}

func localHost(host string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(host)
	return ip, err == nil && ip.Is4() && (ip.IsPrivate() || ip.IsLoopback())
}

func dial(ctx context.Context, cfg Config, legacy bool, verify func(string, bool) error) (*Client, error) {
	ip, local := localHost(cfg.Host)
	if !local || cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("требуется частный IPv4-адрес роутера и допустимый порт SSH")
	}
	if cfg.Username == "" || len(cfg.Username) > 64 || cfg.Password == "" || len(cfg.Password) > 4096 {
		return nil, errors.New("введите логин и пароль SSH")
	}
	var fingerprint string
	var keyErr error
	c := &ssh.ClientConfig{
		User: cfg.Username,
		Auth: []ssh.AuthMethod{ssh.Password(cfg.Password)},
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
		},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			keyErr = verify(fingerprint, legacy)
			return keyErr
		},
	}
	if legacy {
		c.HostKeyAlgorithms = []string{ssh.KeyAlgoRSA}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(cfg.Port))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TCP: %w", err)
	}
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, c)
	if !stop() || err != nil {
		raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if keyErr != nil {
			return nil, keyErr
		}
		var negotiation *ssh.AlgorithmNegotiationError
		if errors.As(err, &negotiation) {
			return nil, negotiation
		}
		// Server-provided authentication text is intentionally omitted.
		return nil, errors.New("вход по SSH отклонён. Проверьте отпечаток, алгоритм и учётные данные")
	}
	_ = raw.SetDeadline(time.Time{})
	return &Client{client: ssh.NewClient(conn, chans, reqs), Fingerprint: fingerprint, LegacyRSA: legacy}, nil
}

func (c *Client) Close() error { return c.client.Close() }

// Run uses a bounded session. On cancellation the connection is closed, including
// a channel-open request to a server that has stopped responding.
func (c *Client) Run(ctx context.Context, cmd string, stdin io.Reader) (*ExecResult, error) {
	return c.run(ctx, cmd, stdin, 1<<20)
}

func (c *Client) run(ctx context.Context, cmd string, stdin io.Reader, limit int) (*ExecResult, error) {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	session, err := c.client.NewSession()
	if err != nil {
		return nil, errors.New("не удалось открыть канал SSH")
	}
	defer session.Close()
	session.Stdin = stdin
	stdout := limitedBuffer{limit: limit}
	session.Stdout = &stdout
	session.Stderr = io.Discard
	err = session.Run(cmd)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if stdout.overflow {
		return nil, errors.New("ответ SSH превысил лимит")
	}
	code := 0
	if err != nil {
		var exit *ssh.ExitError
		if !errors.As(err, &exit) {
			return nil, errors.New("сессия SSH прервана")
		}
		code = exit.ExitStatus()
	}
	return &ExecResult{Stdout: stdout.buffer.String(), ExitCode: code}, nil
}

type limitedBuffer struct {
	buffer   bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := min(len(p), b.limit-b.buffer.Len())
	b.buffer.Write(p[:n])
	b.overflow = b.overflow || n != len(p)
	return len(p), nil
}

func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
