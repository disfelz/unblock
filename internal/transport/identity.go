package transport

import (
	"context"
	"errors"
	"os"
	"slices"

	"golang.org/x/crypto/ssh"
)

func ValidIdentity(c Config) bool {
	_, ok := localHost(c.Host)
	return ok && c.Port >= 1 && c.Port <= 65535 && validFingerprint(c.Fingerprint)
}

// ObserveKey always aborts the handshake at host-key verification, before authentication.
func ObserveKey(ctx context.Context, c Config) (string, error) {
	c.Password = "unused"
	var key string
	verify := func(fp string, _ bool) error {
		key = fp
		return errors.New("остановка до авторизации")
	}
	_, err := dial(ctx, c, c.LegacyRSA, verify)
	var negotiation *ssh.AlgorithmNegotiationError
	if !c.LegacyRSA && errors.As(err, &negotiation) && negotiation.What == "host key" && slices.Contains(negotiation.RequestedAlgorithms, ssh.KeyAlgoRSA) {
		return "", errors.New("роутер предлагает устаревший ssh-rsa. Сверьте ключ и явно выберите этот режим")
	}
	if key != "" {
		return key, nil
	}
	return "", err
}

func LockCatalog(f *os.File) (bool, error) { return tryTrustLock(f) }
func ProtectCatalog(path string) error     { return protectTrustFile(path) }
