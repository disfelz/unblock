// Package signing is used only by the release tools and isolated tests.
// No private key is ever linked into the GUI or the CLI.
package signing

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"time"

	"github.com/disfelz/unblock/internal/releaseauth"
	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/certloader"
)

func Issue(name string) (*rsa.PrivateKey, *x509.Certificate, error) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	t := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(3, 0, 0),
		SignatureAlgorithm: x509.SHA256WithRSA, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return k, cert, err
}

func Sign(ctx context.Context, src, dst string, k *rsa.PrivateKey, c *x509.Certificate) error {
	if src == dst || c == nil || k == nil || !k.PublicKey.Equal(c.PublicKey) {
		return errors.New("signing identity mismatch")
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	pd, err := authenticode.DigestPE(f, crypto.SHA256, false)
	if err != nil {
		return err
	}
	patch, _, err := pd.Sign(ctx, &certloader.Certificate{Leaf: c, PrivateKey: k}, &authenticode.OpusParams{Description: "UNBLOCK", URL: "https://github.com/disfelz/unblock"})
	if err != nil {
		return err
	}
	if err = patch.Apply(f, dst); err != nil {
		return err
	}
	return releaseauth.Verify(dst, releaseauth.Fingerprint(c))
}
