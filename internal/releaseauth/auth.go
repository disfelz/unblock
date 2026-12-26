// Package releaseauth verifies Authenticode using a private, application-only
// publisher policy. It never writes to the user's or machine's trust stores.
package releaseauth

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"debug/pe"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/x509tools"
)

var errPublisher = errors.New("подпись Authenticode или сертификат издателя UNBLOCK не прошли проверку")

func Fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

func ValidPins(pins string) bool {
	for _, v := range strings.Split(pins, ",") {
		raw, err := hex.DecodeString(v)
		if err != nil || len(raw) != sha256.Size || v != strings.ToLower(v) {
			return false
		}
	}
	return true
}

func allowedCert(cert *x509.Certificate, pins string, now time.Time) bool {
	if cert == nil || !ValidPins(pins) || cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning ||
		len(cert.UnknownExtKeyUsage) != 0 || len(cert.UnhandledCriticalExtensions) != 0 ||
		now.Before(cert.NotBefore) || now.After(cert.NotAfter) || cert.SignatureAlgorithm != x509.SHA256WithRSA {
		return false
	}
	r, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || r.N.BitLen() < 3072 || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return false
	}
	for _, pin := range strings.Split(pins, ",") {
		if Fingerprint(cert) == pin {
			return true
		}
	}
	return false
}

// Verify requires both an intact signed PE digest and the exact code-signing
// certificate compiled into the app. A certificate in the download cannot
// establish its own trust. Overlapping pins are only for planned rotation.
func Verify(path, pins string) error {
	if !ValidPins(pins) {
		return errPublisher
	}
	f, err := os.Open(path)
	if err != nil {
		return errPublisher
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
		return errPublisher
	}
	exe, err := pe.NewFile(f)
	if err != nil || exe.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return errPublisher
	}
	header, ok := exe.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || header.NumberOfRvaAndSizes <= pe.IMAGE_DIRECTORY_ENTRY_SECURITY {
		return errPublisher
	}
	certDir := header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
	if certDir.Size < 8 || certDir.Size > 1<<20 || int64(certDir.VirtualAddress)+int64(certDir.Size) != st.Size() {
		return errPublisher
	}
	sigs, err := authenticode.VerifyPE(f, false)
	if err != nil || len(sigs) != 1 {
		return errPublisher
	}
	sig := sigs[0]
	if sig.SignerInfo == nil || sig.CertError != nil || sig.ImageHashFunc != crypto.SHA256 ||
		!allowedCert(sig.Certificate, pins, time.Now()) {
		return errPublisher
	}
	h, err := x509tools.PkixDigestToHashE(sig.SignerInfo.DigestAlgorithm)
	if err != nil || h != crypto.SHA256 {
		return errPublisher
	}
	return nil
}
