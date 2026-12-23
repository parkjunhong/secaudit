// =======================================
// @author : parkjunhong77@gmail.com
// @title : TLS / X.509 인증서 보안 점검기 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package certcheck

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func makeTestCertPEM(t *testing.T, bits int, notAfter time.Time, isCA bool) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test.local"},
		NotBefore:             notAfter.Add(-365 * 24 * time.Hour),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestInspectPEMDetectsExpiredAndWeakKey(t *testing.T) {
	now := time.Now().UTC()
	pemExpired := makeTestCertPEM(t, 1024, now.Add(-24*time.Hour), false)
	issues := InspectPEM("/etc/ssl/test.pem", pemExpired, now)

	kinds := make(map[string]bool)
	for _, is := range issues {
		kinds[is.Kind] = true
	}
	if !kinds["expired"] || !kinds["weak_key"] || !kinds["self_signed"] {
		t.Fatalf("expected expired, weak_key, self_signed; got %+v", issues)
	}
}

func TestInspectPEMValid2048CA(t *testing.T) {
	now := time.Now().UTC()
	pemValid := makeTestCertPEM(t, 2048, now.Add(180*24*time.Hour), true)
	issues := InspectPEM("/etc/ssl/ca.pem", pemValid, now)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues for valid 2048-bit CA cert, got %+v", issues)
	}
}
