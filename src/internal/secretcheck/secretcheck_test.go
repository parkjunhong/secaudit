// =======================================
// @author : parkjunhong77@gmail.com
// @title : 시크릿 노출 점검기 및 절대 마스킹 검증 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package secretcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanContentMaskedNeverLeaksRawSecret(t *testing.T) {
	rawAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	rawGH := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	content := "AWS_KEY=" + rawAWS + "\nGH_TOKEN=" + rawGH + "\n"

	findings := ScanContentMasked("/app/.env", content)
	if len(findings) != 2 {
		t.Fatalf("expected 2 secret findings, got %d (%+v)", len(findings), findings)
	}
	for _, f := range findings {
		if strings.Contains(f.Detail, rawAWS) || strings.Contains(f.Detail, rawGH) {
			t.Fatalf("SECURITY VIOLATION: raw secret leaked in finding detail: %q", f.Detail)
		}
	}
}

func TestScanDirsDetectsWorldReadableKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := ScanDirs([]string{dir})
	if len(findings) < 2 {
		t.Fatalf("expected permission + unencrypted private key findings, got %+v", findings)
	}
}
