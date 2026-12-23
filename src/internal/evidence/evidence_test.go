// =======================================
// @author : parkjunhong77@gmail.com
// @title : Ed25519 증적 서명 및 통합 감사 번들 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package evidence

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func sampleAuditReport() *audit.AuditReport {
	return &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:      "20261223-120000-aabbccdd",
			SchemaVersion: audit.SchemaVersion,
			ToolVersion:   "v1.2.0",
			ScannedAt:     time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC),
			Hostname:      "srv-prod-01",
			OSInfo:        sysenv.OSInfo{OSDesc: "Ubuntu 24.04", PkgMgr: "dpkg"},
			Mode:          "online",
			ScanType:      "full-scan",
		},
		Findings: []audit.Finding{
			{
				Module:     "patch",
				Advisory:   "USN-6900-1",
				TitleShort: "OpenSSL vuln",
				TitleFull:  "OpenSSL vuln",
				Status:     advisory.StatusActionRequired,
				StatusText: "조치 필요",
				Severity:   advisory.SeverityCritical,
				Package:    "openssl",
			},
		},
		ChangelogEvidence: []audit.ChangelogEvidence{
			{Package: "openssl", Found: true, Blocks: []string{"openssl (3.0.13) CVE-2024-5535"}},
		},
	}
}

func TestKeyGenSignVerifyAndTamperDetection(t *testing.T) {
	tmp := t.TempDir()
	privPath := filepath.Join(tmp, "audit.key")
	pubPath, keyID, err := GenerateKeyPair(privPath)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if len(keyID) != 16 {
		t.Fatalf("unexpected keyID length: %q", keyID)
	}
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected private key mode 0600, got %o", info.Mode().Perm())
	}

	rep := sampleAuditReport()
	if _, err := SignReport(rep, privPath); err != nil {
		t.Fatalf("SignReport failed: %v", err)
	}
	if err := VerifyReport(rep, pubPath, ""); err != nil {
		t.Fatalf("VerifyReport failed on clean report: %v", err)
	}

	// 1바이트 변조 시 실패 검증
	rep.Findings[0].TitleShort = "OpenSSL vulX"
	if err := VerifyReport(rep, pubPath, ""); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on tampered report, got %v", err)
	}
}

func TestBundleEvidenceContents(t *testing.T) {
	tmp := t.TempDir()
	privPath := filepath.Join(tmp, "audit.key")
	if _, _, err := GenerateKeyPair(privPath); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(tmp, "evidence.tar.gz")
	sum, err := BundleEvidence(bundlePath, sampleAuditReport(), privPath)
	if err != nil || len(sum) != 64 {
		t.Fatalf("BundleEvidence failed: sum=%s err=%v", sum, err)
	}

	f, err := os.Open(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	gzr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gzr)
	found := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		found[hdr.Name] = true
	}
	if err := gzr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	for _, req := range []string{"report.json", "report.html", "report.csv", "report.txt", "report.json.sig", "SHA256SUMS", "changelogs/openssl.txt"} {
		if !found[req] {
			t.Errorf("bundle missing required entry: %s (got %v)", req, found)
		}
	}
}
