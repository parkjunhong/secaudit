// =======================================
// @author : parkjunhong77@gmail.com
// @title : 6종 다중 포맷 보고서 Exporter 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/risk"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func sampleReport(t *testing.T) *audit.AuditReport {
	t.Helper()
	rep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:       "20261217-143000-abcd1234",
			SchemaVersion:  audit.SchemaVersion,
			ToolVersion:    "v1.0.0",
			ScannedAt:      time.Date(2026, 12, 17, 5, 30, 0, 0, time.UTC),
			Hostname:       "prod-web-01",
			Mode:           "online",
			ScanType:       "targeted",
			TargetPackages: []string{"openssl"},
			OSSNumbers:     []string{"USN-6900-1"},
			OSInfo: sysenv.OSInfo{
				OSType:   "debian",
				PkgMgr:   "dpkg",
				OSDesc:   "Ubuntu 24.04.1 LTS",
				Kernel:   "Linux 6.8.0-51-generic x86_64",
				Arch:     "amd64",
				Hostname: "prod-web-01",
				Operator: "auditor",
			},
		},
		Packages: []sysenv.PackageInfo{
			{Name: "openssl", Version: "3.0.13-0ubuntu3.1", Arch: "amd64", Installed: true},
		},
		Findings: []audit.Finding{
			{
				Module:           "patch",
				Advisory:         "USN-6900-1",
				TitleShort:       "OpenSSL <script>alert(1)</script> vuln",
				TitleFull:        "OpenSSL <script>alert(1)</script> vulnerability",
				Status:           advisory.StatusActionRequired,
				StatusText:       "업데이트 가능 (Available - 패치 미적용)",
				Severity:         advisory.SeverityHigh,
				CVSS:             7.5,
				Package:          "openssl",
				InstalledVersion: "3.0.13-0ubuntu3.1",
				FixedVersion:     "3.0.13-0ubuntu3.2",
				CVEs:             []string{"CVE-2024-5535"},
				Sources:          []string{"Canonical 보안 API"},
				Remediation:      "sudo apt-get update && sudo apt-get install --only-upgrade openssl",
				Risk: &risk.Info{
					KEV:            true,
					EPSS:           0.91,
					RuntimeExposed: true,
					EffectiveScore: 100.0,
					Priority:       "P0",
				},
			},
		},
		ChangelogEvidence: []audit.ChangelogEvidence{
			{Package: "openssl", Found: false},
		},
	}
	if err := rep.SealIntegrity(); err != nil {
		t.Fatalf("SealIntegrity: %v", err)
	}
	return rep
}

func TestExportAllFormats(t *testing.T) {
	rep := sampleReport(t)

	// 1) TXT SummaryFirst 순서 검증 (요약이 상세보다 먼저 등장 + ANSI 제거)
	var txtBuf bytes.Buffer
	if err := Export(&txtBuf, rep, "txt", ExportOptions{SummaryFirst: true}); err != nil {
		t.Fatalf("export txt: %v", err)
	}
	txt := txtBuf.String()
	idxSum := strings.Index(txt, "시스템 취약점 패치 요약 정보")
	idxDetail := strings.Index(txt, "OS 보안 권고사항(OSS Number) 분석")
	if idxSum < 0 || idxDetail < 0 || idxSum > idxDetail {
		t.Fatalf("expected summary before detail in SummaryFirst txt (sum=%d, detail=%d)", idxSum, idxDetail)
	}
	if strings.Contains(txt, "\033[") {
		t.Error("expected ANSI escape codes stripped in SummaryFirst txt")
	}

	// 2) JSON 왕복 파싱 및 무결성 검증
	var jsonBuf bytes.Buffer
	if err := Export(&jsonBuf, rep, "json", ExportOptions{}); err != nil {
		t.Fatalf("export json: %v", err)
	}
	var decoded audit.AuditReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if ok, err := decoded.VerifyIntegrity(); err != nil || !ok {
		t.Fatalf("decoded integrity = (%v, %v), want (true, nil)", ok, err)
	}

	// 3) HTML XSS 이스케이프 검증
	var htmlBuf bytes.Buffer
	if err := Export(&htmlBuf, rep, "html", ExportOptions{}); err != nil {
		t.Fatalf("export html: %v", err)
	}
	if strings.Contains(htmlBuf.String(), "<script>alert(1)</script>") {
		t.Fatal("HTML output did not escape script tag")
	}

	// 4) Markdown / CSV / SARIF
	for _, fmtName := range []string{"md", "csv", "sarif"} {
		var buf bytes.Buffer
		if err := Export(&buf, rep, fmtName, ExportOptions{}); err != nil {
			t.Fatalf("export %s: %v", fmtName, err)
		}
		if buf.Len() == 0 {
			t.Errorf("empty output for format %s", fmtName)
		}
		if !strings.Contains(buf.String(), "KEV") && fmtName != "sarif" {
			t.Errorf("expected KEV badge/column in %s output", fmtName)
		}
		if fmtName == "sarif" && !strings.Contains(buf.String(), `"effective_score": 100`) {
			t.Errorf("expected effective_score in sarif output")
		}
	}
	if !strings.Contains(htmlBuf.String(), "KEV") || !strings.Contains(txt, "[KEV]") {
		t.Errorf("expected [KEV] badge in html and txt outputs")
	}
}
