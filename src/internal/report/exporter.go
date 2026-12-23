// =======================================
// @author : parkjunhong77@gmail.com
// @title : 다중 포맷 보안 감사 보고서 Exporter (TXT/JSON/HTML/Markdown/CSV/SARIF)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package report는 AuditReport를 6종 표준 포맷(TXT 요약우선, JSON, 단일 자립형 HTML,
// Markdown, Excel 호환 CSV, SARIF 2.1.0) 및 시점 비교 Diff 텍스트로 렌더링·저장합니다.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/notify"
	"github.com/parkjunhong/secaudit/src/internal/sbom"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.5"

var (
	ansiRe       = regexp.MustCompile(`\x1b\[[0-9;]*[mK]`)
	stepPrefixRe = regexp.MustCompile(`(?m)^ \[([0-9]+단계)\] `)
)

// ExportOptions는 보고서 출력 세부 옵션입니다.
type ExportOptions struct {
	UseColor     bool
	Verbose      bool
	SummaryFirst bool // TXT 파일 저장 시 기존 patch-info 호환 요약 우선 순서(1 -> 4 -> 3 -> 2)
}

// DetectFormatFromPath는 파일 확장자에서 출력 포맷을 추론합니다.
func DetectFormatFromPath(path string) string {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".json":
		return "json"
	case ".html", ".htm":
		return "html"
	case ".md", ".markdown":
		return "md"
	case ".csv":
		return "csv"
	case ".sarif":
		return "sarif"
	case ".prom":
		return "prom"
	case ".txt", ".log":
		return "txt"
	default:
		return ""
	}
}

// ExportToFile은 지정 포맷으로 감사 보고서를 파일에 저장합니다.
func ExportToFile(path string, rep *audit.AuditReport, format string, opts ExportOptions) error {
	if format == "" {
		format = DetectFormatFromPath(path)
		if format == "" {
			format = "txt"
		}
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	var buf bytes.Buffer
	fileOpts := opts
	fileOpts.UseColor = false
	if format == "txt" {
		fileOpts.SummaryFirst = true
	}
	if err := Export(&buf, rep, format, fileOpts); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// Export는 지정한 포맷(txt|json|html|md|csv|sarif)으로 보고서를 w에 출력합니다.
func Export(w io.Writer, rep *audit.AuditReport, format string, opts ExportOptions) error {
	if rep == nil {
		return fmt.Errorf("보고서가 비어 있습니다")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "txt", "text":
		return exportTXT(w, rep, opts)
	case "json":
		return exportJSON(w, rep)
	case "html", "htm":
		return exportHTML(w, rep)
	case "md", "markdown":
		return exportMarkdown(w, rep)
	case "csv":
		return exportCSV(w, rep)
	case "sarif":
		return exportSARIF(w, rep)
	case "cyclonedx", "cdx":
		return sbom.WriteCycloneDX(w, sbom.Input{
			ReportID: rep.Metadata.ReportID, Hostname: rep.Metadata.Hostname,
			ToolVersion: rep.Metadata.ToolVersion, Timestamp: rep.Metadata.ScannedAt,
			OSInfo: rep.Metadata.OSInfo, Packages: rep.Packages,
		})
	case "spdx":
		return sbom.WriteSPDX(w, sbom.Input{
			ReportID: rep.Metadata.ReportID, Hostname: rep.Metadata.Hostname,
			ToolVersion: rep.Metadata.ToolVersion, Timestamp: rep.Metadata.ScannedAt,
			OSInfo: rep.Metadata.OSInfo, Packages: rep.Packages,
		})
	case "prom", "prometheus":
		return notify.WritePrometheus(w, rep)
	default:
		return fmt.Errorf("지원되지 않는 출력 포맷입니다: %s", format)
	}
}

// --- 1) TXT Exporter (기존 patch-info 콘솔 및 요약 우선 보고서 100% 호환) ---

func exportTXT(w io.Writer, rep *audit.AuditReport, opts ExportOptions) error {
	c := func(code, text string) string {
		if !opts.UseColor {
			return text
		}
		return code + text + "\033[0m"
	}

	modeStr := "온라인 (공식 보안 API 및 원격 저장소 우선)"
	if rep.Metadata.Mode == "offline" {
		modeStr = "오프라인 (로컬 전용)"
	}

	var hdr strings.Builder
	hdr.WriteString("================================================================================\n")
	hdr.WriteString(" 🛡️  시스템 패키지 및 OS 보안 권고 감사 보고서 (secaudit)\n")
	fmt.Fprintf(&hdr, "    - 호스트: %s | 점검 시각: %s\n", rep.Metadata.Hostname, rep.Metadata.ScannedAt.Local().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&hdr, "    - 시스템: %s (패키지 백엔드: %s)\n", rep.Metadata.OSInfo.OSDesc, rep.Metadata.OSInfo.PkgMgr)
	fmt.Fprintf(&hdr, "    - 커널  : %s\n", rep.Metadata.OSInfo.Kernel)
	if len(rep.Metadata.TargetPackages) > 0 {
		fmt.Fprintf(&hdr, "    - 대상 패키지: %s\n", strings.Join(rep.Metadata.TargetPackages, " "))
	}
	if len(rep.Metadata.OSSNumbers) > 0 {
		fmt.Fprintf(&hdr, "    - OS 보안 권고사항(OSS): %s\n", strings.Join(rep.Metadata.OSSNumbers, " "))
	}
	fmt.Fprintf(&hdr, "    - 조회 모드: %s (유형: %s)\n", modeStr, rep.Metadata.ScanType)
	if rep.Metadata.OfflineDB != nil && rep.Metadata.OfflineDB.Available {
		dbLine := fmt.Sprintf("사용 중 (경과 %d일, KEV %d건 / EPSS %d건)", rep.Metadata.OfflineDB.AgeDays, rep.Metadata.OfflineDB.KEVCount, rep.Metadata.OfflineDB.EPSSCount)
		if rep.Metadata.OfflineDB.Stale {
			dbLine += " [⚠️ 갱신 권장]"
		}
		fmt.Fprintf(&hdr, "    - 오프라인 DB: %s\n", dbLine)
	}
	if rep.RestartStatus != nil {
		fmt.Fprintf(&hdr, "    - 런타임 재시작: 커널 재부팅=%t / 미재시작 프로세스=%d개\n", rep.RestartStatus.Kernel.RebootRequired, len(rep.RestartStatus.Processes))
	}
	if rep.Integrity.SHA256 != "" {
		fmt.Fprintf(&hdr, "    - 무결성(SHA-256): %s\n", rep.Integrity.SHA256)
	}
	if rep.Integrity.Signature != "" {
		fmt.Fprintf(&hdr, "    - 서명(Ed25519): KeyID=%s (%s)\n", rep.Integrity.KeyID, rep.Integrity.SignedAt)
	}
	if rep.PolicyResult != nil {
		pState := "PASS"
		if !rep.PolicyResult.Passed {
			pState = fmt.Sprintf("FAIL (%d건 위반)", len(rep.PolicyResult.Violations))
		}
		fmt.Fprintf(&hdr, "    - 정책 평가: %s (환경: %s, 적용 Waiver: %d, 만료: %d)\n",
			pState, valueOrDash(rep.PolicyResult.Environment), rep.PolicyResult.AppliedWaivers, rep.PolicyResult.ExpiredWaivers)
	}
	if rep.ComplianceSummary != nil {
		cs := rep.ComplianceSummary
		fmt.Fprintf(&hdr, "    - 컴플라이언스: %.1f점 (등급: %s) | 양호 %d · 취약 %d · 권한필요 %d\n",
			cs.OverallScore, cs.Grade, cs.Passed, cs.Failed, cs.PermissionSkipped)
	}
	hdr.WriteString("================================================================================\n\n")

	// [1단계] 패키지 설치 상태 검사 (타깃 패키지 지정 시)
	var step1 strings.Builder
	if len(rep.Metadata.TargetPackages) > 0 && len(rep.Packages) > 0 {
		step1.WriteString(formatStepHeader("[1단계] 시스템 패키지 설치 상태 검사"))
		instCnt, missCnt := 0, 0
		for _, p := range rep.Packages {
			if p.Installed {
				instCnt++
				archPart := ""
				if p.Arch != "" {
					archPart = fmt.Sprintf(" (%-6s)", p.Arch)
				}
				fmt.Fprintf(&step1, "  📦 %-20s : 버전 %-20s%s | %s\n", p.Name, p.Version, archPart, c("\033[1;32m", "[설치됨]"))
			} else {
				missCnt++
				fmt.Fprintf(&step1, "  📦 %-20s : %s\n", p.Name, c("\033[1;33m", "[미설치 (Not Installed)]"))
			}
		}
		fmt.Fprintf(&step1, "  * 검사 결과: 총 %d개 요청 패키지 중 %d개 설치됨, %d개 미설치\n\n", len(rep.Packages), instCnt, missCnt)
	}

	// [2단계] 취약점별 상세 분석 결과
	var step2 strings.Builder
	if len(rep.Findings) > 0 {
		step2.WriteString(formatStepHeader("[2단계] OS 보안 권고사항(OSS Number) 분석 및 연관 CVE 자동 추출"))
		step2.WriteString("\n" + formatSubHeader(" 🔎 취약점별 분석 결과 입니다."))
		for _, f := range rep.Findings {
			title := f.TitleShort
			if opts.SummaryFirst && f.TitleFull != "" {
				title = f.TitleFull
			}
			emoji := advisory.StatusEmoji(f.Status)
			fmt.Fprintf(&step2, "  📢 %s [%s] %s\n", c("\033[1;36m", "["+f.Advisory+"]"), emoji, title)

			stColor := ""
			if f.Status == advisory.StatusResolved {
				stColor = "\033[1;32m"
			} else if f.Status == advisory.StatusActionRequired {
				stColor = "\033[1;31m"
			}
			if stColor != "" {
				fmt.Fprintf(&step2, "    - 시스템 상태: %s\n", c(stColor, f.StatusText))
			} else {
				fmt.Fprintf(&step2, "    - 시스템 상태: %s\n", f.StatusText)
			}
			if f.Severity != "" && f.Severity != advisory.SeverityUnknown {
				if f.CVSS > 0 {
					fmt.Fprintf(&step2, "    - 심각도     : %s (CVSS %.1f)\n", strings.ToUpper(string(f.Severity)), f.CVSS)
				} else {
					fmt.Fprintf(&step2, "    - 심각도     : %s\n", strings.ToUpper(string(f.Severity)))
				}
			}
			if f.Risk != nil {
				kevTag := ""
				if f.Risk.KEV {
					kevTag = " " + c("\033[1;31m", "[KEV]")
				}
				fmt.Fprintf(&step2, "    - 실효 위험  : %s (%.1f점, EPSS %.2f)%s\n", f.Risk.Priority, f.Risk.EffectiveScore, f.Risk.EPSS, kevTag)
			}
			if f.Package != "" {
				if f.InstalledVersion != "" || f.FixedVersion != "" {
					fmt.Fprintf(&step2, "    - 영향 패키지: %s (설치: %s / 수정: %s)\n", f.Package, valueOrDash(f.InstalledVersion), valueOrDash(f.FixedVersion))
				} else {
					fmt.Fprintf(&step2, "    - 영향 패키지: %s\n", f.Package)
				}
			}
			if len(f.CVEs) > 0 {
				if !opts.SummaryFirst && f.UnrelatedToPkg && len(f.CVEs) > 5 && !opts.Verbose {
					fmt.Fprintf(&step2, "    - 연관 CVE 목록: 총 %d개 (지정 패키지와 무관하여 축약됨, --verbose 시 전체 출력)\n", len(f.CVEs))
				} else if !opts.SummaryFirst && len(f.CVEs) > 10 && !opts.Verbose {
					fmt.Fprintf(&step2, "    - 연관 CVE 목록 (%d개 추출됨):\n      %s ... 외 %d개 생략 (총 %d개, --verbose 시 전체 출력)\n",
						len(f.CVEs), strings.Join(f.CVEs[:10], " "), len(f.CVEs)-10, len(f.CVEs))
				} else {
					fmt.Fprintf(&step2, "    - 연관 CVE 목록 (%d개 추출됨):\n      %s\n", len(f.CVEs), strings.Join(f.CVEs, " "))
				}
			} else {
				step2.WriteString("    - 연관 CVE: (직접 매핑 정보 없음)\n")
			}
			if len(f.Sources) > 0 {
				fmt.Fprintf(&step2, "    - 근거: %s\n", strings.Join(f.Sources, ", "))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&step2, "    - 권고 조치: %s\n", f.Remediation)
			}
			if f.Waiver != nil && (f.Waiver.AuditorNote != "" || f.Waiver.Reason != "") {
				fmt.Fprintf(&step2, "    - 감사자 소견: %s (사유: %s, 기한: %s)\n",
					valueOrDash(f.Waiver.AuditorNote), valueOrDash(f.Waiver.Reason), valueOrDash(f.Waiver.Until))
			}
			step2.WriteString("\n")
		}
	}

	// [3단계] 체인지로그 보안 패치 상세 내역
	var step3 strings.Builder
	if len(rep.ChangelogEvidence) > 0 {
		step3.WriteString(formatStepHeader("[3단계] 설치된 패키지 체인지로그 보안 패치 적용 내역 (블록 정밀 추출)"))
		for _, ce := range rep.ChangelogEvidence {
			step3.WriteString(formatSubHeader(fmt.Sprintf("🔍 %s %s", c("\033[1;34m", "[패키지]"), c("\033[1m", ce.Package))))
			switch {
			case ce.Missing:
				fmt.Fprintf(&step3, "[WARN] '%s' 패키지의 체인지로그를 찾을 수 없습니다.\n", ce.Package)
			case ce.Found:
				fmt.Fprintf(&step3, "%s 현재 설치된 패키지에 관련 CVE 보안 패치가 반영되어 있습니다:\n\n", c("\033[1;32m", "[패치 확인됨]"))
				for _, b := range ce.Blocks {
					step3.WriteString(b)
					if !strings.HasSuffix(b, "\n") {
						step3.WriteString("\n")
					}
					step3.WriteString("\n")
				}
			default:
				fmt.Fprintf(&step3, "%s 현재 설치된 버전의 체인지로그에는 해당 CVE 보안 패치 내역이 반영되어 있지 않습니다.\n", c("\033[1;33m", "[패치 미반영]"))
			}
		}
		step3.WriteString("\n")
	}

	// [4단계] 시스템 취약점 패치 요약 정보
	var step4 strings.Builder
	if len(rep.Findings) > 0 {
		var resolved, action, pending, na, check, waived []string
		for _, f := range rep.Findings {
			lbl := f.Advisory
			if f.Package != "" {
				lbl = fmt.Sprintf("%s(%s)", f.Advisory, f.Package)
			}
			switch f.Status {
			case advisory.StatusResolved:
				resolved = append(resolved, lbl)
			case advisory.StatusActionRequired:
				action = append(action, lbl)
			case advisory.StatusPendingVendor:
				pending = append(pending, lbl)
			case advisory.StatusNotAffected:
				na = append(na, lbl)
			case advisory.StatusWaived:
				waived = append(waived, lbl)
			default:
				check = append(check, lbl)
			}
		}
		subSep := "  --------------------------------------\n"
		step4.WriteString(formatStepHeader(fmt.Sprintf("[4단계] 시스템 취약점 패치 요약 정보 (총 %d건)", len(rep.Findings))))
		fmt.Fprintf(&step4, "  %s         : %d건\n", c("\033[1;32m", "✅ 조치 완료 (Resolved)"), len(resolved))
		if len(resolved) > 0 {
			fmt.Fprintf(&step4, "     %s\n", strings.Join(resolved, " "))
		}
		step4.WriteString(subSep)
		fmt.Fprintf(&step4, "  %s  : %d건\n", c("\033[1;31m", "⚠️  조치 필요 (Action Required)"), len(action))
		if len(action) > 0 {
			fmt.Fprintf(&step4, "     %s\n", strings.Join(action, " "))
		}
		step4.WriteString(subSep)
		if len(pending) > 0 {
			fmt.Fprintf(&step4, "  %s   : %d건\n", c("\033[1;36m", "⏳ 패치 대기 (Pending/Vendor)"), len(pending))
			fmt.Fprintf(&step4, "     %s\n", strings.Join(pending, " "))
			step4.WriteString(subSep)
		}
		if len(waived) > 0 {
			fmt.Fprintf(&step4, "  %s        : %d건\n", c("\033[1;35m", "🏷️  예외 승인 (Waived)"), len(waived))
			fmt.Fprintf(&step4, "     %s\n", strings.Join(waived, " "))
			step4.WriteString(subSep)
		}
		fmt.Fprintf(&step4, "  ➖ 해당 없음 (Not Affected)     : %d건\n", len(na))
		if len(na) > 0 {
			fmt.Fprintf(&step4, "     %s\n", strings.Join(na, " "))
		}
		step4.WriteString(subSep)
		if len(check) > 0 {
			fmt.Fprintf(&step4, "  %s   : %d건\n", c("\033[1;33m", "❓ 확인 필요 (Check Required)"), len(check))
			fmt.Fprintf(&step4, "     %s\n", strings.Join(check, " "))
			step4.WriteString(subSep)
		}
		step4.WriteString("\n")
	}

	footer := "================================================================================\n" +
		" [감사 완료] 모든 점검 및 감사가 안전하게 종료되었습니다.\n" +
		"================================================================================\n"

	var raw strings.Builder
	raw.WriteString(hdr.String())
	if opts.SummaryFirst {
		// 파일 저장: 1 -> 4(요약) -> 3(체인지로그) -> 2(상세)
		raw.WriteString(step1.String())
		raw.WriteString(step4.String())
		raw.WriteString(step3.String())
		raw.WriteString(step2.String())
	} else {
		// 콘솔 출력: 1 -> 2 -> 3 -> 4
		raw.WriteString(step1.String())
		raw.WriteString(step2.String())
		raw.WriteString(step3.String())
		raw.WriteString(step4.String())
	}
	raw.WriteString(footer)

	out := raw.String()
	if opts.SummaryFirst {
		out = ansiRe.ReplaceAllString(out, "")
		out = stepPrefixRe.ReplaceAllString(out, " ")
	}
	_, err := io.WriteString(w, out)
	return err
}

// --- 2) JSON Exporter ---

func exportJSON(w io.Writer, rep *audit.AuditReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// --- 3) Markdown Exporter ---

func exportMarkdown(w io.Writer, rep *audit.AuditReport) error {
	var b strings.Builder
	b.WriteString("# 🛡️ Security Audit Report (`secaudit`)\n\n")
	b.WriteString("## 1. 점검 개요 (Metadata)\n\n")
	b.WriteString("| 항목 | 내용 |\n| :--- | :--- |\n")
	fmt.Fprintf(&b, "| **Report ID** | `%s` |\n", rep.Metadata.ReportID)
	fmt.Fprintf(&b, "| **호스트명** | `%s` |\n", rep.Metadata.Hostname)
	fmt.Fprintf(&b, "| **운영체제** | %s (`%s`) |\n", rep.Metadata.OSInfo.OSDesc, rep.Metadata.OSInfo.PkgMgr)
	fmt.Fprintf(&b, "| **커널 / 아키텍처** | `%s` (%s) |\n", rep.Metadata.OSInfo.Kernel, rep.Metadata.OSInfo.Arch)
	fmt.Fprintf(&b, "| **점검 시각** | %s |\n", rep.Metadata.ScannedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "| **실행 계정 / 모드** | `%s` / `%s` (`%s`) |\n", rep.Metadata.OSInfo.Operator, rep.Metadata.Mode, rep.Metadata.ScanType)
	fmt.Fprintf(&b, "| **SHA-256 무결성** | `%s` |\n\n", rep.Integrity.SHA256)

	if rep.Metadata.OfflineDB != nil && rep.Metadata.OfflineDB.Available && rep.Metadata.OfflineDB.Stale {
		fmt.Fprintf(&b, "> ⚠️ **오프라인 DB 갱신 권장**: %s\n\n", rep.Metadata.OfflineDB.Warning)
	}
	if rep.RestartStatus != nil && rep.RestartStatus.HasPendingAction() {
		fmt.Fprintf(&b, "> 🔄 **재시작/재부팅 필요**: 커널 재부팅=%t, 미재시작 프로세스=%d개\n\n",
			rep.RestartStatus.Kernel.RebootRequired, len(rep.RestartStatus.Processes))
	}
	if rep.PolicyResult != nil {
		statusBadge := "PASS"
		if !rep.PolicyResult.Passed {
			statusBadge = "FAIL"
		}
		fmt.Fprintf(&b, "> 🏛️ **정책 평가**: `%s` (위반 %d건, 만료 Waiver %d건)\n\n",
			statusBadge, len(rep.PolicyResult.Violations), rep.PolicyResult.ExpiredWaivers)
	}
	if rep.ComplianceSummary != nil {
		cs := rep.ComplianceSummary
		fmt.Fprintf(&b, "## 1.5 OS 보안 컴플라이언스 종합 점수: **%.1f / 100 (`%s`)**\n\n", cs.OverallScore, cs.Grade)
		b.WriteString("| 도메인 | 항목명 | 가중치 | 양호 | 취약 | 권한필요 | 점수 |\n| :---: | :--- | :---: | :---: | :---: | :---: | :---: |\n")
		for _, d := range cs.Domains {
			fmt.Fprintf(&b, "| `%s` | %s | %.0f%% | %d | %d | %d | **%.1f** |\n", d.Domain, d.Label, d.Weight, d.Passed, d.Failed, d.PermissionSkipped, d.Score)
		}
		b.WriteString("\n")
		if cs.Notice != "" {
			fmt.Fprintf(&b, "> 🔒 %s\n\n", cs.Notice)
		}
	}

	b.WriteString("## 2. 취약점 요약 (Summary)\n\n")
	b.WriteString("| 전체 | ⚠️ 조치 필요 | 🔥 KEV | ⏳ 패치 대기 | ✅ 조치 완료 | 🏷️ 예외 승인 | ➖ 해당 없음 | ❓ 확인 필요 |\n")
	b.WriteString("| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
	fmt.Fprintf(&b, "| **%d** | **%d** | **%d** | %d | %d | %d | %d | %d |\n\n",
		rep.Summary.Total, rep.Summary.ActionRequired, rep.Summary.KEVCount, rep.Summary.PendingVendor,
		rep.Summary.Resolved, rep.Summary.Waived, rep.Summary.NotAffected, rep.Summary.CheckRequired)

	b.WriteString("## 3. 취약점 점검 결과 목록\n\n")
	b.WriteString("| 권고 / CVE | 패키지 | 심각도 | 위험점수 | 상태 | 설치 버전 | 수정 버전 | 소견 |\n")
	b.WriteString("| :--- | :--- | :---: | :---: | :--- | :--- | :--- | :--- |\n")
	for _, f := range rep.Findings {
		note := ""
		if f.Waiver != nil {
			note = f.Waiver.AuditorNote
		}
		riskCell := "-"
		if f.Risk != nil {
			riskCell = fmt.Sprintf("%s (%.1f)", f.Risk.Priority, f.Risk.EffectiveScore)
			if f.Risk.KEV {
				riskCell = "`[KEV]` " + riskCell
			}
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s | %s %s | `%s` | `%s` | %s |\n",
			f.Advisory, valueOrDash(f.Package), strings.ToUpper(string(f.Severity)), riskCell,
			advisory.StatusEmoji(f.Status), f.StatusText,
			valueOrDash(f.InstalledVersion), valueOrDash(f.FixedVersion),
			escapeMarkdownCell(note))
	}
	b.WriteString("\n")

	if len(rep.Findings) > 0 {
		b.WriteString("## 4. 상세 분석 및 체인지로그 증적\n\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "### %s `%s` — %s\n\n", advisory.StatusEmoji(f.Status), f.Advisory, f.TitleFull)
			fmt.Fprintf(&b, "- **상태**: %s\n", f.StatusText)
			if f.Package != "" {
				fmt.Fprintf(&b, "- **패키지**: `%s` (설치: `%s` → 수정: `%s`)\n", f.Package, valueOrDash(f.InstalledVersion), valueOrDash(f.FixedVersion))
			}
			if len(f.CVEs) > 0 {
				fmt.Fprintf(&b, "- **연관 CVE**: %s\n", strings.Join(f.CVEs, ", "))
			}
			if len(f.Sources) > 0 {
				fmt.Fprintf(&b, "- **근거**: %s\n", strings.Join(f.Sources, ", "))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "- **권고 조치 명령**:\n  ```bash\n  %s\n  ```\n", f.Remediation)
			}
			if len(f.ChangelogBlocks) > 0 {
				b.WriteString("- **체인지로그 패치 증적**:\n  ```text\n")
				for _, blk := range f.ChangelogBlocks {
					b.WriteString(strings.TrimRight(blk, "\n") + "\n")
				}
				b.WriteString("  ```\n")
			}
			b.WriteString("\n")
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// --- 4) CSV Exporter (UTF-8 BOM + Excel 호환 관리대장) ---

func exportCSV(w io.Writer, rep *audit.AuditReport) error {
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := []string{
		"ReportID", "Hostname", "ScannedAt", "Advisory", "Package", "Severity", "CVSS",
		"EffectiveScore", "Priority", "KEV", "EPSS", "RuntimeExposed",
		"Status", "StatusText", "InstalledVersion", "FixedVersion", "CVEs",
		"Remediation", "AuditorNote", "WaiverReason", "WaiverUntil", "Sources",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	scanned := rep.Metadata.ScannedAt.Format(time.RFC3339)
	for _, f := range rep.Findings {
		var note, reason, until string
		if f.Waiver != nil {
			note = f.Waiver.AuditorNote
			reason = f.Waiver.Reason
			until = f.Waiver.Until
		}
		cvssStr := ""
		if f.CVSS > 0 {
			cvssStr = fmt.Sprintf("%.1f", f.CVSS)
		}
		scoreStr, prioStr, kevStr, epssStr, expStr := "", "", "false", "", "false"
		if f.Risk != nil {
			scoreStr = fmt.Sprintf("%.1f", f.Risk.EffectiveScore)
			prioStr = f.Risk.Priority
			if f.Risk.KEV {
				kevStr = "true"
			}
			epssStr = fmt.Sprintf("%.4f", f.Risk.EPSS)
			if f.Risk.RuntimeExposed {
				expStr = "true"
			}
		}
		row := []string{
			rep.Metadata.ReportID,
			rep.Metadata.Hostname,
			scanned,
			f.Advisory,
			f.Package,
			string(f.Severity),
			cvssStr,
			scoreStr,
			prioStr,
			kevStr,
			epssStr,
			expStr,
			string(f.Status),
			f.StatusText,
			f.InstalledVersion,
			f.FixedVersion,
			strings.Join(f.CVEs, " "),
			f.Remediation,
			note,
			reason,
			until,
			strings.Join(f.Sources, "; "),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// --- 5) Self-contained HTML Dashboard Exporter ---

func exportHTML(w io.Writer, rep *audit.AuditReport) error {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>secaudit Report - ` + html.EscapeString(rep.Metadata.Hostname) + `</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --red:#f87171; --amber:#fbbf24; --green:#4ade80; --cyan:#38bdf8; --purple:#c084fc; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans KR",sans-serif; line-height:1.5; }
  .wrap { max-width:1280px; margin:0 auto; }
  h1 { margin:0 0 8px; font-size:1.6rem; color:var(--cyan); }
  .meta { color:var(--muted); font-size:0.9rem; margin-bottom:20px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin-bottom:22px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; text-align:center; }
  .kpi .num { font-size:1.8rem; font-weight:700; }
  .kpi .lbl { font-size:0.82rem; color:var(--muted); }
  .c-red { color:var(--red); } .c-amber { color:var(--amber); } .c-green { color:var(--green); } .c-cyan { color:var(--cyan); } .c-purple { color:var(--purple); }
  table { width:100%; border-collapse:collapse; background:var(--card); border-radius:10px; overflow:hidden; margin-bottom:24px; }
  th, td { padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; font-size:0.88rem; vertical-align:top; }
  th { background:#0b1220; color:var(--cyan); }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; }
  .sev-critical { background:#7f1d1d; color:#fecaca; }
  .sev-high { background:#7c2d12; color:#fed7aa; }
  .sev-medium { background:#78350f; color:#fde68a; }
  .sev-low { background:#14532d; color:#bbf7d0; }
  .sev-unknown { background:#334155; color:#cbd5e1; }
  pre { background:#0b1220; border:1px solid var(--border); border-radius:8px; padding:10px; overflow-x:auto; font-size:0.8rem; margin:6px 0; white-space:pre-wrap; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  .footer { font-size:0.78rem; color:var(--muted); border-top:1px solid var(--border); padding-top:12px; }
  @media print { body { background:#fff; color:#111; } .kpi, table, pre { background:#fff; color:#111; border-color:#ccc; } th { background:#f1f5f9; color:#111; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>🛡️ Security Audit Report (secaudit)</h1>
  <div class="meta">
    Host: <strong>` + html.EscapeString(rep.Metadata.Hostname) + `</strong> |
    OS: <strong>` + html.EscapeString(rep.Metadata.OSInfo.OSDesc) + `</strong> (` + html.EscapeString(rep.Metadata.OSInfo.PkgMgr) + `) |
    Kernel: <code>` + html.EscapeString(rep.Metadata.OSInfo.Kernel) + `</code> |
    Scanned: ` + html.EscapeString(rep.Metadata.ScannedAt.Format(time.RFC3339)) + ` |
    Mode: ` + html.EscapeString(rep.Metadata.Mode) + `
  </div>
  <div class="grid">
    <div class="kpi"><div class="num">` + fmt.Sprintf("%d", rep.Summary.Total) + `</div><div class="lbl">전체 항목</div></div>
    <div class="kpi"><div class="num c-red">` + fmt.Sprintf("%d", rep.Summary.ActionRequired) + `</div><div class="lbl">⚠️ 조치 필요</div></div>
    <div class="kpi"><div class="num c-red">` + fmt.Sprintf("%d", rep.Summary.KEVCount) + `</div><div class="lbl">🔥 CISA KEV</div></div>
    <div class="kpi"><div class="num c-amber">` + fmt.Sprintf("%d", rep.Summary.PendingVendor) + `</div><div class="lbl">⏳ 패치 대기</div></div>
    <div class="kpi"><div class="num c-green">` + fmt.Sprintf("%d", rep.Summary.Resolved) + `</div><div class="lbl">✅ 조치 완료</div></div>
    <div class="kpi"><div class="num c-purple">` + fmt.Sprintf("%d", rep.Summary.Waived) + `</div><div class="lbl">🏷️ 예외 승인</div></div>
    <div class="kpi"><div class="num c-cyan">` + fmt.Sprintf("%d", rep.Summary.NotAffected) + `</div><div class="lbl">➖ 해당 없음</div></div>
  </div>
  <table>
    <thead><tr><th>권고 / CVE</th><th>패키지</th><th>심각도 / 위험</th><th>상태</th><th>버전 (설치 → 수정)</th><th>상세 · 증적 · 조치</th></tr></thead>
    <tbody>
`)
	for _, f := range rep.Findings {
		sevClass := "sev-" + string(f.Severity)
		riskHTML := ""
		if f.Risk != nil {
			if f.Risk.KEV {
				riskHTML += ` <span class="badge sev-critical">KEV</span>`
			}
			riskHTML += fmt.Sprintf(`<div style="font-size:0.75rem;color:#94a3b8;margin-top:2px">%s · %.1f점</div>`, html.EscapeString(f.Risk.Priority), f.Risk.EffectiveScore)
		}
		fmt.Fprintf(&b, "      <tr><td><code>%s</code></td><td><code>%s</code></td><td><span class=\"badge %s\">%s</span>%s</td><td>%s %s</td><td><code>%s</code> → <code>%s</code></td><td><div><strong>%s</strong></div>",
			html.EscapeString(f.Advisory),
			html.EscapeString(valueOrDash(f.Package)),
			html.EscapeString(sevClass),
			html.EscapeString(strings.ToUpper(string(f.Severity))),
			riskHTML,
			advisory.StatusEmoji(f.Status),
			html.EscapeString(f.StatusText),
			html.EscapeString(valueOrDash(f.InstalledVersion)),
			html.EscapeString(valueOrDash(f.FixedVersion)),
			html.EscapeString(f.TitleFull),
		)
		if f.Remediation != "" {
			fmt.Fprintf(&b, "<pre>%s</pre>", html.EscapeString(f.Remediation))
		}
		if len(f.ChangelogBlocks) > 0 {
			fmt.Fprintf(&b, "<pre>%s</pre>", html.EscapeString(strings.Join(f.ChangelogBlocks, "\n")))
		}
		if f.Waiver != nil && (f.Waiver.AuditorNote != "" || f.Waiver.Reason != "") {
			fmt.Fprintf(&b, "<div>📝 %s (%s / %s)</div>",
				html.EscapeString(f.Waiver.AuditorNote),
				html.EscapeString(f.Waiver.Reason),
				html.EscapeString(f.Waiver.Until))
		}
		b.WriteString("</td></tr>\n")
	}
	b.WriteString(`    </tbody>
  </table>
  <div class="footer">
    Report ID: <code>` + html.EscapeString(rep.Metadata.ReportID) + `</code> |
    Tool: <code>secaudit ` + html.EscapeString(rep.Metadata.ToolVersion) + `</code> |
    Integrity (SHA-256): <code>` + html.EscapeString(rep.Integrity.SHA256) + `</code>
  </div>
</div>
</body>
</html>
`)
	_, err := io.WriteString(w, b.String())
	return err
}

// --- 6) SARIF 2.1.0 Exporter ---

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name           string `json:"name"`
			Version        string `json:"version"`
			InformationURI string `json:"informationUri"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Properties map[string]any `json:"properties,omitempty"`
}

func exportSARIF(w io.Writer, rep *audit.AuditReport) error {
	var run sarifRun
	run.Tool.Driver.Name = "secaudit"
	run.Tool.Driver.Version = rep.Metadata.ToolVersion
	run.Tool.Driver.InformationURI = "https://github.com/parkjunhong/secaudit"
	run.Results = make([]sarifResult, 0, len(rep.Findings))

	for _, f := range rep.Findings {
		if f.Status == advisory.StatusResolved || f.Status == advisory.StatusNotAffected {
			continue
		}
		level := "note"
		if f.Status == advisory.StatusActionRequired {
			switch f.Severity {
			case advisory.SeverityCritical, advisory.SeverityHigh:
				level = "error"
			default:
				level = "warning"
			}
		} else if f.Status == advisory.StatusPendingVendor {
			level = "warning"
		}
		var r sarifResult
		r.RuleID = f.Advisory
		r.Level = level
		r.Message.Text = fmt.Sprintf("[%s] %s (%s: %s -> %s)", f.StatusText, f.TitleFull, f.Package, f.InstalledVersion, f.FixedVersion)
		props := map[string]any{
			"package":     f.Package,
			"severity":    f.Severity,
			"status":      f.Status,
			"cves":        f.CVEs,
			"remediation": f.Remediation,
		}
		if f.Risk != nil {
			props["effective_score"] = f.Risk.EffectiveScore
			props["priority"] = f.Risk.Priority
			props["kev"] = f.Risk.KEV
			props["epss"] = f.Risk.EPSS
			props["runtime_exposed"] = f.Risk.RuntimeExposed
		}
		r.Properties = props
		run.Results = append(run.Results, r)
	}

	logDoc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(logDoc)
}

// FormatDiffText는 시점 간 감사 비교 결과(DiffResult)를 사람이 읽기 쉬운 보고서 텍스트로 포맷합니다.
func FormatDiffText(diff audit.DiffResult) string {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" 📊 보안 감사 스냅샷 비교 (Diff Report)\n")
	fmt.Fprintf(&b, "    - 기준(Old): %s (%s, %s)\n", diff.OldReportID, diff.OldHost, diff.OldScannedAt.Local().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "    - 비교(New): %s (%s, %s)\n", diff.NewReportID, diff.NewHost, diff.NewScannedAt.Local().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "    - 요약     : +신규 %d건 | -해결 %d건 | =미조치 지속 %d건 | ~상태변경 %d건\n",
		diff.AddedCount, diff.ResolvedCnt, diff.PersistedCnt, diff.ChangedCount)
	b.WriteString("================================================================================\n\n")

	if len(diff.Items) == 0 {
		b.WriteString("  (두 시점 간 유의미한 취약점 변화가 없습니다.)\n")
		return b.String()
	}

	for _, it := range diff.Items {
		prefix := "~"
		extra := ""
		switch it.Kind {
		case audit.DiffAdded:
			prefix = "+ 신규발생"
		case audit.DiffResolved:
			prefix = "- 조치완료"
		case audit.DiffPersisted:
			prefix = "= 미조치지속"
			if it.DaysPersisted > 0 {
				extra = fmt.Sprintf(" (%d일 경과)", it.DaysPersisted)
			}
		}
		fmt.Fprintf(&b, "  [%-10s] %-18s %-16s [%-8s] %s%s\n",
			prefix, it.Advisory, valueOrDash(it.Package), strings.ToUpper(string(it.Severity)), it.Title, extra)
	}
	return b.String()
}

func formatStepHeader(title string) string {
	w := approxWidth(title) + 2
	if w < 48 {
		w = 48
	}
	bar := strings.Repeat("#", w)
	return fmt.Sprintf("%s\n %s\n%s\n", bar, title, bar)
}

func formatSubHeader(title string) string {
	w := approxWidth(title) + 2
	if w < 67 {
		w = 67
	}
	bar := strings.Repeat("-", w)
	return fmt.Sprintf("%s\n%s\n%s\n", bar, title, bar)
}

func approxWidth(s string) int {
	clean := ansiRe.ReplaceAllString(s, "")
	w := 0
	for _, r := range clean {
		if r > 127 {
			w += 2
		} else {
			w++
		}
	}
	return w
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
