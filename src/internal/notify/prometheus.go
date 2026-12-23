// =======================================
// @author : parkjunhong77@gmail.com
// @title : Prometheus Textfile Exporter 메트릭 렌더러
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package notify는 Prometheus Textfile Exporter 출력(--format prom)과
// 중복 알림 억제를 지원하는 Webhook 알림 전송(--notify-webhook) 기능을 제공합니다.
package notify

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/audit"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// WritePrometheus는 AuditReport를 Node Exporter textfile_collector 호환 포맷으로 출력합니다.
func WritePrometheus(w io.Writer, rep *audit.AuditReport) error {
	if rep == nil {
		return fmt.Errorf("보고서가 nil 입니다")
	}
	host := escapePromLabel(rep.Metadata.Hostname)
	var b strings.Builder

	b.WriteString("# HELP secaudit_findings_total Total security findings grouped by severity and status.\n")
	b.WriteString("# TYPE secaudit_findings_total gauge\n")

	counts := make(map[string]int)
	for _, f := range rep.Findings {
		k := fmt.Sprintf("%s|%s", f.Severity, f.Status)
		counts[k]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 2)
		fmt.Fprintf(&b, "secaudit_findings_total{hostname=\"%s\",severity=\"%s\",status=\"%s\"} %d\n",
			host, escapePromLabel(parts[0]), escapePromLabel(parts[1]), counts[k])
	}

	b.WriteString("# HELP secaudit_kev_open Number of findings listed in CISA KEV catalog.\n")
	b.WriteString("# TYPE secaudit_kev_open gauge\n")
	fmt.Fprintf(&b, "secaudit_kev_open{hostname=\"%s\"} %d\n", host, rep.Summary.KEVCount)

	rebootVal := 0
	if rep.Summary.RebootRequired {
		rebootVal = 1
	}
	b.WriteString("# HELP secaudit_reboot_required Whether a kernel reboot is required (1=yes, 0=no).\n")
	b.WriteString("# TYPE secaudit_reboot_required gauge\n")
	fmt.Fprintf(&b, "secaudit_reboot_required{hostname=\"%s\"} %d\n", host, rebootVal)

	b.WriteString("# HELP secaudit_stale_processes Number of running processes holding deleted libraries.\n")
	b.WriteString("# TYPE secaudit_stale_processes gauge\n")
	fmt.Fprintf(&b, "secaudit_stale_processes{hostname=\"%s\"} %d\n", host, rep.Summary.RestartCount)

	if rep.ComplianceSummary != nil {
		b.WriteString("# HELP secaudit_compliance_score Overall KISA/CIS compliance score (0-100).\n")
		b.WriteString("# TYPE secaudit_compliance_score gauge\n")
		fmt.Fprintf(&b, "secaudit_compliance_score{hostname=\"%s\"} %.1f\n", host, rep.ComplianceSummary.OverallScore)
	}

	b.WriteString("# HELP secaudit_last_scan_timestamp_seconds Unix timestamp of the last secaudit scan.\n")
	b.WriteString("# TYPE secaudit_last_scan_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "secaudit_last_scan_timestamp_seconds{hostname=\"%s\"} %d\n", host, rep.Metadata.ScannedAt.Unix())

	_, err := io.WriteString(w, b.String())
	return err
}

func escapePromLabel(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	return r.Replace(s)
}
