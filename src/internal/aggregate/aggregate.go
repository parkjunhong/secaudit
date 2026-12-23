// =======================================
// @author : parkjunhong77@gmail.com
// @title : 다중 호스트 JSON 감사 보고서 통합 분석기 (Fleet Aggregator)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package aggregate는 여러 서버에서 수집한 AuditReport JSON 디렉토리를 통합 로딩하여
// 호스트별 위험 히트맵, 전사 공통 미조치 취약점 Top-N 및 HTML/CSV/TXT/JSON 통합 보고서를 생성합니다.
package aggregate

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// HostRow는 통합 히트맵의 단일 호스트 요약 지표입니다.
type HostRow struct {
	Hostname       string    `json:"hostname"`
	ReportID       string    `json:"report_id"`
	OSDesc         string    `json:"os_desc"`
	ScannedAt      time.Time `json:"scanned_at"`
	Total          int       `json:"total"`
	ActionRequired int       `json:"action_required"`
	Critical       int       `json:"critical"`
	High           int       `json:"high"`
	KEVCount       int       `json:"kev_count"`
	RestartCount   int       `json:"restart_count"`
	RebootRequired bool      `json:"reboot_required"`
	IntegrityOK    bool      `json:"integrity_ok"`
	RiskLevel      string    `json:"risk_level"` // CRITICAL | HIGH | MEDIUM | LOW
}

// CommonVuln은 전사 여러 호스트에서 공통으로 탐지된 미조치 취약점 집계 항목입니다.
type CommonVuln struct {
	Advisory      string   `json:"advisory"`
	Package       string   `json:"package,omitempty"`
	Severity      string   `json:"severity"`
	IsKEV         bool     `json:"is_kev,omitempty"`
	MaxRiskScore  float64  `json:"max_risk_score"`
	AffectedCount int      `json:"affected_count"`
	Hosts         []string `json:"hosts"`
}

// FleetReport는 다중 호스트 통합 분석 결과 최상위 모델입니다.
type FleetReport struct {
	GeneratedAt   time.Time    `json:"generated_at"`
	SourceDir     string       `json:"source_dir"`
	TotalHosts    int          `json:"total_hosts"`
	HostsWithKEV  int          `json:"hosts_with_kev"`
	HostsReboot   int          `json:"hosts_reboot_required"`
	TotalOpen     int          `json:"total_action_required"`
	SkippedFiles  []string     `json:"skipped_files,omitempty"`
	Hosts         []HostRow    `json:"hosts"`
	TopCommonVuln []CommonVuln `json:"top_common_vulns"`
}

// LoadAndAggregate는 dir 내 *.json AuditReport 파일들을 일괄 분석해 FleetReport를 반환합니다.
func LoadAndAggregate(dir string, topN int) (*FleetReport, error) {
	if topN <= 0 {
		topN = 20
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("통합 디렉토리 읽기 실패 (%s): %w", dir, err)
	}

	fleet := &FleetReport{
		GeneratedAt: time.Now().UTC(),
		SourceDir:   dir,
	}

	vulnMap := make(map[string]*CommonVuln)
	vulnHosts := make(map[string]map[string]struct{})

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if e.Name() == "index.json" {
			continue
		}
		full := filepath.Join(dir, e.Name())
		raw, rErr := os.ReadFile(full)
		if rErr != nil {
			fleet.SkippedFiles = append(fleet.SkippedFiles, fmt.Sprintf("%s (read error)", e.Name()))
			continue
		}
		var rep audit.AuditReport
		if uErr := json.Unmarshal(raw, &rep); uErr != nil || rep.Metadata.ReportID == "" {
			fleet.SkippedFiles = append(fleet.SkippedFiles, fmt.Sprintf("%s (invalid report json)", e.Name()))
			continue
		}
		rep.RecalculateSummary()
		ok, _ := rep.VerifyIntegrity()

		host := rep.Metadata.Hostname
		if host == "" {
			host = strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		}

		row := HostRow{
			Hostname:       host,
			ReportID:       rep.Metadata.ReportID,
			OSDesc:         rep.Metadata.OSInfo.OSDesc,
			ScannedAt:      rep.Metadata.ScannedAt,
			Total:          rep.Summary.Total,
			ActionRequired: rep.Summary.ActionRequired,
			Critical:       rep.Summary.Critical,
			High:           rep.Summary.High,
			KEVCount:       rep.Summary.KEVCount,
			RestartCount:   rep.Summary.RestartCount,
			RebootRequired: rep.Summary.RebootRequired,
			IntegrityOK:    ok,
			RiskLevel:      classifyHostRisk(rep.Summary),
		}
		fleet.Hosts = append(fleet.Hosts, row)
		fleet.TotalOpen += row.ActionRequired
		if row.KEVCount > 0 {
			fleet.HostsWithKEV++
		}
		if row.RebootRequired {
			fleet.HostsReboot++
		}

		for _, f := range rep.Findings {
			if f.Status != advisory.StatusActionRequired {
				continue
			}
			key := f.Advisory + "|" + f.Package
			cv, exists := vulnMap[key]
			if !exists {
				cv = &CommonVuln{
					Advisory: f.Advisory,
					Package:  f.Package,
					Severity: string(f.Severity),
				}
				vulnMap[key] = cv
				vulnHosts[key] = make(map[string]struct{})
			}
			if f.Risk != nil {
				if f.Risk.KEV {
					cv.IsKEV = true
				}
				if f.Risk.EffectiveScore > cv.MaxRiskScore {
					cv.MaxRiskScore = f.Risk.EffectiveScore
				}
			}
			vulnHosts[key][host] = struct{}{}
		}
	}

	fleet.TotalHosts = len(fleet.Hosts)
	sort.Slice(fleet.Hosts, func(i, j int) bool {
		if hostRiskRank(fleet.Hosts[i].RiskLevel) != hostRiskRank(fleet.Hosts[j].RiskLevel) {
			return hostRiskRank(fleet.Hosts[i].RiskLevel) > hostRiskRank(fleet.Hosts[j].RiskLevel)
		}
		if fleet.Hosts[i].ActionRequired != fleet.Hosts[j].ActionRequired {
			return fleet.Hosts[i].ActionRequired > fleet.Hosts[j].ActionRequired
		}
		return fleet.Hosts[i].Hostname < fleet.Hosts[j].Hostname
	})

	commons := make([]CommonVuln, 0, len(vulnMap))
	for k, cv := range vulnMap {
		hs := make([]string, 0, len(vulnHosts[k]))
		for h := range vulnHosts[k] {
			hs = append(hs, h)
		}
		sort.Strings(hs)
		cv.Hosts = hs
		cv.AffectedCount = len(hs)
		commons = append(commons, *cv)
	}
	sort.Slice(commons, func(i, j int) bool {
		if commons[i].IsKEV != commons[j].IsKEV {
			return commons[i].IsKEV
		}
		if commons[i].AffectedCount != commons[j].AffectedCount {
			return commons[i].AffectedCount > commons[j].AffectedCount
		}
		return commons[i].MaxRiskScore > commons[j].MaxRiskScore
	})
	if len(commons) > topN {
		commons = commons[:topN]
	}
	fleet.TopCommonVuln = commons
	return fleet, nil
}

func classifyHostRisk(s audit.ReportSummary) string {
	switch {
	case s.KEVCount > 0 || (s.ActionRequired > 0 && s.Critical > 0):
		return "CRITICAL"
	case s.ActionRequired > 0 && s.High > 0:
		return "HIGH"
	case s.ActionRequired > 0 || s.RebootRequired:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func hostRiskRank(level string) int {
	switch level {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	default:
		return 1
	}
}

// ExportToFile은 통합 보고서를 확장자에 맞는 포맷(html/csv/json/txt)으로 파일 저장합니다.
func ExportToFile(path string, fleet *FleetReport, format string) error {
	if format == "" {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".html", ".htm":
			format = "html"
		case ".csv":
			format = "csv"
		case ".json":
			format = "json"
		default:
			format = "txt"
		}
	}
	var buf bytes.Buffer
	if err := Export(&buf, fleet, format); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// Export는 지정 포맷(txt|json|csv|html)으로 통합 보고서를 w에 기록합니다.
func Export(w io.Writer, fleet *FleetReport, format string) error {
	if fleet == nil {
		return fmt.Errorf("통합 보고서가 nil 입니다")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(fleet)
	case "csv":
		return exportCSV(w, fleet)
	case "html", "htm":
		return exportHTML(w, fleet)
	default:
		return exportTXT(w, fleet)
	}
}

func exportTXT(w io.Writer, f *FleetReport) error {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" 🌐 다중 호스트 보안 감사 통합 보고서 (secaudit Fleet Summary)\n")
	fmt.Fprintf(&b, "    - 대상 디렉토리: %s\n", f.SourceDir)
	fmt.Fprintf(&b, "    - 전체 호스트  : %d대 | KEV 영향: %d대 | 재부팅 필요: %d대 | 미조치 합계: %d건\n",
		f.TotalHosts, f.HostsWithKEV, f.HostsReboot, f.TotalOpen)
	b.WriteString("================================================================================\n\n")
	b.WriteString("[호스트별 위험 히트맵]\n")
	fmt.Fprintf(&b, "  %-20s  %-8s  %4s  %4s  %3s  %6s  %-6s  %s\n", "HOSTNAME", "RISK", "ACT", "CRIT", "KEV", "REBOOT", "HASH", "SCANNED AT")
	for _, h := range f.Hosts {
		rb := "No"
		if h.RebootRequired {
			rb = "YES"
		}
		ok := "OK"
		if !h.IntegrityOK {
			ok = "FAIL"
		}
		fmt.Fprintf(&b, "  %-20s  %-8s  %4d  %4d  %3d  %6s  %-6s  %s\n",
			h.Hostname, h.RiskLevel, h.ActionRequired, h.Critical, h.KEVCount, rb, ok, h.ScannedAt.Format("2006-01-02 15:04"))
	}
	if len(f.TopCommonVuln) > 0 {
		b.WriteString("\n[전사 공통 미조치 취약점 Top-N]\n")
		for i, v := range f.TopCommonVuln {
			kev := ""
			if v.IsKEV {
				kev = " [KEV]"
			}
			fmt.Fprintf(&b, "  %2d. %-18s %-14s %-8s  %3d대 영향%s\n", i+1, v.Advisory, v.Package, strings.ToUpper(v.Severity), v.AffectedCount, kev)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func exportCSV(w io.Writer, f *FleetReport) error {
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"Hostname", "ReportID", "OS", "RiskLevel", "ActionRequired", "Critical", "High", "KEV", "RestartCount", "RebootRequired", "IntegrityOK", "ScannedAt"}); err != nil {
		return err
	}
	for _, h := range f.Hosts {
		if err := cw.Write([]string{
			h.Hostname, h.ReportID, h.OSDesc, h.RiskLevel,
			fmt.Sprintf("%d", h.ActionRequired), fmt.Sprintf("%d", h.Critical), fmt.Sprintf("%d", h.High),
			fmt.Sprintf("%d", h.KEVCount), fmt.Sprintf("%d", h.RestartCount),
			fmt.Sprintf("%t", h.RebootRequired), fmt.Sprintf("%t", h.IntegrityOK),
			h.ScannedAt.Format(time.RFC3339),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func exportHTML(w io.Writer, f *FleetReport) error {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="ko"><head><meta charset="UTF-8"><title>secaudit Fleet Dashboard</title>
<style>
  body { margin:0; padding:24px; background:#0f172a; color:#e2e8f0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans KR",sans-serif; }
  .wrap { max-width:1280px; margin:0 auto; }
  h1 { color:#38bdf8; } h2 { color:#cbd5e1; margin-top:28px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .kpi { background:#1e293b; border:1px solid #334155; border-radius:10px; padding:14px; text-align:center; }
  .kpi .num { font-size:1.8rem; font-weight:700; }
  table { width:100%; border-collapse:collapse; background:#1e293b; border-radius:10px; overflow:hidden; }
  th, td { padding:10px 12px; border-bottom:1px solid #334155; text-align:left; font-size:0.88rem; }
  th { background:#0b1220; color:#38bdf8; }
  .CRITICAL { color:#fecaca; background:#7f1d1d; padding:2px 8px; border-radius:999px; font-weight:700; }
  .HIGH { color:#fed7aa; background:#7c2d12; padding:2px 8px; border-radius:999px; font-weight:700; }
  .MEDIUM { color:#fde68a; background:#78350f; padding:2px 8px; border-radius:999px; font-weight:700; }
  .LOW { color:#bbf7d0; background:#14532d; padding:2px 8px; border-radius:999px; font-weight:700; }
</style></head><body><div class="wrap">
<h1>🌐 secaudit Fleet Dashboard</h1>
<div class="grid">
  <div class="kpi"><div class="num">` + fmt.Sprintf("%d", f.TotalHosts) + `</div><div>전체 호스트</div></div>
  <div class="kpi"><div class="num" style="color:#f87171">` + fmt.Sprintf("%d", f.HostsWithKEV) + `</div><div>🔥 KEV 영향 호스트</div></div>
  <div class="kpi"><div class="num" style="color:#fbbf24">` + fmt.Sprintf("%d", f.HostsReboot) + `</div><div>🔄 재부팅 필요</div></div>
  <div class="kpi"><div class="num" style="color:#38bdf8">` + fmt.Sprintf("%d", f.TotalOpen) + `</div><div>총 미조치 건수</div></div>
</div>
<h2>호스트별 위험 히트맵</h2>
<table><thead><tr><th>호스트</th><th>위험도</th><th>OS</th><th>미조치</th><th>Critical</th><th>KEV</th><th>재부팅</th><th>무결성</th><th>점검 시각</th></tr></thead><tbody>`)
	for _, h := range f.Hosts {
		fmt.Fprintf(&b, `<tr><td><strong>%s</strong></td><td><span class="%s">%s</span></td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%t</td><td>%t</td><td>%s</td></tr>`,
			html.EscapeString(h.Hostname), html.EscapeString(h.RiskLevel), html.EscapeString(h.RiskLevel),
			html.EscapeString(h.OSDesc), h.ActionRequired, h.Critical, h.KEVCount, h.RebootRequired, h.IntegrityOK,
			html.EscapeString(h.ScannedAt.Format(time.RFC3339)))
	}
	b.WriteString(`</tbody></table><h2>전사 공통 미조치 취약점 Top-N</h2>
<table><thead><tr><th>권고 / CVE</th><th>패키지</th><th>심각도</th><th>KEV</th><th>최고 위험점수</th><th>영향 호스트 수</th></tr></thead><tbody>`)
	for _, v := range f.TopCommonVuln {
		fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td>%t</td><td>%.1f</td><td>%d</td></tr>`,
			html.EscapeString(v.Advisory), html.EscapeString(v.Package), html.EscapeString(strings.ToUpper(v.Severity)), v.IsKEV, v.MaxRiskScore, v.AffectedCount)
	}
	b.WriteString(`</tbody></table></div></body></html>`)
	_, err := io.WriteString(w, b.String())
	return err
}
